// Package auxiliary provides strict virtual hosts for a rule mirror and
// an optional private sing-box converter. Both are off by default.
package auxiliary

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RulesOrigin and ConverterOrigin are fixed trusted service origins. Never
// expose the converter itself. SubscriptionBase points to the public raw
// route handled by next. Template is a fixed path inside the converter.
type Config struct {
	RulesHost, RulesOrigin                                     string
	ConverterHost, ConverterOrigin, SubscriptionBase, Template string
	Client                                                     *http.Client
}

type service struct {
	cfg    Config
	client http.Client
	next   http.Handler
}

var (
	converterPath = regexp.MustCompile(`^/sb/([A-Za-z0-9_-]{4,64})/?$`)
	basePath      = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)
	templatePath  = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+\.json$`)
	hostname      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

func validEndpoint(s string, subscription bool) bool {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || strings.Contains(s, "#") {
		return false
	}
	if subscription {
		return u.Scheme == "https" && basePath.MatchString(u.Path)
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Path == ""
}

func New(cfg Config, next http.Handler) (http.Handler, error) {
	if next == nil {
		return nil, errors.New("missing gateway")
	}
	cfg.RulesHost = strings.ToLower(cfg.RulesHost)
	cfg.ConverterHost = strings.ToLower(cfg.ConverterHost)
	cfg.RulesOrigin = strings.TrimRight(cfg.RulesOrigin, "/")
	cfg.ConverterOrigin = strings.TrimRight(cfg.ConverterOrigin, "/")
	cfg.SubscriptionBase = strings.TrimRight(cfg.SubscriptionBase, "/")
	if cfg.RulesHost != "" || cfg.RulesOrigin != "" {
		if !hostname.MatchString(cfg.RulesHost) || !validEndpoint(cfg.RulesOrigin, false) {
			return nil, errors.New("invalid rule mirror configuration")
		}
	}
	if cfg.ConverterHost != "" || cfg.ConverterOrigin != "" || cfg.SubscriptionBase != "" || cfg.Template != "" {
		if !hostname.MatchString(cfg.ConverterHost) || cfg.ConverterHost == cfg.RulesHost || !validEndpoint(cfg.ConverterOrigin, false) || !validEndpoint(cfg.SubscriptionBase, true) || !templatePath.MatchString(cfg.Template) || path.Clean(cfg.Template) != cfg.Template {
			return nil, errors.New("invalid conversion configuration")
		}
		sub, _ := url.Parse(cfg.SubscriptionBase)
		if strings.EqualFold(sub.Hostname(), cfg.ConverterHost) || strings.EqualFold(sub.Hostname(), cfg.RulesHost) {
			return nil, errors.New("subscription must use a separate gateway host")
		}
	}
	var c http.Client
	if cfg.Client != nil {
		c = *cfg.Client
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &service{cfg: cfg, client: c, next: next}, nil
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSuffix(strings.ToLower(r.Host), ".")
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = strings.TrimSuffix(name, ".")
	}
	rules := host != "" && host == s.cfg.RulesHost
	if !rules && (host == "" || host != s.cfg.ConverterHost) {
		s.next.ServeHTTP(w, r)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	// No user-supplied source URL, template, converter data or query arguments.
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		w.WriteHeader(404)
		return
	}
	if rules {
		var mime string
		switch r.URL.Path {
		case "/ru-app-list.yaml":
			mime = "application/yaml"
		case "/category-ads-all.mrs":
			mime = "application/octet-stream"
		default:
			w.WriteHeader(404)
			return
		}
		s.reply(w, r, s.cfg.RulesOrigin+r.URL.Path, mime)
		return
	}
	parts := converterPath.FindStringSubmatch(r.URL.Path)
	if parts == nil {
		w.WriteHeader(404)
		return
	}
	w.Header().Set("Vary", "User-Agent")
	subscription := s.cfg.SubscriptionBase + "/" + parts[1]
	if denied := s.denial(r, subscription); denied != 0 {
		w.WriteHeader(denied)
		return
	}
	payload, _ := json.Marshal(struct {
		Subscription []string `json:"subscription"`
		Template     string   `json:"template"`
	}{[]string{subscription}, s.cfg.Template})
	target := s.cfg.ConverterOrigin + "/convert?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))
	s.reply(w, r, target, "application/json")
}

// Confirm current eligibility through the same authoritative gateway even
// when a third-party converter returns cached data or a template on errors.
// Do not impersonate a registered device by forwarding a caller-supplied ID.
func (s *service) denial(r *http.Request, subscription string) int {
	probe, err := http.NewRequestWithContext(r.Context(), http.MethodGet, subscription, nil)
	if err != nil {
		return 503
	}
	probe.RemoteAddr = r.RemoteAddr
	probe.Header.Set("User-Agent", "subscription-converter")
	result := &discard{header: make(http.Header)}
	s.next.ServeHTTP(result, probe)
	if result.status == 200 && result.nonempty {
		return 0
	}
	if result.status == 403 || result.status == 404 || result.status == 429 {
		return result.status
	}
	return 503
}

type discard struct {
	header   http.Header
	status   int
	nonempty bool
}

func (d *discard) Header() http.Header { return d.header }
func (d *discard) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
}
func (d *discard) Write(p []byte) (int, error) {
	d.WriteHeader(200)
	d.nonempty = d.nonempty || len(p) > 0
	return len(p), nil
}

func (s *service) fetch(ctx context.Context, target string) ([]byte, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 502
	}
	res, err := s.client.Do(req)
	if err != nil {
		return nil, 502
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 400 {
		return nil, res.StatusCode
	}
	if res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "" || strings.Contains(strings.ToLower(res.Header.Get("Content-Type")), "html") {
		return nil, 502
	}
	const maxSize = 16 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil || len(body) == 0 || len(body) > maxSize {
		return nil, 502
	}
	return body, 200
}

func (s *service) reply(w http.ResponseWriter, r *http.Request, target, mime string) {
	body, code := s.fetch(r.Context(), target)
	if code != 200 {
		w.WriteHeader(code)
		return
	}
	if mime == "application/json" {
		var doc struct {
			Outbounds []json.RawMessage `json:"outbounds"`
		}
		if json.Unmarshal(body, &doc) != nil || len(doc.Outbounds) == 0 {
			w.WriteHeader(502)
			return
		}
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(200)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}
