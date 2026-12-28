// Package auxiliary provides strict virtual hosts for a rule mirror and
// an optional built-in sing-box renderer. Both are off by default.
package auxiliary

import (
	"bytes"
	"context"

	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"

	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SubscriptionBase points to the local gateway. Template and Certificates are read-only files.
type Config struct {
	RulesHost, RulesOrigin, RulesDir, HelloHost             string
	ConverterHost, Certificates, SubscriptionBase, Template string
	Client                                                  *http.Client
}

type service struct {
	cfg    Config
	client http.Client
	next   http.Handler
	gen    *generator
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
	cfg.HelloHost = strings.ToLower(cfg.HelloHost)
	if cfg.HelloHost != "" && (!hostname.MatchString(cfg.HelloHost) || cfg.HelloHost == cfg.RulesHost || strings.EqualFold(cfg.HelloHost, cfg.ConverterHost) || !filepath.IsAbs(cfg.RulesDir)) {
		return nil, errors.New("invalid landing host")
	}
	cfg.ConverterHost = strings.ToLower(cfg.ConverterHost)
	cfg.RulesOrigin = strings.TrimRight(cfg.RulesOrigin, "/")
	var gen *generator
	cfg.SubscriptionBase = strings.TrimRight(cfg.SubscriptionBase, "/")
	if cfg.RulesHost != "" || cfg.RulesOrigin != "" || cfg.RulesDir != "" {
		if !hostname.MatchString(cfg.RulesHost) || (cfg.RulesDir == "" && !validEndpoint(cfg.RulesOrigin, false)) || (cfg.RulesDir != "" && (!filepath.IsAbs(cfg.RulesDir) || cfg.RulesOrigin != "")) {
			return nil, errors.New("invalid rule mirror configuration")
		}
	}
	if cfg.ConverterHost != "" || cfg.Certificates != "" || cfg.SubscriptionBase != "" || cfg.Template != "" {
		if !hostname.MatchString(cfg.ConverterHost) || cfg.ConverterHost == cfg.RulesHost || !filepath.IsAbs(cfg.Certificates) || !validEndpoint(cfg.SubscriptionBase, true) || !templatePath.MatchString(cfg.Template) || filepath.Clean(cfg.Template) != cfg.Template {
			return nil, errors.New("invalid conversion configuration")
		}
		var err error
		gen, err = loadGenerator(cfg.Template, cfg.Certificates)
		if err != nil {
			return nil, err
		}
		sub, _ := url.Parse(cfg.SubscriptionBase)
		if strings.EqualFold(sub.Hostname(), cfg.ConverterHost) || strings.EqualFold(sub.Hostname(), cfg.RulesHost) || strings.EqualFold(sub.Hostname(), cfg.HelloHost) {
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
	return &service{cfg: cfg, client: c, next: next, gen: gen}, nil
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSuffix(strings.ToLower(r.Host), ".")
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = strings.TrimSuffix(name, ".")
	}
	rules := host != "" && host == s.cfg.RulesHost
	hello := host != "" && host == s.cfg.HelloHost
	if !hello && !rules && (host == "" || host != s.cfg.ConverterHost) {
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
	if hello {
		if r.URL.Path != "/" {
			w.WriteHeader(404)
			return
		}
		s.file(w, r, "index.html", "text/html; charset=utf-8")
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
		if s.cfg.RulesDir != "" {
			s.file(w, r, r.URL.Path[1:], mime)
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
	// One gateway request authorizes and supplies exactly the data rendered.
	// Never forward caller device IDs, cookies or authorization.
	probe, err := http.NewRequestWithContext(r.Context(), http.MethodGet, subscription, nil)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	probe.RemoteAddr = r.RemoteAddr
	probe.Header.Set("User-Agent", "subscription-converter")
	probe.Header["X-Forwarded-For"] = r.Header.Values("X-Forwarded-For")
	result := &capture{header: make(http.Header)}
	s.next.ServeHTTP(result, probe)
	if result.status != 200 || result.body.Len() == 0 {
		switch result.status {
		case 403, 404, 429:
			w.WriteHeader(result.status)
		default:
			w.WriteHeader(503)
		}
		return
	}
	body, code := s.gen.convert(result.body.Bytes())
	if code != 200 {
		w.WriteHeader(code)
		return
	}
	send(w, r, body, "application/json")
}

type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (d *capture) Header() http.Header { return d.header }
func (d *capture) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
}
func (d *capture) Write(p []byte) (int, error) {
	d.WriteHeader(200)
	if d.status != 200 {
		return len(p), nil
	}
	if d.body.Len()+len(p) > 16<<20 {
		d.status = 502
		return 0, errors.New("oversized feed")
	}
	return d.body.Write(p)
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
	send(w, r, body, mime)
}
func send(w http.ResponseWriter, r *http.Request, body []byte, mime string) {
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(200)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// Only called for literal, allowlisted names in the read-only mirror.
func (s *service) file(w http.ResponseWriter, r *http.Request, name, mime string) {
	f, err := os.Open(filepath.Join(s.cfg.RulesDir, name))
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 16<<20 {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", mime)
	http.ServeContent(w, r, name, info.ModTime(), f)
}
