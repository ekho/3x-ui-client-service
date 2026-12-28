// Package gateway forwards subscription requests to a fixed 3x-ui origin.
// It never caches permissions or documents, or uses the cabinet database.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Result.Body is nil for a native response. Routing is a trusted local
// deep link, never a value obtained from a public query parameter.
type Result struct {
	Body    []byte
	Routing string
	Reverse bool
}

type Config struct {
	DisplayNames                                           map[string]string
	Upstream, PublicURL                                    string
	RawPath, JSONPath, ClashPath                           string
	Title, Message, ReverseMessage, ReverseTitle, RenewURL string
	Client                                                 *http.Client
	Transform                                              func(ctx context.Context, key, app string, body []byte) (Result, error)
	// Missing is a candidate for verification, not proof of an unknown ID.
	// A panel may return the same status for expired or disabled records.
	Missing func(*http.Request, string)
	Confirm func(*http.Request, string)
}

var (
	ErrNoChannels = errors.New("no compatible channels")
	clashAgent    = regexp.MustCompile(`(?i)(clash|mihomo|rabbit-hole)`)
	validKey      = regexp.MustCompile(`^[a-zA-Z0-9_@-]{4,64}$`)
	validPath     = regexp.MustCompile(`^(/[a-zA-Z0-9_-]+)+$`)
	happAgent     = regexp.MustCompile(`(?i)(^|[^a-z0-9])happ($|[^a-z0-9])`)
	incyAgent     = regexp.MustCompile(`(?i)(^|[^a-z0-9])incy($|[^a-z0-9])`)
)

func (cfg Config) defaults() Config {
	if cfg.RawPath == "" {
		cfg.RawPath = "/sub"
	}
	if cfg.JSONPath == "" {
		cfg.JSONPath = "/json"
	}
	if cfg.ClashPath == "" {
		cfg.ClashPath = "/clash"
	}
	if cfg.Title == "" {
		cfg.Title = "VPN"
	}
	return cfg
}

type gateway struct {
	cfg    Config
	client http.Client
	host   string
}

func New(cfg Config) (http.Handler, error) {
	cfg = cfg.defaults()
	paths := map[string]bool{}
	for _, p := range []string{cfg.RawPath, cfg.JSONPath, cfg.ClashPath} {
		if !validPath.MatchString(p) || paths[p] {
			return nil, errors.New("invalid or duplicate subscription path")
		}
		paths[p] = true
	}
	cfg.Upstream = strings.TrimRight(cfg.Upstream, "/")
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	var host string
	for _, s := range []string{cfg.Upstream, cfg.PublicURL} {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" {
			return nil, errors.New("subscription origins must be absolute HTTP(S) URLs without paths or credentials")
		}
		host = u.Host
	}
	if cfg.RenewURL != "" {
		u, err := url.Parse(cfg.RenewURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return nil, errors.New("invalid renewal URL")
		}
	}
	var c http.Client
	if cfg.Client != nil {
		c = *cfg.Client
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &gateway{cfg: cfg, client: c, host: host}, nil
}

type route struct {
	base, key, format string
	html              bool
}

// Match separates portal requests from subscription downloads. The caller
// serves HTML locally and must never proxy invalid or unmatched routes.
func Match(r *http.Request, cfg Config) (string, bool) {
	m := match(r, cfg.defaults())
	return m.key, m.html
}

func match(r *http.Request, cfg Config) route {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return route{}
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	i := strings.LastIndexByte(path, '/')
	if i < 1 || !validKey.MatchString(path[i+1:]) {
		return route{}
	}
	m := route{base: path[:i], key: path[i+1:]}
	if m.base != cfg.RawPath && m.base != cfg.JSONPath && m.base != cfg.ClashPath {
		return route{}
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return route{}
	}
	for name, v := range q {
		if len(v) != 1 {
			return route{}
		}
		switch name {
		case "format":
			switch v[0] {
			case "raw", "json", "clash", "yaml", "base64", "v2ray", "singbox", "sing-box":
				m.format = v[0]
			default:
				return route{}
			}
		case "html", "view", "chat": // Local portal arguments. Never forward.
		default:
			return route{}
		}
	}
	if m.format == "" {
		dest := r.Header.Get("Sec-Fetch-Dest")
		m.html = q.Get("html") == "1" || strings.EqualFold(q.Get("view"), "html") ||
			(strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") && (dest == "" || dest == "document"))
	}
	return m
}

func detectAgent(ua string) string {
	switch {
	case happAgent.MatchString(ua):
		return "happ"
	case incyAgent.MatchString(ua):
		return "incy"
	default:
		return ""
	}
}

// Only explicit iPhone evidence selects the slower probe schedule. iOS
// alone can describe an iPad. These labels never establish authorization.
func iphone(r *http.Request) bool {
	value := strings.ToLower(r.UserAgent() + " " + r.Header.Get("X-Device-OS") + " " + r.Header.Get("X-Device-Model"))
	return strings.Contains(value, "iphone") && !strings.Contains(value, "ipad") && !strings.Contains(value, "ipod") && !strings.Contains(value, "android") && !strings.Contains(value, "windows")
}

const maxDocument = 16 << 20

type reply struct {
	status  int
	headers http.Header
	body    []byte
}

func (g *gateway) fetch(r *http.Request, m route) reply {
	failure := reply{status: http.StatusBadGateway}
	target := g.cfg.Upstream + m.base + "/" + m.key
	if m.format != "" {
		target += "?format=" + m.format
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		return failure
	}
	req.Host = g.host
	req.Header.Set("Accept", "*/*")
	for _, k := range []string{"User-Agent", "X-Hwid", "X-Device-OS", "X-Ver-OS", "X-Device-Model"} {
		if v := r.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	res, err := g.client.Do(req)
	if err != nil {
		return failure
	}
	defer func() { _ = res.Body.Close() }()
	out := reply{status: res.StatusCode, headers: res.Header}
	if out.status >= 400 {
		return out
	}
	if out.status != 200 || res.Header.Get("Content-Encoding") != "" {
		return failure
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
	if err != nil || len(body) > maxDocument || !safeDocument(body, res.Header.Get("Content-Type")) {
		return failure
	}
	out.body = body
	return out
}

// Reject HTML, private info responses and panel API errors even if the
// upstream returns them with 200 or under a misleading content type.
func safeDocument(body []byte, contentType string) bool {
	data := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(body), []byte{0xef, 0xbb, 0xbf}))
	if len(data) == 0 || data[0] == '<' || strings.Contains(strings.ToLower(contentType), "html") {
		return false
	}
	if data[0] == '{' {
		var obj map[string]json.RawMessage
		if json.Unmarshal(data, &obj) != nil {
			return false
		}
		for name := range obj {
			switch strings.ToLower(name) {
			case "emails", "sid", "success", "downloadbyte", "uploadbyte", "subid", "email", "clientid":
				return false
			}
		}
	}
	return true
}

// Explicit formats take precedence over both the URL path and client detection.
func (g *gateway) renderer(m route, app, ua string) string {
	if g.cfg.Transform == nil {
		return ""
	}
	switch m.format {
	case "clash", "yaml":
		return "clash"
	case "json":
	case "":
		if m.base == g.cfg.ClashPath || m.base == g.cfg.RawPath && clashAgent.MatchString(ua) {
			return "clash"
		}
		if m.base != g.cfg.JSONPath && app == "" {
			return ""
		}
	default:
		return ""
	}
	if app != "" {
		return app
	}
	return "xray"
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Vary", "User-Agent, Accept, Sec-Fetch-Dest, X-Device-OS, X-Device-Model")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	m := match(r, g.cfg)
	if m.key == "" || m.html {
		w.WriteHeader(404)
		return
	}
	app := detectAgent(r.UserAgent())
	renderer := g.renderer(m, app, r.UserAgent())
	source := m
	if renderer != "" {
		// One authorized panel document. Never forward the requested output
		// format or fetch another subscription when conversion fails.
		source.base, source.format = g.cfg.JSONPath, ""
	} else if g.cfg.Transform != nil && m.format != "" {
		source.base = g.cfg.RawPath
	}
	res := g.fetch(r, source)
	var result Result
	if renderer != "" && res.status == http.StatusOK {
		profileApp := renderer
		if (renderer == "happ" || renderer == "incy") && iphone(r) {
			profileApp += "/iphone"
		}
		var err error
		result, err = g.cfg.Transform(r.Context(), m.key, profileApp, res.body)
		if errors.Is(err, ErrNoChannels) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil || len(result.Body) == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if len(result.Body) > maxDocument || !safeDocument(result.Body, "") || renderer != "clash" && !json.Valid(result.Body) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		res.body = result.Body
		if renderer == "clash" {
			m.format = "clash"
			app = ""
		}
	}
	hasDeviceStatus := copyDeviceStatus(h, res.headers)
	if res.status != 200 {
		if res.status == 404 && !hasDeviceStatus && g.cfg.Missing != nil {
			g.cfg.Missing(r, m.key)
		}
		w.WriteHeader(res.status)
		return
	}
	// Enforce the exclusion after every native fallback, including HEAD.
	if containsService(res.body) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if result.Body == nil && len(g.cfg.DisplayNames) != 0 {
		body, err := nativeLabels(res.body, g.cfg.DisplayNames)
		if err != nil || len(body) > maxDocument || containsService(body) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		res.body = body
	}
	if g.cfg.Confirm != nil {
		g.cfg.Confirm(r, m.key)
	}
	g.metadata(h, res.headers, m, app, result)
	h.Set("Content-Length", strconv.Itoa(len(res.body)))
	w.WriteHeader(200)
	if r.Method == http.MethodGet {
		_, _ = w.Write(res.body)
	}
}
