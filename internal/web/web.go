// Package web embeds the portal. Private data is fetched after authentication
// and is never part of the public HTML template.
package web

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

//go:embed index.html assets/*
var files embed.FS

type Config struct {
	Title, RawPath, PublicURL, SupportURL                       string
	Auth, Passkeys, Devices, Support, Subscriptions, Activation bool
}

type Service struct {
	config Config
	page   *template.Template
}

func New(cfg Config) (*Service, error) {
	if cfg.Title == "" {
		cfg.Title = "VPN"
	}
	if cfg.SupportURL != "" {
		parsed, err := url.Parse(cfg.SupportURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return nil, errors.New("support link must use HTTPS")
		}
	}
	t, err := template.ParseFS(files, "index.html")
	if err != nil {
		return nil, err
	}
	return &Service{cfg, t}, nil
}

type summary struct {
	Status, Expiry, Traffic, Slots string
	Active                         bool
}

func summarize(c model.Client, now time.Time, occupied []int64) summary {
	s := summary{Status: "Активна", Active: true, Expiry: "Бессрочно", Traffic: "Безлимитный", Slots: "Без ограничений"}
	if c.Expiry > 0 {
		s.Expiry = time.UnixMilli(c.Expiry).UTC().Format("02.01.2006")
	} else if c.Expiry < 0 {
		s.Expiry = fmt.Sprintf("%.0f дн. с первого входа", math.Ceil(-float64(c.Expiry)/86_400_000))
	}
	if c.Total > 0 {
		const gib = 1 << 30
		used := float64(c.Upload) + float64(c.Download)
		s.Traffic = strings.ReplaceAll(fmt.Sprintf("%.1f из %.1f ГБ", used/gib, float64(c.Total)/gib), ".", ",")
	}
	if c.LimitHWID > 0 {
		s.Slots = fmt.Sprintf("До %d", c.LimitHWID)
		if len(occupied) > 0 && occupied[0] >= 0 {
			s.Slots = fmt.Sprintf("%d из %d", occupied[0], c.LimitHWID)
		}
	} else if c.LimitIP > 0 {
		s.Slots = fmt.Sprintf("До %d IP", c.LimitIP)
	}
	switch {
	case c.Expiry > 0 && c.Expiry <= now.UnixMilli():
		s.Status = "Срок истёк"
	case c.Total > 0 && c.Upload >= c.Total-c.Download:
		s.Status = "Трафик исчерпан"
	case !c.Enabled:
		s.Status = "Приостановлена"
	default:
		return s
	}
	s.Active = false
	return s
}

// Subscription expects a verified subscription. Only rounded public data
// reaches the template. The browser builds the local QR from its own URL.
func (s *Service) Subscription(w http.ResponseWriter, r *http.Request, c model.Client, occupied ...int64) {
	s.render(w, r, "subscription", summarize(c, time.Now(), occupied))
}

var accountPath = regexp.MustCompile("^/account/[0-9A-Za-z]{4}(-[0-9A-Za-z]{4}){2}/?$")

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/assets/app.css", "/assets/app.js", "/assets/qrcode.js",
		"/assets/manrope-latin-wght-normal.woff2", "/assets/manrope-cyrillic-wght-normal.woff2", "/assets/Manrope-LICENSE.txt":
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeFileFS(w, r, files, strings.TrimPrefix(r.URL.Path, "/"))
	case "/":
		s.render(w, r, "home", summary{})
	case "/support":
		s.render(w, r, "support", summary{})
	default:
		if s.config.Auth && accountPath.MatchString(r.URL.Path) {
			s.render(w, r, "account", summary{})
			return
		}
		http.NotFound(w, r)
	}
}
func (s *Service) render(w http.ResponseWriter, r *http.Request, mode string, p summary) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	h.Set("Vary", "Accept, Sec-Fetch-Dest")
	if r.Method == "HEAD" {
		return
	}
	_ = s.page.Execute(w, struct {
		Config
		Mode    string
		Summary summary
	}{s.config, mode, p})
}
