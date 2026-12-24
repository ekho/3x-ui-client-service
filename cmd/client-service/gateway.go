package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ekho/client-service/internal/config"
	"github.com/ekho/client-service/internal/gateway"
	"github.com/ekho/client-service/internal/profiles"
	"github.com/ekho/client-service/internal/security"
	"github.com/ekho/client-service/internal/web"
	"github.com/ekho/client-service/internal/xui"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type app struct {
	c       config.Config
	panel   *xui.Client
	portal  *web.Service
	gateway http.Handler
	limits  *security.Limiter
	private atomic.Pointer[privateAPI]
}

func newApp(c config.Config) (*app, error) {
	a := &app{c: c, limits: security.New(c.Enforce)}
	client := &http.Client{Transport: a.limits.PanelTransport(nil), Timeout: 10 * time.Second}
	var err error
	if c.PanelURL != "" {
		a.panel, err = xui.New(c.PanelURL, c.Secrets["XUI_API_TOKEN"], client)
		if err != nil {
			return nil, err
		}
	}
	a.portal, err = web.New(web.Config{Title: c.Title, PublicURL: c.Public, RawPath: c.Raw, SupportURL: c.SupportURL, Auth: c.Cabinet, Devices: c.Devices, Passkeys: c.Passkeys, Support: c.Chat, Activation: c.Activation})
	if err != nil {
		return nil, err
	}
	if c.Upstream != "" {
		g := gateway.Config{Upstream: c.Upstream, PublicURL: c.Public, RawPath: c.Raw, JSONPath: c.JSON, ClashPath: c.Clash, Title: c.Title, RenewURL: c.RenewURL, Message: c.Message, Client: client}
		if c.PolicyPath != "" {
			var policy profiles.Config
			b, e := os.ReadFile(c.PolicyPath)
			if e != nil || json.Unmarshal(b, &policy) != nil || a.panel == nil {
				return nil, errors.New("invalid policy or missing panel")
			}
			g.Transform = func(ctx context.Context, key, app string, body []byte) (gateway.Result, error) {
				cl, e := a.panel.Resolve(ctx, key)
				if e != nil || !cl.Enabled {
					return gateway.Result{}, errors.New("profile unavailable")
				}
				group := cl.Group
				if group == "" {
					group = "ungrouped"
				}
				p := policy.Render(key, app, group, body)
				if !p.Transformed {
					p.Body = nil
				}
				return gateway.Result{Body: p.Body, Routing: p.Routing, Reverse: p.Reverse}, nil
			}
		}
		g.Confirm = a.limits.Confirm
		g.Missing = func(r *http.Request, k string) {
			if a.panel != nil {
				if _, e := a.panel.Resolve(r.Context(), k); errors.Is(e, xui.ErrMissing) {
					a.limits.Missing(r, k)
				}
			}
		}
		h, e := gateway.New(g)
		if e != nil {
			return nil, e
		}
		a.gateway = a.limits.Subscription(func(r *http.Request) string { k, _ := gateway.Match(r, g); return k }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k, html := gateway.Match(r, g)
			if !html || k == "" {
				h.ServeHTTP(w, r)
				return
			}
			if a.panel == nil {
				w.WriteHeader(503)
				return
			}
			cl, e := a.panel.Resolve(r.Context(), k)
			if errors.Is(e, xui.ErrMissing) {
				a.limits.Missing(r, k)
				http.NotFound(w, r)
				return
			}
			if e != nil {
				w.WriteHeader(503)
				return
			}
			var slots []int64
			if cl.Enabled {
				a.limits.Confirm(r, k)
				if cl.LimitHWID > 0 {
					if rows, e := a.panel.Devices(r.Context(), cl.Email); e == nil {
						var n int64
						for _, row := range rows {
							if !row.Blocked {
								n++
							}
						}
						slots = []int64{n}
					}
				}
			}
			a.portal.Subscription(w, r, cl, slots...)
		}))
	}
	return a, nil
}
func (a *app) peer(r *http.Request) {
	host, port, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return
	}
	ip, e := netip.ParseAddr(host)
	if e != nil {
		return
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		trusted := false
		for _, p := range a.c.Trusted {
			if p.Contains(ip.Unmap()) {
				trusted = true
				break
			}
		}
		if !trusted {
			break
		}
		ip, e = netip.ParseAddr(strings.TrimSpace(parts[i]))
		if e != nil {
			return
		}
		r.RemoteAddr = net.JoinHostPort(ip.Unmap().String(), port)
	}
}
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	a.peer(r)
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/admin/"):
		http.NotFound(w, r)
	case p == "/__health":
		w.WriteHeader(200)
	case strings.HasPrefix(p, "/api/"):
		if !a.c.Cabinet {
			http.NotFound(w, r)
			return
		}
		if r.Method != "GET" && (r.Method != "POST" || r.Header.Get("Origin") != a.c.Public) {
			w.WriteHeader(403)
			return
		}
		h := a.private.Load()
		if h == nil {
			w.WriteHeader(503)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		h.api.ServeHTTP(w, r)
	case p == "/" || p == "/support" || strings.HasPrefix(p, "/account/") || strings.HasPrefix(p, "/assets/"):
		a.portal.ServeHTTP(w, r)
	case a.gateway != nil:
		a.gateway.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}
func (a *app) connect(ctx context.Context) {
	for ctx.Err() == nil {
		h, e := a.open(ctx)
		if e == nil {
			a.private.Store(h)
			h.sync(ctx)
			return
		}
		log.Print("cabinet unavailable, retrying in 30s")
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}
