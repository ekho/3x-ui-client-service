package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ekho/3x-ui-client-service/internal/admin"
	"github.com/ekho/3x-ui-client-service/internal/adminlimits"
	"github.com/ekho/3x-ui-client-service/internal/config"
	"github.com/ekho/3x-ui-client-service/internal/gateway"
	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/profiles"
	"github.com/ekho/3x-ui-client-service/internal/security"
	"github.com/ekho/3x-ui-client-service/internal/web"
	"github.com/ekho/3x-ui-client-service/internal/xui"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Only the matching subscription may use the group verified for this request.
type verifiedGroupKey struct{ subID string }

type app struct {
	routing     *admin.Routing
	adminLimits *adminlimits.Limiter
	feedStats   feedStats
	c           config.Config
	panel       *xui.Client
	feeds       *feedCache
	portal      *web.Service
	gateway     http.Handler
	limits      *security.Limiter
	private     atomic.Pointer[privateAPI]
}

func newApp(c config.Config) (*app, error) {
	a := &app{c: c, adminLimits: adminlimits.New(c.AdminLimits), limits: security.New(c.Enforce)}
	client := &http.Client{Transport: a.limits.PanelTransport(nil), Timeout: 10 * time.Second}
	var err error
	if c.PanelURL != "" {
		a.panel, err = xui.New(c.PanelURL, c.Secrets["XUI_API_TOKEN"], client)
		if err != nil {
			return nil, err
		}
	}
	a.portal, err = web.New(web.Config{Subscriptions: c.Rotation && c.Activation, Title: c.Title, PublicURL: c.Public, RawPath: c.Raw, SupportURL: c.SupportURL, Auth: c.Cabinet && c.Activation, Devices: c.Devices && c.Activation, Passkeys: c.Passkeys && c.Activation, Support: c.Chat, Activation: c.Activation})
	if err != nil {
		return nil, err
	}
	if c.Upstream != "" {
		if a.panel != nil && !c.DisableFeedCache {
			a.feeds = &feedCache{entries: make(map[string]*feedEntry)}
		}
		g := gateway.Config{Upstream: c.Upstream, PublicURL: c.Public, RawPath: c.Raw, JSONPath: c.JSON, ClashPath: c.Clash, Title: c.Title, RenewURL: c.RenewURL, Message: c.Message, Client: client}
		if c.PolicyPath != "" {
			var policy profiles.Config
			b, e := os.ReadFile(c.PolicyPath)
			if e != nil || json.Unmarshal(b, &policy) != nil || a.panel == nil {
				return nil, errors.New("invalid policy or missing panel")
			}
			statePath := ""
			if c.Cabinet && c.SQLitePath != "" && c.SQLitePath != ":memory:" {
				statePath = c.SQLitePath + ".routing.json"
			}
			a.routing, err = admin.NewRouting(policy, statePath, a.feeds.clear)
			if err != nil {
				return nil, err
			}
			g.DisplayNames = policy.DisplayNames
			g.Transform = func(ctx context.Context, key, app string, body []byte) (gateway.Result, error) {
				group, ok := ctx.Value(verifiedGroupKey{key}).(string)
				if !ok {
					return gateway.Result{}, errors.New("profile unavailable")
				}
				if group == "" {
					group = "ungrouped"
				}
				current := a.routing.Current()
				if current == nil {
					return gateway.Result{}, errors.New("profile unavailable")
				}
				var p profiles.Result
				if app == "clash" {
					p = current.RenderClash(key, group, body)
				} else {
					p = current.Render(key, app, group, body)
				}
				if p.Rejected {
					return gateway.Result{}, errors.New("profile unavailable")
				}
				if !p.Transformed {
					return gateway.Result{}, gateway.ErrNoChannels
				}
				return gateway.Result{Body: p.Body, Routing: p.Routing, Reverse: p.Reverse}, nil
			}
		}
		g.Confirm = a.limits.Confirm
		g.Missing = func(r *http.Request, k string) {
			if a.panel != nil {
				if a.feeds != nil {
					a.feeds.invalidate(feedDigest(k))
				}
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
			if k == "" || (!html && a.panel == nil && !a.c.Cabinet) {
				h.ServeHTTP(w, r)
				return
			}
			if a.panel == nil {
				w.WriteHeader(503)
				return
			}
			resolve := a.resolveFeed
			if html {
				resolve = a.resolvePublic
			}
			cl, e := resolve(r.Context(), k)
			if errors.Is(e, xui.ErrMissing) {
				a.limits.Missing(r, k)
				http.NotFound(w, r)
				return
			}
			if e != nil {
				w.WriteHeader(503)
				return
			}
			if !html {
				if g.Transform != nil {
					r = r.WithContext(context.WithValue(r.Context(), verifiedGroupKey{k}, cl.Group))
				}
				h.ServeHTTP(w, r)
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
		if !a.c.Cabinet || !a.c.Activation {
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
		a.reportFeed(w, r)
	default:
		http.NotFound(w, r)
	}
}
func (a *app) connect(ctx context.Context) {
	for ctx.Err() == nil {
		h, e := a.open(ctx)
		if e == nil {
			a.private.Store(h)
			if h.rotation != nil {
				go h.rotation.Run(ctx)
			}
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

// SubID changes during rotation. Gate the current identity from the master
// across every format, including HTML. During a cabinet DB outage, existing
// panel rights still apply. A live database with a broken query fails closed.
func (a *app) restricted(ctx context.Context, clientID int64) bool {
	h := a.private.Load()
	if h == nil {
		return false
	}
	var blocked bool
	err := h.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM subscriptions s
 WHERE s.client_id=$1 AND (
 EXISTS(SELECT 1 FROM protection_history p WHERE p.account_id=s.account_id AND p.restored_at=0)
 OR EXISTS(SELECT 1 FROM accounts a WHERE a.id=s.account_id AND a.hold_reason='admin')
 OR EXISTS(SELECT 1 FROM subscription_operations o WHERE o.account_id=s.account_id AND o.status='pending')
 ))`, clientID).Scan(&blocked)
	if err != nil {
		return ctx.Err() != nil || h.db.PingContext(ctx) == nil
	}
	return blocked
}

func (a *app) resolvePublic(ctx context.Context, key string) (model.Client, error) {
	cl, e := a.panel.Resolve(ctx, key)
	if e != nil {
		return model.Client{}, e
	}
	if cl.SubID != key || !cl.Enabled || a.restricted(ctx, cl.ID) {
		return model.Client{}, xui.ErrMissing
	}
	return cl, nil
}
