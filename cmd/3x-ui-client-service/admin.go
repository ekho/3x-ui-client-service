package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/admin"
)

func (a *app) admin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	q := admin.NewRequest(strings.TrimPrefix(r.URL.Path, "/admin/v1/"))
	authz := r.Header.Get("Authorization")
	matches := func(key string) bool {
		value := a.c.Secrets[key]
		return len(value) >= 32 && subtle.ConstantTimeCompare([]byte(authz), []byte("Bearer "+value)) == 1
	}
	previous := time.Now().Before(a.c.Until["ADMIN_API_TOKEN"]) && matches("PREVIOUS_ADMIN_API_TOKEN")
	valid := a.c.Admin && len(r.Header.Values("Authorization")) == 1 && (matches("ADMIN_API_TOKEN") || previous)
	a.peer(r)
	release, retry := a.adminLimits.Enter(r.RemoteAddr, valid)
	if retry > 0 {
		admin.Limited(retry).Send(w, q.ID)
		return
	}
	defer release()
	if !valid {
		admin.Error(401, "UNAUTHORIZED").Send(w, q.ID)
		return
	}
	h := a.private.Load()
	if !strings.HasPrefix(r.URL.Path, "/admin/v1/") {
		// Existing internal instrumentation and activation clients use the old contract.
		if r.URL.Path == "/admin/metrics" && r.Method == "GET" {
			if sec := a.adminLimits.Allow("metrics", ""); sec > 0 {
				admin.Limited(sec).Send(w, q.ID)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(a.limits.Snapshot())
			return
		}
		if !a.c.Activation {
			admin.Error(404, "NOT_FOUND").Send(w, q.ID)
			return
		}
		if h == nil {
			admin.Unavailable().Send(w, q.ID)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		h.admin.ServeHTTP(w, r)
		return
	}
	if bad := q.Parse(r); bad.Code != "" {
		bad.Send(w, q.ID)
		return
	}
	allow := func() int { return a.adminLimits.Allow(q.Route, q.Account) }
	ctx := r.Context()
	if q.Route == "metrics" || q.Route == "health" {
		if sec := allow(); sec > 0 {
			admin.Limited(sec).Send(w, q.ID)
			return
		}
		a.diagnostics(ctx, h, q.Route).Send(w, q.ID)
		return
	}
	if h == nil {
		admin.Unavailable().Send(w, q.ID)
		return
	}
	out := h.operations.Do(ctx, q, allow, func() admin.Result {
		switch q.Route {
		case "routing/check":
			return h.operations.CheckRouting(q)
		case "routing/get", "routing/list", "routing/entries", "routing/export", "routing/diff", "routing/preview":
			return h.operations.ReadRouting(ctx, q)
		case "events/list", "operations/list", "operations/get":
			return h.operations.List(ctx, q)
		case "sync/status":
			return admin.Result{Data: h.syncStatus()}
		case "sync/run":
			if h.syncAccounts(ctx) != nil {
				return admin.Error(503, "PANEL_UNAVAILABLE")
			}
			return admin.Result{}
		case "cache/invalidate":
			if a.feeds == nil {
				return admin.Error(403, "FEATURE_DISABLED")
			}
			b, err := h.accounts.ByID(ctx, q.Account)
			if err != nil {
				return admin.Error(404, "ACCOUNT_NOT_FOUND")
			}
			a.feeds.invalidate(b.SubIDHash)
			return admin.Result{}
		default:
			return a.business(ctx, h, q.Route, q.Input)
		}
	})
	out.Send(w, q.ID)
}

func (h *privateAPI) syncAccounts(ctx context.Context) error {
	err := h.accounts.Sync(ctx)
	if err != nil {
		h.failures.Add(1)
	} else {
		h.failures.Store(0)
	}
	h.lastSync.Store(time.Now().UnixMilli())
	return err
}
func (h *privateAPI) syncStatus() map[string]any {
	var last any
	var failures int64
	if h != nil {
		if ms := h.lastSync.Load(); ms != 0 {
			last = time.UnixMilli(ms).UTC()
		}
		failures = h.failures.Load()
	}
	return map[string]any{"lastSyncAt": last, "syncFailures": failures, "panel": last != nil && failures == 0}
}
func (a *app) diagnostics(ctx context.Context, h *privateAPI, route string) admin.Result {
	if route == "metrics" {
		a.feedStats.mu.Lock()
		data := map[string]any{"requests": a.feedStats.requests, "feedErrors": a.feedStats.errors, "slowSeries": a.feedStats.series}
		a.feedStats.mu.Unlock()
		data["gateway"] = a.limits.Snapshot()
		data["admin"] = a.adminLimits.Snapshot()
		return admin.Result{Data: data}
	}
	result := h.syncStatus()
	var pending, review int64
	timeout, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result["database"] = h != nil && h.db.QueryRowContext(timeout, `SELECT COUNT(CASE WHEN status IN ('pending','running','waiting') THEN 1 END),COUNT(CASE WHEN status='manualReview' THEN 1 END) FROM admin_operations`).Scan(&pending, &review) == nil
	result["pendingOperations"] = pending
	result["manualReviewOperations"] = review
	return admin.Result{Data: result}
}

type feedStats struct {
	mu                             sync.Mutex
	requests, errors, series, slow uint64
}
type feedResponse struct {
	http.ResponseWriter
	code int
}

func (w *feedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *feedResponse) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (a *app) reportFeed(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	out := feedResponse{ResponseWriter: w}
	a.gateway.ServeHTTP(&out, r)
	dur := time.Since(start)
	s := &a.feedStats
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if out.code >= 500 {
		s.errors++
	}
	if dur > 2*time.Second {
		s.slow++
		if s.slow == 3 {
			s.series++
		}
	} else {
		s.slow = 0
	}
}
