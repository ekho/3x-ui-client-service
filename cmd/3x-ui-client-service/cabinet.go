package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/auth"
	"github.com/ekho/3x-ui-client-service/internal/cabinet"
	"github.com/ekho/3x-ui-client-service/internal/devices"
	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/observability"
	"github.com/ekho/3x-ui-client-service/internal/passkeys"
	"github.com/ekho/3x-ui-client-service/internal/storage"
	"github.com/ekho/3x-ui-client-service/internal/subscriptions"
	"github.com/ekho/3x-ui-client-service/internal/support"
)

type privateAPI struct {
	db         *sql.DB
	api, admin http.Handler
	accounts   *cabinet.Service
	sessions   *auth.Service
	chat       *support.Service
	rotation   *subscriptions.Service
}

func (a *app) open(parent context.Context) (*privateAPI, error) {
	c := a.c
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	db, err := storage.Open(ctx, c.SQLitePath, c.Secrets["DB_DSN"])
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = db.Close()
		}
	}()
	accounts := cabinet.New(db, a.panel)
	accounts.Eligible = func(cl model.Client) bool {
		g := cl.Group
		if g == "" {
			g = "ungrouped"
		}
		return slices.Contains(c.Groups, g)
	}
	accounts.OnLifecycle = func(ctx context.Context, tx *sql.Tx, id, event string) error {
		if err := auth.Suspend(ctx, tx, id, event == "archived" || event == "deleted"); err != nil {
			return err
		}
		if err := devices.OnLifecycle(ctx, tx, id, event); err != nil {
			return err
		}
		if e := observability.Lifecycle(ctx, tx, event); e != nil {
			return e
		}
		return support.Lifecycle(ctx, tx, id, event)
	}
	sessions, err := auth.New(db, auth.Config{Lookup: accounts, Check: accounts.Check, Resolve: func(ctx context.Context, key string) (string, error) {
		cl, e := a.resolvePublic(ctx, key)
		if e != nil {
			return "", e
		}
		b, e := accounts.ByClient(ctx, cl.ID)
		if e != nil {
			return "", e
		}
		verified, e := accounts.Check(ctx, b.ID)
		if e != nil || verified.SubID != key {
			return "", cabinet.ErrDenied
		}
		return b.ID, nil
	}, Pepper: c.Key("PIN_PEPPER"), OTPKey: c.Key("OTP_KEY"), SessionKey: c.Key("SESSION_KEY"), Activation: c.Activation, PreviousPepper: c.Key("PREVIOUS_PIN_PEPPER"), PreviousSessionKey: c.Key("PREVIOUS_SESSION_KEY"), PreviousOTPKey: c.Key("PREVIOUS_OTP_KEY"), PreviousSessionUntil: c.Until["SESSION_KEY"], PreviousOTPUntil: c.Until["OTP_KEY"]})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	h := &privateAPI{db: db, accounts: accounts, sessions: sessions, api: auth.WithBrowser(observability.Audit(db, mux)), admin: observability.Audit(db, sessions.AdminHandler())}
	if c.Rotation {
		keys := map[string][]byte{}
		if c.PreviousRotationVersion != "" {
			keys[c.PreviousRotationVersion] = c.Key("PREVIOUS_ROTATION_KEY")
		}
		h.rotation, err = subscriptions.New(subscriptions.Config{
			DB: db, Panel: a.panel, Sessions: sessions, Live: accounts.Live, Verifier: a.panel,
			Key: c.Key("ROTATION_KEY"), Version: c.RotationVersion, Previous: keys,
			OnRotated: func(ctx context.Context, tx *sql.Tx, id, event string) error {
				if e := devices.OnLifecycle(ctx, tx, id, event); e != nil {
					return e
				}
				return observability.Lifecycle(ctx, tx, event)
			},
		})
		if err != nil {
			return nil, err
		}
		accounts.MatchesRotation = h.rotation.MatchesRotation
		mux.Handle("/api/subscriptions/rotate", a.limits.Middleware(h.rotation))
		admin := http.NewServeMux()
		admin.Handle("/admin/subscriptions/", h.rotation.AdminHandler())
		admin.Handle("/", sessions.AdminHandler())
		h.admin = observability.Audit(db, admin)
	}
	mux.Handle("/api/auth/", sessions.Handler())
	mux.HandleFunc("GET /api/account", h.account)
	if c.Passkeys {
		p, e := passkeys.New(db, sessions, c.Public, c.Title)
		if e != nil {
			return nil, e
		}
		mux.Handle("/api/passkeys/", a.limits.Middleware(p))
	}
	if c.Devices {
		d, e := devices.New(db, a.panel, sessions, accounts.Live, c.Key("SESSION_KEY"), devices.RotationGuard{Lock: subscriptions.Lock, Pending: subscriptions.Pending})
		if e != nil {
			return nil, e
		}
		d = a.limits.Middleware(d)
		mux.Handle("/api/devices", d)
		mux.Handle("/api/devices/", d)
	}
	if c.Chat {
		chat, e := support.New(db, support.Config{URL: c.Secrets["CHAT_URL"], Username: c.Secrets["CHAT_USERNAME"], Password: c.Secrets["CHAT_PASSWORD"], TicketKey: c.Key("CHAT_KEY"), PreviousTicketKey: c.Key("PREVIOUS_CHAT_KEY"), PreviousUntil: c.Until["CHAT_KEY"], Lookup: accounts, Sessions: sessions, Resolve: a.resolvePublic, Check: accounts.CheckAccess, ContractV1: true, Limit: a.limits})
		if e != nil {
			return nil, e
		}
		h.chat = chat
		mux.Handle("/api/support/chat", chat)
	}
	ok = true
	return h, nil
}
func (h *privateAPI) sync(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		run, cancel := context.WithTimeout(ctx, 4*time.Minute)
		if e := observability.Expire(run, h.db); e != nil {
			log.Print("security event expiry pending")
		}
		if h.rotation != nil {
			if e := h.rotation.Reconcile(run); e != nil {
				log.Print("protection reconciliation pending")
			}
		}
		if e := h.accounts.Sync(run); e != nil {
			log.Print("panel synchronization incomplete")
		}
		if h.chat != nil {
			if e := h.chat.Flush(run); e != nil {
				log.Print("chat deletion pending")
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (h *privateAPI) account(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("cs_session")
	if err != nil {
		w.WriteHeader(401)
		return
	}
	ctx := r.Context()
	user, err := h.sessions.Verify(ctx, cookie.Value)
	if err != nil {
		w.WriteHeader(401)
		return
	}
	unlock := subscriptions.Lock(user.AccountID)
	defer unlock()
	pending, err := subscriptions.Pending(ctx, h.db, user.AccountID)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	var protected bool
	if err = h.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM protection_history WHERE account_id=$1 AND restored_at=0)", user.AccountID).Scan(&protected); err != nil {
		w.WriteHeader(503)
		return
	}
	data := map[string]any{"id": user.AccountID, "rotation_enabled": h.rotation != nil, "protected": protected, "pending": pending}
	if !pending {
		cl, e := h.accounts.Check(ctx, user.AccountID)
		if e != nil {
			w.WriteHeader(403)
			return
		}
		if !protected && cl.Enabled {
			data["subId"] = cl.SubID
		}
		data["upload"], data["download"], data["total"], data["expiry"] = cl.Upload, cl.Download, cl.Total, cl.Expiry
		data["enabled"], data["limitHWID"] = cl.Enabled && !protected, cl.LimitHWID
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}
func (a *app) admin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	authz := r.Header.Get("Authorization")
	matches := func(key string) bool {
		value := a.c.Secrets[key]
		return len(value) >= 32 && subtle.ConstantTimeCompare([]byte(authz), []byte("Bearer "+value)) == 1
	}
	previous := time.Now().Before(a.c.Until["ADMIN_API_TOKEN"]) && matches("PREVIOUS_ADMIN_API_TOKEN")
	if !a.c.Admin || len(r.Header.Values("Authorization")) != 1 || (!matches("ADMIN_API_TOKEN") && !previous) {
		w.WriteHeader(401)
		return
	}
	if r.URL.Path == "/admin/metrics" && r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.limits.Snapshot())
		return
	}
	h := a.private.Load()
	if h == nil {
		w.WriteHeader(503)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	h.admin.ServeHTTP(w, r)
}
