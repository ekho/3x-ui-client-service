package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/ekho/3x-ui-client-service/internal/admin"
	"log"
	"net/http"
	"slices"
	"sync/atomic"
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
	db                 *sql.DB
	operations         admin.Store
	lastSync, failures atomic.Int64
	devices            http.Handler
	api, admin         http.Handler
	accounts           *cabinet.Service
	sessions           *auth.Service
	chat               *support.Service
	rotation           *subscriptions.Service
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
	var invalidate func(string)
	if a.feeds != nil {
		accounts.OnSnapshot = a.feeds.reconcile
		invalidate = a.feeds.invalidate
	}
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
	h.operations = admin.Store{DB: db, Completed: a.adminLimits.Completed, Routing: a.routing}
	if err = h.operations.RestoreRouting(ctx); err != nil {
		return nil, err
	}
	if c.Admin {
		if err = h.operations.Recover(ctx); err != nil {
			return nil, err
		}
	}
	if c.Rotation {
		keys := map[string][]byte{}
		if c.PreviousRotationVersion != "" {
			keys[c.PreviousRotationVersion] = c.Key("PREVIOUS_ROTATION_KEY")
		}
		h.rotation, err = subscriptions.New(subscriptions.Config{
			DB: db, Panel: a.panel, Invalidate: invalidate, Sessions: sessions, Live: accounts.Live, Verifier: a.panel,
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
		h.devices = d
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
		if e := h.operations.Expire(run); e != nil {
			log.Print("admin expiry pending")
		}
		if e := h.operations.Refresh(run, ""); e != nil {
			log.Print("admin reconciliation pending")
		}
		if e := h.syncAccounts(run); e != nil {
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
