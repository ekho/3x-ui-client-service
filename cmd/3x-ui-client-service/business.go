package main

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/admin"
	"github.com/ekho/3x-ui-client-service/internal/cabinet"
	"github.com/ekho/3x-ui-client-service/internal/devices"
	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/subscriptions"
)

func findAdmin(ctx context.Context, h *privateAPI, in admin.Input) (string, error) {
	if in.ClientID > 0 {
		row, e := h.accounts.ByClient(ctx, in.ClientID)
		return row.ID, e
	}
	// A quarantined binding may have the same email as a newly created one.
	// Do not guess which one the operator intended.
	var id string
	err := h.db.QueryRowContext(ctx, "SELECT MIN(account_id) FROM subscriptions WHERE email=$1 HAVING COUNT(*)=1", in.Email).Scan(&id)
	return id, err
}

func (a *app) accountInfo(ctx context.Context, h *privateAPI, b model.Account) admin.Result {
	now := time.Now()
	var synced, passes, sessions int64
	var pin, protected, pending, blocked bool
	err := h.db.QueryRowContext(ctx, `SELECT s.synced_at,a.hold_reason='admin',
 EXISTS(SELECT 1 FROM auth_credentials WHERE account_id=a.id),
 (SELECT COUNT(*) FROM passkeys WHERE account_id=a.id),
 (SELECT COUNT(*) FROM auth_sessions WHERE account_id=a.id AND expires>$2
   AND ((trusted AND last_seen>$3) OR (NOT trusted AND last_seen>$4))),
 EXISTS(SELECT 1 FROM protection_history WHERE account_id=a.id AND restored_at=0),
 EXISTS(SELECT 1 FROM subscription_operations WHERE account_id=a.id AND status='pending')
 FROM accounts a JOIN subscriptions s ON a.id=s.account_id WHERE a.id=$1`, b.ID, now.Unix(), now.Add(-14*24*time.Hour).Unix(), now.Add(-30*time.Minute).Unix()).Scan(&synced, &blocked, &pin, &passes, &sessions, &protected, &pending)
	if err != nil {
		return admin.Unavailable()
	}
	data := map[string]any{
		"account": b.ID, "email": b.Email, "clientId": b.ClientID, "status": b.State,
		"createdAt": b.CreatedAt, "syncedAt": time.Unix(synced, 0).UTC(),
		"hasPin": pin, "passkeysCount": passes, "sessionsCount": sessions,
		"protected": protected, "pending": pending, "blocked": blocked,
		"enabled": false, "devicesCount": 0, "devicesLimit": int64(0),
	}
	if b.State != cabinet.Archived && b.State != cabinet.Quarantined && !pending {
		cl, err := h.accounts.Inspect(ctx, b.ID)
		if errors.Is(err, cabinet.ErrPanel) {
			return admin.Error(503, "PANEL_UNAVAILABLE")
		}
		if err != nil {
			return admin.Error(409, "ACCOUNT_CHANGED")
		}
		rows, err := a.panel.Devices(ctx, cl.Email)
		if err != nil {
			return admin.Error(503, "PANEL_UNAVAILABLE")
		}
		data["enabled"], data["devicesLimit"], data["devicesCount"] = cl.Enabled, cl.LimitHWID, len(rows)
	}
	return admin.Result{Data: data}
}

func (a *app) business(ctx context.Context, h *privateAPI, route string, in admin.Input) admin.Result {
	var err error
	id := in.Account
	if route == "accounts/find" {
		if (in.ClientID != 0) == (in.Email != "") || in.ClientID < 0 {
			return admin.Error(422, "INVALID_PARAMETERS")
		}
		id, err = findAdmin(ctx, h, in)
	}
	var b model.Account
	if err == nil {
		b, err = h.accounts.ByID(ctx, id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return admin.Error(404, "ACCOUNT_NOT_FOUND")
	}
	if err != nil {
		return admin.Unavailable()
	}
	ok := admin.Result{Data: map[string]any{"status": "completed"}}
	switch route {
	case "accounts/get", "accounts/find":
		return a.accountInfo(ctx, h, b)
	case "accounts/sync":
		if h.accounts.SyncAccount(ctx, id) != nil {
			return admin.Error(503, "PANEL_UNAVAILABLE")
		}
		return ok
	case "accounts/block", "accounts/unblock":
		defer subscriptions.Lock(id)()
		if a.feeds != nil {
			defer a.feeds.invalidate(b.SubIDHash)
		}
		err = h.accounts.SetAdminBlock(ctx, id, route == "accounts/block")
		if errors.Is(err, cabinet.ErrDenied) {
			return admin.Error(409, "ACCOUNT_STATE_CONFLICT")
		}
		if errors.Is(err, cabinet.ErrPanel) {
			return admin.Error(503, "PANEL_UNAVAILABLE")
		}
		if err != nil {
			return admin.Unavailable()
		}
		return ok
	case "subscriptions/status":
		if h.rotation == nil {
			return admin.Error(403, "FEATURE_DISABLED")
		}
		status, started, err := h.rotation.Status(ctx, id)
		var protection string
		if err != nil || h.db.QueryRowContext(ctx, "SELECT COALESCE((SELECT protection_status FROM protection_history WHERE account_id=$1 AND restored_at=0),'none')", id).Scan(&protection) != nil {
			return admin.Unavailable()
		}
		var at any
		if started > 0 {
			at = time.Unix(started, 0).UTC()
		}
		return admin.Result{Data: map[string]any{"rotation": status, "startedAt": at, "protection": protection}}
	}
	if b.State == cabinet.Quarantined {
		return admin.Error(409, "ACCOUNT_QUARANTINED")
	}
	if b.State != cabinet.Pending && b.State != cabinet.Active {
		return admin.Error(403, "ACCOUNT_BLOCKED")
	}
	if route == "subscriptions/link" || strings.HasPrefix(route, "devices/") {
		defer subscriptions.Lock(id)()
		if pending, e := subscriptions.Pending(ctx, h.db, id); e != nil {
			return admin.Unavailable()
		} else if pending {
			return admin.Error(409, "OPERATION_IN_PROGRESS")
		}
		var held bool
		if h.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM protection_history WHERE account_id=$1 AND restored_at=0)", id).Scan(&held) != nil {
			return admin.Unavailable()
		}
		if held {
			return admin.Error(409, "SUBSCRIPTION_PROTECTED")
		}
		cl, e := h.accounts.Check(ctx, id)
		if e != nil || !cl.Enabled {
			return admin.Error(409, "ACCOUNT_STATE_CONFLICT")
		}
		if route == "subscriptions/link" {
			return admin.Result{Data: map[string]any{"link": a.c.Public + strings.TrimRight(a.c.Raw, "/") + "/" + url.PathEscape(cl.SubID)}}
		}
		if a.feeds != nil && route != "devices/list" {
			defer a.feeds.invalidate(b.SubIDHash)
		}
		data, status := devices.Admin(ctx, h.devices, cl, id, strings.TrimPrefix(route, "devices/"), in.Device, in.Name, in.Cursor, in.Limit)
		switch status {
		case 200:
			return admin.Result{Data: data}
		case 501:
			return admin.Error(403, "FEATURE_DISABLED")
		case 422:
			return admin.Error(422, "INVALID_PARAMETERS")
		case 409:
			return admin.Error(409, "DEVICE_STATE_CONFLICT")
		case 404:
			return admin.Error(404, "DEVICE_NOT_FOUND")
		case 503:
			return admin.Unavailable()
		default:
			return admin.Error(503, "PANEL_UNAVAILABLE")
		}
	}
	if h.rotation == nil {
		return admin.Error(403, "FEATURE_DISABLED")
	}
	switch route {
	case "subscriptions/rotate":
		err = h.rotation.StartAdmin(ctx, id, "admin")
	case "subscriptions/emergency":
		err = h.rotation.StartAdmin(ctx, id, "emergency")
	case "subscriptions/protect":
		err = h.rotation.Protect(ctx, id)
	case "subscriptions/restore":
		err = h.rotation.Restore(ctx, id)
	case "subscriptions/exclude":
		if !in.Decommissioned || in.Node == "" {
			return admin.Error(422, "INVALID_PARAMETERS")
		}
		err = h.rotation.Exclude(ctx, id, in.Node)
		if err == nil {
			// Each exclusion is durable independently of the continuing rotation.
			return ok
		}
	default:
		return admin.Error(404, "NOT_FOUND")
	}
	if err != nil {
		return admin.Error(409, "SUBSCRIPTION_STATE_CONFLICT")
	}
	return admin.Result{Status: 202}
}
