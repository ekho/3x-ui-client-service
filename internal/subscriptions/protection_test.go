package subscriptions

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type protectionMaster struct {
	*panelFake
	disconnected bool
	toggleCount  int
}

func (p *protectionMaster) SetEnabled(_ context.Context, b model.Client, enabled bool) error {
	if b != p.client || p.disconnected {
		return errUnavailable
	}
	p.client.Enabled = enabled
	p.toggleCount++
	return context.DeadlineExceeded // committed, read-back required
}
func (p *protectionMaster) Get(ctx context.Context, email string) (model.Client, error) {
	if p.disconnected {
		return model.Client{}, errUnavailable
	}
	return p.panelFake.Get(ctx, email)
}
func (p *protectionMaster) VerifySince(ctx context.Context, b, c model.Client, proof []byte, t time.Time, excluded []string) error {
	if b.UUID != c.UUID {
		return p.panelFake.VerifySince(ctx, b, c, proof, t, excluded)
	}
	if b.Enabled || b.SubID != c.SubID || c != p.client || string(proof) != "snapshot" || p.nodesOffline || t.IsZero() {
		return errPending
	}
	return nil
}

func protectionFixture(t *testing.T) (*Service, *protectionMaster) {
	t.Helper()
	s, base, a := fixture(t)
	a.admin = true
	p := &protectionMaster{panelFake: base}
	s.Panel = p
	s.Verifier = p
	return s, p
}

func assertHold(t *testing.T, s *Service, status string) hold {
	t.Helper()
	h, err := s.hold(t.Context(), account)
	if err != nil || h.status != status {
		t.Fatalf("hold %q expected %q: %v", h.status, status, err)
	}
	return h
}

func protected(t *testing.T) (*Service, *protectionMaster) {
	t.Helper()
	s, p := protectionFixture(t)
	ctx := t.Context()
	if s.Protect(ctx, account) != nil || s.progressProtection(ctx) != nil || s.retry(ctx) != nil || p.client.Enabled || p.client.SubID == "old-link" || p.client.UUID == "old-uuid" {
		t.Fatal("protect")
	}
	assertHold(t, s, "blocked")
	return s, p
}

func TestProtectInterrupted(t *testing.T) {
	s, p := protectionFixture(t)
	ctx := t.Context()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO auth_sessions(id,account_id,token_hash,created,confirmed,last_seen,expires,trusted,passkey_id) VALUES('s',$1,'token',0,0,0,100,false,'')`, account)
	if err != nil {
		t.Fatal(err)
	}
	p.disconnected = true
	if err = s.Protect(ctx, account); err != nil {
		t.Fatal(err)
	}
	if s.Protect(ctx, account) != nil || s.progressProtection(ctx) == nil {
		t.Fatal("master outage")
	}
	var count int
	if err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM auth_sessions").Scan(&count); err != nil || count != 0 {
		t.Fatal("browser session not revoked", err)
	}
	assertHold(t, s, "blocking")
	p.disconnected = false
	p.nodesOffline = true
	s, err = New(s.Config)
	if err != nil {
		t.Fatal(err)
	}
	if s.progressProtection(ctx) != nil || p.client.Enabled || s.retry(ctx) == nil || p.client.UUID == "old-uuid" {
		t.Fatal("offline node blocked immediate replacement")
	}
	assertHold(t, s, "rotating")
	if s.Restore(ctx, account) == nil {
		t.Fatal("restored before rotation completed")
	}
	p.nodesOffline = false
	if err = s.retry(ctx); err != nil {
		t.Fatal(err)
	}
	assertHold(t, s, "blocked")
	p.preflightError = true
	if s.Restore(ctx, account) == nil {
		t.Fatal("restore began without preflight")
	}
	p.preflightError = false
	if err = s.Restore(ctx, account); err != nil {
		t.Fatal(err)
	}
	p.nodesOffline = true
	if s.progressProtection(ctx) == nil || !p.client.Enabled {
		t.Fatal("expected ongoing post-enable verification")
	}
	h := assertHold(t, s, "restoring")
	if h.since == 0 || h.proof == "" || strings.Contains(h.proof, "snapshot") {
		t.Fatal("missing encrypted synchronization evidence")
	}
	if err = s.Reconcile(ctx); err != nil || !p.client.Enabled {
		t.Fatal("reconcile interrupted authorized restore")
	}
	p.nodesOffline = false
	cfg := s.Config
	cfg.Previous = map[string][]byte{cfg.Version: cfg.Key}
	cfg.Version = "new"
	cfg.Key = make([]byte, 32)
	s, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.progressProtection(ctx); err != nil || p.toggleCount != 2 {
		t.Fatal("restart", err)
	}
	if _, err = s.hold(ctx, account); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("hold remains", err)
	}
	var raw string
	if err = s.DB.QueryRowContext(ctx, "SELECT restore_proof FROM protection_history WHERE restored_at>0").Scan(&raw); err != nil || raw != "" {
		t.Fatal("restore evidence not cleared", err)
	}
}

func TestProtectReconcileConflicts(t *testing.T) {
	s, p := protected(t)
	ctx := t.Context()
	p.client.Total = 123
	p.client.Upload = 0
	p.client.LimitHWID = 23
	for range 4 {
		p.client.Enabled = true
		if err := s.progressProtection(ctx); err != nil || !p.client.Enabled {
			t.Fatal("extra background poll")
		}
		if err := s.Reconcile(ctx); err != nil || p.client.Enabled || p.client.Total != 123 || p.client.Upload != 0 || p.client.LimitHWID != 23 {
			t.Fatal("did not preserve updates", err)
		}
	}
	h := assertHold(t, s, "blocked")
	var n int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM security_events WHERE event='protection_alert'").Scan(&n); err != nil || n != 1 || h.lastAlert == 0 {
		t.Fatal("alert throttling", err)
	}
	p.client.UUID = "operator-change"
	p.client.Enabled = true
	if err := s.Reconcile(ctx); err != nil || p.client.Enabled {
		t.Fatal("failed to re-disable", err)
	}
	assertHold(t, s, "conflict")
	if s.Restore(ctx, account) == nil {
		t.Fatal("unreviewed key change")
	}
}

func TestProtectionRestoreLimitsAndRetention(t *testing.T) {
	for _, quota := range []bool{false, true} {
		s, p := protected(t)
		ctx := t.Context()
		if quota {
			p.client.Download = p.client.Total - p.client.Upload
		} else {
			p.client.Expiry = time.Now().Add(-1 * time.Hour).UnixMilli()
		}
		if s.Restore(ctx, account) != nil || s.progressProtection(ctx) != nil || p.client.Enabled {
			t.Fatal("commercial limits were bypassed")
		}
		var reason string
		if err := s.DB.QueryRowContext(ctx, "SELECT hold_reason FROM accounts").Scan(&reason); err != nil || reason != "commercial" {
			t.Fatal("missing commercial hold", err)
		}
		if _, err := s.DB.ExecContext(ctx, "UPDATE protection_history SET restored_at=$1", time.Now().UTC().AddDate(-1, 0, -1).Unix()); err != nil {
			t.Fatal(err)
		}
		if err := s.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM protection_history").Scan(&n); err != nil || n != 0 {
			t.Fatal("retained expired history", err)
		}
	}
}

func TestProtectionRejectsBanAndOwnerChange(t *testing.T) {
	s, p := protected(t)
	ctx := t.Context()
	if _, err := s.DB.ExecContext(ctx, "UPDATE accounts SET state='suspended'"); err != nil {
		t.Fatal(err)
	}
	if s.Restore(ctx, account) == nil || p.client.Enabled {
		t.Fatal("administrative denial ignored")
	}
	if _, err := s.DB.ExecContext(ctx, "UPDATE accounts SET state='active'"); err != nil {
		t.Fatal(err)
	}
	p.client.CreatedAt++
	p.client.Enabled = true
	if s.Reconcile(ctx) == nil || !p.client.Enabled {
		t.Fatal("unrelated identity mutated")
	}
}

func TestProtectionAdminRoutes(t *testing.T) {
	s, _ := protectionFixture(t)
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"protect", `{"account":"AAAA-BBBB-CCCC"}`, 400},
		{"protect", `{"account":"AAAA-BBBB-CCCC","acknowledge":true,"force":true}`, 400},
		{"exclude", `{"account":"AAAA-BBBB-CCCC","acknowledge":true,"node":"2"}`, 400},
		{"protect", `{"account":"AAAA-BBBB-CCCC","acknowledge":true}`, 202},
		{"status", `{"account":"AAAA-BBBB-CCCC"}`, 200},
		{"restore", `{"account":"AAAA-BBBB-CCCC","acknowledge":true}`, 409},
	} {
		req := httptest.NewRequest("POST", "/admin/subscriptions/"+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.AdminHandler().ServeHTTP(w, req)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "old-") || strings.Contains(w.Body.String(), account) {
			t.Fatalf("%s: %d", tc.path, w.Code)
		}
	}
}

func TestProtectMissingPriorKeyRemainsRecoverable(t *testing.T) {
	s, p := protectionFixture(t)
	ctx := t.Context()
	p.nodesOffline = true
	if s.Protect(ctx, account) != nil || s.progressProtection(ctx) != nil || s.retry(ctx) == nil {
		t.Fatal("expected ongoing node wait")
	}
	cfg := s.Config
	cfg.Version = "new"
	cfg.Key = make([]byte, 32)
	next, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if next.Reconcile(ctx) == nil {
		t.Fatal("previous key unavailable")
	}
	assertHold(t, next, "rotating")
	cfg.Previous = map[string][]byte{s.Version: s.Key}
	next, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.nodesOffline = false
	if err = next.retry(ctx); err != nil {
		t.Fatal(err)
	}
	assertHold(t, next, "blocked")
}

func TestProtectWhileOtherRotationPending(t *testing.T) {
	s, _ := protectionFixture(t)
	ctx := t.Context()
	if err := s.StartAdmin(ctx, account, "emergency"); err != nil {
		t.Fatal(err)
	}
	if s.Protect(ctx, account) == nil {
		t.Fatal("overlapping operation accepted")
	}
	if _, err := s.hold(ctx, account); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("competing hold", err)
	}
}

func TestProtectionConflictWindow(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		last  int64
		alert bool
	}{
		{"4000 4500", 0, true}, {"3999 4500", 0, false}, {"4000 4500", 1010, false}, {"4000 4500", 1000, true},
	} {
		if _, alert := conflictWindow(tc.raw, 4600, tc.last); alert != tc.alert {
			t.Fatalf("window %+v", tc)
		}
	}
}
