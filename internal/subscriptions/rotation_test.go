package subscriptions

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/storage"
)

const account = "AAAA-BBBB-CCCC"

type panelFake struct {
	client                                     model.Client
	devices                                    []model.Device
	writes                                     []string
	oldStillLive, nodesOffline, preflightError bool
	preflightRuns                              int
	cutoff                                     time.Time
}

func (p *panelFake) Get(context.Context, string) (model.Client, error) { return p.client, nil }
func (p *panelFake) List(context.Context) ([]model.Client, error) {
	return []model.Client{p.client}, nil
}
func (p *panelFake) Devices(context.Context, string) ([]model.Device, error) { return p.devices, nil }
func (p *panelFake) Unlink(_ context.Context, _ string, id int64) error {
	for i, d := range p.devices {
		if d.ID == id && !d.Blocked {
			p.writes = append(p.writes, "unlink")
			p.devices = append(p.devices[:i], p.devices[i+1:]...)
			return nil
		}
	}
	return errors.New("unknown device")
}
func (p *panelFake) ReplaceLink(_ context.Context, b model.Client, k string) error {
	if b != p.client {
		return errors.New("stale")
	}
	p.client.SubID = k
	p.writes = append(p.writes, "link")
	return context.DeadlineExceeded // committed, response was lost
}
func (p *panelFake) VerifyLink(_ context.Context, key string) error {
	if p.oldStillLive || key == p.client.SubID {
		return errors.New("still live")
	}
	return nil
}
func (p *panelFake) ReplaceKeys(_ context.Context, b model.Client, k string) error {
	if b != p.client {
		return errors.New("stale")
	}
	p.client.UUID = k
	p.writes = append(p.writes, "keys")
	return context.DeadlineExceeded
}
func (p *panelFake) Preflight(context.Context, model.Client) ([]byte, error) {
	p.preflightRuns++
	if p.preflightError {
		return nil, context.DeadlineExceeded
	}
	return []byte("snapshot"), nil
}
func (p *panelFake) EmergencyPreflight(context.Context, model.Client) ([]byte, error) {
	return []byte("snapshot"), nil
}
func (p *panelFake) CanExcludeSet(proof []byte, nodes []string) bool {
	return string(proof) == "snapshot" && len(nodes) == 1 && nodes[0] == "2"
}
func (p *panelFake) VerifySince(_ context.Context, b, a model.Client, proof []byte, cutoff time.Time, excluded []string) error {
	if cutoff.IsZero() || (!p.cutoff.IsZero() && !p.cutoff.Equal(cutoff)) {
		return errors.New("verification cutoff moved")
	}
	p.cutoff = cutoff
	omitted := len(excluded) == 1 && excluded[0] == "2"

	if b.UUID == a.UUID || b.SubID == a.SubID || (p.nodesOffline && !omitted) || string(proof) != "snapshot" {
		return errors.New("unverified")
	}
	return nil
}

type sessionFake struct {
	proof   bool
	revoked int
	admin   bool
}

func (s *sessionFake) Verify(_ context.Context, cookie string) (model.Identity, error) {
	if cookie != "valid" {
		return model.Identity{}, errors.New("bad cookie")
	}
	return model.Identity{AccountID: account, SessionID: "current", ConfirmedAt: time.Now()}, nil
}
func (s *sessionFake) Consume(context.Context, model.Identity) error {
	if !s.proof {
		return errConfirm
	}
	s.proof = false
	return nil
}
func (s *sessionFake) RevokeAll(_ context.Context, id, except string) error {
	if id != account || (s.admin && except != "") || (!s.admin && except != "current") {
		return errors.New("wrong session")
	}
	s.revoked++
	return nil
}
func fixture(t *testing.T) (*Service, *panelFake, *sessionFake) {
	t.Helper()
	ctx := t.Context()
	db, err := storage.Open(ctx, ":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	c := model.Client{ID: 5, CreatedAt: 20, Enabled: true, Email: "sample@example.org", SubID: "old-link", UUID: "old-uuid", Total: 100, Upload: 5, LimitHWID: 4}
	_, err = db.ExecContext(ctx, "INSERT INTO accounts(id,state,created_at,resume_state,chat_id) VALUES($1,'active',0,'active','conversation')", account)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO subscriptions(account_id,client_id,client_created_at,email,sub_id_hash,uuid_hash,synced_at)
 VALUES($1,5,20,$2,$3,$4,0)`, account, c.Email, digest(c.SubID), digest(c.UUID))
	if err != nil {
		t.Fatal(err)
	}
	p := &panelFake{client: c, devices: []model.Device{{ID: 1, FirstSeen: 1, Fingerprint: "phone"}, {ID: 2, Blocked: true}}}
	a := &sessionFake{proof: true}
	s, err := New(Config{DB: db, Panel: p, Sessions: a, Live: p.Get, Version: "v1", Key: bytes.Repeat([]byte{1}, 32), Verifier: p})
	if err != nil {
		t.Fatal(err)
	}
	return s, p, a
}
func call(t *testing.T, s *Service, method, raw, cookie string, status int, want string) {
	t.Helper()
	req := httptest.NewRequest(method, "/api/subscriptions/rotate", strings.NewReader(raw))
	req.AddCookie(&http.Cookie{Name: "cs_session", Value: cookie})
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var result struct {
		Status  string `json:"status"`
		Started int64  `json:"started_at"`
	}
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if rec.Code != status || dec.Decode(&result) != nil || result.Status != want || ((want == "pending" || want == "complete") != (result.Started > 0)) || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("%d: %s", rec.Code, rec.Body.String())
	}
}

const approve = `{"acknowledge":true}`

func TestStrictReissue(t *testing.T) {
	s, p, a := fixture(t)
	ctx := t.Context()
	call(t, s, "GET", "", "valid", 200, "idle")
	call(t, s, "POST", approve, "valid", 202, "pending")
	call(t, s, "POST", approve, "valid", 202, "pending")
	if p.preflightRuns != 1 || len(p.writes) > 0 {
		t.Fatal("duplicate operation")
	}
	op, err := s.load(ctx, account)
	if err != nil || len(op.SubID) != 32 || len(op.UUID) != 36 {
		t.Fatal("missing staged keys", err)
	}
	var raw string
	if err = s.DB.QueryRow("SELECT payload FROM subscription_operations").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"old-link", "old-uuid", op.SubID, op.UUID, "snapshot", "phone"} {
		if strings.Contains(raw, secret) {
			t.Fatal("found plaintext credentials")
		}
	}
	p.oldStillLive = true
	if s.retry(ctx) == nil || strings.Join(p.writes, ",") != "link" {
		t.Fatal("changed keys before verifying revoked URL")
	}
	p.oldStillLive = false
	p.nodesOffline = true
	if s.retry(ctx) == nil || strings.Join(p.writes, ",") != "link,keys,unlink" {
		t.Fatal("failed to hold on node verification")
	}
	if len(p.devices) != 1 || !p.devices[0].Blocked || a.revoked == 0 {
		t.Fatal("incorrect device or session state")
	}
	call(t, s, "GET", "", "valid", 200, "pending")
	cfg := s.Config
	cfg.Version = "v2"
	cfg.Key = bytes.Repeat([]byte{2}, 32)
	next, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if next.retry(ctx) == nil {
		t.Fatal("resumed without previous key")
	}
	cfg.Previous = map[string][]byte{"v1": s.Key}
	p.nodesOffline = false
	called := false
	cfg.OnRotated = func(_ context.Context, _ *sql.Tx, id, event string) error {
		called = id == account && event == "rotated"
		return nil
	}
	next, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = next.retry(ctx); err != nil {
		t.Fatal(err)
	}
	call(t, next, "GET", "", "valid", 200, "complete")
	call(t, next, "POST", approve, "valid", 403, "confirm")
	if !called || p.client.SubID != op.SubID || p.client.UUID != op.UUID || len(p.writes) != 3 {
		t.Fatal("repeat write or stale binding")
	}
	var hash string
	if err = next.DB.QueryRow("SELECT payload,sub_id_hash FROM subscription_operations JOIN subscriptions USING(account_id)").Scan(&raw, &hash); err != nil || raw != "" || hash != digest(op.SubID) {
		t.Fatal("sensitive state not cleared", err)
	}
}

func TestUnauthorizedAndUnavailable(t *testing.T) {
	s, p, a := fixture(t)
	call(t, s, "POST", approve, "bogus", 401, "unauthorized")
	call(t, s, "POST", "{}", "valid", 400, "invalid")
	a.proof = false
	call(t, s, "POST", approve, "valid", 403, "confirm")
	a.proof = true
	p.preflightError = true
	call(t, s, "POST", approve, "valid", 503, "unavailable")
	s.Verifier = nil
	call(t, s, "POST", approve, "valid", 503, "unavailable")
	if pending, err := Pending(t.Context(), s.DB, account); pending || err != nil || len(p.writes) > 0 {
		t.Fatal("unexpected queued operation")
	}
}

func TestConcurrentAdminChanges(t *testing.T) {
	s, p, _ := fixture(t)
	call(t, s, "POST", approve, "valid", 202, "pending")
	p.client.Total++
	if s.retry(t.Context()) == nil || len(p.writes) != 0 {
		t.Fatal("overwrote updated limits")
	}
	p.client.Total--
	p.devices[0].Fingerprint = "replacement"
	if s.retry(t.Context()) == nil || len(p.devices) != 2 {
		t.Fatal("deleted replacement device")
	}
}

func TestTamperedOrStaleRecord(t *testing.T) {
	for _, query := range []string{
		`UPDATE subscription_operations SET payload='tampered'`,
		`UPDATE accounts SET state='suspended'`,
		`UPDATE subscriptions SET uuid_hash='mismatch'`,
	} {
		s, p, a := fixture(t)
		call(t, s, "POST", approve, "valid", 202, "pending")
		if _, err := s.DB.Exec(query); err != nil {
			t.Fatal(err)
		}
		if s.retry(t.Context()) == nil || len(p.writes) != 0 || a.revoked != 0 {
			t.Fatal("applied stale operation")
		}
	}
}

func TestCompletionRollsBackOnHookFailure(t *testing.T) {
	s, p, a := fixture(t)
	ctx := t.Context()
	call(t, s, "POST", approve, "valid", 202, "pending")
	s.OnRotated = func(context.Context, *sql.Tx, string, string) error { return errors.New("db write failed") }
	if s.retry(ctx) == nil {
		t.Fatal("ignored hook failure")
	}
	var old string
	if err := s.DB.QueryRow("SELECT sub_id_hash FROM subscriptions").Scan(&old); err != nil || old != digest("old-link") {
		t.Fatal("partially committed binding")
	}
	if pending, err := Pending(ctx, s.DB, account); err != nil || !pending {
		t.Fatal("pending row lost")
	}
	s.OnRotated = nil
	if err := s.retry(ctx); err != nil {
		t.Fatal(err)
	}
	if a.revoked != 1 || strings.Join(p.writes, ",") != "link,keys,unlink" {
		t.Fatal("non-idempotent resume")
	}
}

func TestOrdinaryAdminRotationRequiresLiveNodes(t *testing.T) {
	s, p, sessions := fixture(t)
	ctx := t.Context()
	sessions.admin = true
	if _, e := s.DB.Exec("UPDATE accounts SET state='pending' WHERE id=$1", account); e != nil {
		t.Fatal(e)
	}
	p.preflightError = true
	if s.StartAdmin(ctx, account, "admin") == nil || p.preflightRuns != 1 {
		t.Fatal("ordinary rotation skipped node availability")
	}
	if pending, e := Pending(ctx, s.DB, account); e != nil || pending {
		t.Fatal("queued before preflight")
	}
	p.preflightError = false
	if e := s.StartAdmin(ctx, account, "admin"); e != nil {
		t.Fatal(e)
	}
	if e := s.resume(ctx, account); e != nil {
		t.Fatal(e)
	}
	if sessions.revoked != 1 || p.preflightRuns != 2 {
		t.Fatal("wrong confirmation or session revocation")
	}
}
