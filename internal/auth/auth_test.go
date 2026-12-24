package auth

import (
	"context"
	"database/sql"
	"errors"
	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/storage"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const owner = "K1K1-D2D2-K3K3"

type lookup struct{ db *sql.DB }

func (l lookup) ByID(ctx context.Context, id string) (a model.Account, err error) {
	err = l.db.QueryRowContext(ctx, "SELECT id,state FROM accounts WHERE id=$1", id).Scan(&a.ID, &a.State)
	return
}
func (l lookup) ByClient(context.Context, int64) (model.Account, error) {
	return model.Account{}, ErrDenied
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func fixture(t *testing.T) *Service {
	ctx := t.Context()
	db, err := storage.Open(ctx, ":memory:", "")
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.ExecContext(ctx, "INSERT INTO accounts(id,state,created_at,resume_state,chat_id) VALUES($1,'pending',0,'pending','example')", owner)
	must(t, err)
	svc, err := New(db, Config{Lookup: lookup{db}, Check: func(context.Context, string) (model.Client, error) { return model.Client{}, nil }, Pepper: []byte(token()), OTPKey: []byte(token()), SessionKey: []byte(token()), Activation: true})
	must(t, err)
	svc.now = func() time.Time { return time.Unix(1780000000, 0) }
	return svc
}
func advance(s *Service, d time.Duration) { n := s.now().Add(d); s.now = func() time.Time { return n } }

const pin = "482951"

func activate(t *testing.T, s *Service) {
	ctx := t.Context()
	code, err := s.issue(ctx, owner, "activate")
	must(t, err)
	must(t, s.redeem(ctx, owner, "activate", code, pin))
	if s.redeem(ctx, owner, "activate", code, pin) == nil {
		t.Fatal("replay")
	}
}
func login(t *testing.T, s *Service, trust bool) string {
	c, err := s.loginPIN(t.Context(), request{Account: owner, PIN: pin, Trust: trust}, "127.0.0.1")
	must(t, err)
	return c
}
func TestCodes(t *testing.T) {
	s := fixture(t)
	ctx := t.Context()
	s.cfg.Activation = false
	if _, err := s.issue(ctx, owner, "activate"); err == nil {
		t.Fatal("disabled activation")
	}
	s.cfg.Activation = true
	code, err := s.issue(ctx, owner, "activate")
	must(t, err)
	if s.redeem(ctx, owner, "recover", code, pin) == nil {
		t.Fatal("wrong purpose")
	}
	for _, p := range []string{"111111", "123456", "654321", "121212", "123123", "00a001", "12345"} {
		if validPIN(p) {
			t.Fatal("weak pin allowed")
		}
	}
	bad := "00000000"
	if bad == code {
		bad = "12345678"
	}
	for range 5 {
		if s.redeem(ctx, owner, "activate", bad, pin) == nil {
			t.Fatal("bad OTP")
		}
	}
	if s.redeem(ctx, owner, "activate", code, pin) == nil {
		t.Fatal("sixth attempt allowed")
	}
	code, err = s.issue(ctx, owner, "activate")
	must(t, err)
	advance(s, 15*time.Minute)
	if s.redeem(ctx, owner, "activate", code, pin) == nil {
		t.Fatal("expired OTP allowed")
	}
	activate(t, s)
	cookie := login(t, s, true)
	code, err = s.issue(ctx, owner, "recover")
	must(t, err)
	must(t, s.redeem(ctx, owner, "recover", code, "749206"))
	if _, err = s.Verify(ctx, cookie); err == nil {
		t.Fatal("session survived recovery")
	}
}
func TestDelays(t *testing.T) {
	s := fixture(t)
	ctx := t.Context()
	activate(t, s)
	attempt := func(p string) error {
		_, err := s.loginPIN(ctx, request{Account: owner, PIN: p}, "127.0.0.1")
		return err
	}
	for _, wait := range []int64{0, 0, 0, 30, 30, 300, 300, 1800, 1800, 10800} {
		if err := attempt("749206"); err == nil {
			t.Fatal("wrong PIN")
		}
		if wait > 0 {
			var l limited
			if !errors.As(attempt(pin), &l) || l.wait != wait {
				t.Fatalf("expected delay %d got %d", wait, l.wait)
			}
			advance(s, time.Duration(wait)*time.Second)
		}
	}
	must(t, attempt(pin))
}
func TestSessionRotation(t *testing.T) {
	s := fixture(t)
	ctx := t.Context()
	activate(t, s)
	raw := login(t, s, true)
	ordinary := login(t, s, false)
	v, err := s.Verify(ctx, raw)
	must(t, err)
	if s.Consume(ctx, v) == nil {
		t.Fatal("login was fresh confirmation")
	}
	must(t, s.Confirm(ctx, raw))
	must(t, s.Consume(ctx, v))
	if s.Consume(ctx, v) == nil {
		t.Fatal("proof replay")
	}
	advance(s, 30*time.Minute)
	if _, err = s.Verify(ctx, ordinary); err == nil {
		t.Fatal("ordinary idle")
	}
	s.cfg.PreviousPepper, s.cfg.Pepper = s.cfg.Pepper, []byte(token())
	s.cfg.PreviousSessionKey, s.cfg.SessionKey = s.cfg.SessionKey, []byte(token())
	s.cfg.PreviousSessionUntil = s.now().Add(time.Hour)
	_, err = s.Verify(ctx, raw)
	must(t, err)
	current := login(t, s, true)
	s.cfg.PreviousPepper = nil
	login(t, s, false)
	advance(s, time.Hour)
	if _, err = s.Verify(ctx, raw); err == nil {
		t.Fatal("old key accepted after deadline")
	}
	_, err = s.Verify(ctx, current)
	must(t, err)
	advance(s, 14*24*time.Hour)
	if _, err = s.Verify(ctx, current); err == nil {
		t.Fatal("trusted idle")
	}
}
func TestPasskeyReset(t *testing.T) {
	s := fixture(t)
	ctx := t.Context()
	activate(t, s)
	for _, key := range []string{"a", "b"} {
		_, err := s.db.ExecContext(ctx, "INSERT INTO passkeys(account_id,credential_id,payload,created_at) VALUES($1,$2,'{}',0)", owner, key)
		must(t, err)
	}
	old, err := s.Login(ctx, owner, true, "a")
	must(t, err)
	must(t, s.ResetPIN(ctx, owner, "749206", "a"))
	if _, err = s.Verify(ctx, old); err == nil {
		t.Fatal("session not revoked")
	}
	if _, err = s.Login(ctx, owner, true, "b"); err == nil {
		t.Fatal("unexpected credential retained")
	}
	live, err := s.Login(ctx, owner, true, "a")
	must(t, err)
	must(t, s.RevokePasskey(ctx, owner, "a"))
	if _, err = s.Verify(ctx, live); err == nil {
		t.Fatal("linked session not revoked")
	}
}
func TestHTTP(t *testing.T) {
	s := fixture(t)
	activate(t, s)
	call := func(action, payload string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/auth/"+action, strings.NewReader(payload))
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	response := call("login", `{"account":"`+owner+`","pin":"482951","trust":true}`, nil)
	if response.Code != 200 {
		t.Fatal(response.Code)
	}
	c := response.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.MaxAge != 2592000 || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie")
	}
	if call("confirm", `{"pin":"482951"}`, c).Code != 200 {
		t.Fatal("confirm")
	}
	if call("logout", "{}", c).Code != 200 || call("confirm", `{"pin":"482951"}`, c).Code == 200 {
		t.Fatal("logout")
	}
}
