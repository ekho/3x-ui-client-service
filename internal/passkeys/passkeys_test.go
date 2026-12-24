package passkeys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/auth"
	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/storage"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

const account = "1234-5678-90AB"
const origin = "https://portal.example"

type sessions struct {
	login, reset, confirmed string
	allow                   bool
}

func (s *sessions) CheckActive(context.Context, string) error { return nil }
func (s *sessions) Verify(_ context.Context, token string) (model.Identity, error) {
	if token == "" {
		return model.Identity{}, errDenied
	}
	return model.Identity{AccountID: account, SessionID: token, ConfirmedAt: time.Now()}, nil
}
func (s *sessions) Consume(context.Context, model.Identity) error {
	if !s.allow {
		return errDenied
	}
	s.allow = false
	return nil
}
func (s *sessions) Login(_ context.Context, id string, trust bool, key string) (string, error) {
	if id != account || !trust {
		return "", errDenied
	}
	s.login = key
	return "new-session", nil
}
func (s *sessions) Confirm(_ context.Context, token string) error { s.confirmed = token; return nil }
func (s *sessions) ResetPIN(_ context.Context, id, pin, keep string) error {
	if id != account || pin != "724316" {
		return errDenied
	}
	s.reset = keep
	return nil
}
func (s *sessions) RevokePasskey(context.Context, string, string) error { return errDenied }
func (s *sessions) SetCookie(w http.ResponseWriter, raw string, _ bool) {
	http.SetCookie(w, &http.Cookie{Name: "cs_session", Value: raw})
}

func testService(t *testing.T) (*Service, *sessions) {
	t.Helper()
	db, err := storage.Open(t.Context(), ":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec("INSERT INTO accounts (id,state,created_at,resume_state,chat_id) VALUES ($1,'active',0,'active','chat')", account)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("INSERT INTO auth_sessions(id,account_id,token_hash,created,confirmed,last_seen,expires,trusted,passkey_id) VALUES('one',$1,'fake',0,0,0,$2,false,'')", account, time.Now().Unix()+3600)
	if err != nil {
		t.Fatal(err)
	}
	a := &sessions{}
	s, err := New(db, a, origin, "Portal")
	if err != nil {
		t.Fatal(err)
	}
	return s, a
}
func post(t *testing.T, s *Service, path, token string, in request, want int) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, origin+"/api/passkeys/"+path, bytes.NewReader(b))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.AddCookie(&http.Cookie{Name: "cs_session", Value: token})
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: got %d expected %d", path, w.Code, want)
	}
	return w
}

type options struct {
	Ticket    string
	PublicKey struct {
		Challenge        string
		UserVerification string
	}
}

func begin(t *testing.T, s *Service, action, session, accountID string) options {
	t.Helper()
	w := post(t, s, action+"/begin", session, request{Account: accountID}, 200)
	var o options
	if err := json.Unmarshal(w.Body.Bytes(), &o); err != nil || o.Ticket == "" || o.PublicKey.Challenge == "" {
		t.Fatal("missing challenge")
	}
	if action != "register" && o.PublicKey.UserVerification != "required" {
		t.Fatal("missing verification requirement")
	}
	return o
}

// Exercise the library's real verification path with a fresh, synthetic
// authenticator. No browser profile or external account is involved.
func response(t *testing.T, key *ecdsa.PrivateKey, o options, register bool, counter uint32, uv bool) request {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	id := []byte("synthetic-key")
	typ := "webauthn.get"
	flags := byte(1)
	if uv {
		flags |= 4
	}
	if register {
		typ = "webauthn.create"
		flags |= 64
	}
	data, err := json.Marshal(map[string]string{"type": typ, "origin": origin, "challenge": o.PublicKey.Challenge})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("portal.example"))
	ad := binary.BigEndian.AppendUint32(append(rp[:], flags), counter)
	fields := map[string]string{"clientDataJSON": b64(data)}
	if register {
		pub, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
		if err != nil {
			t.Fatal(err)
		}
		ad = append(ad, make([]byte, 16)...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
		ad = append(append(ad, id...), pub...)
		att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
		if err != nil {
			t.Fatal(err)
		}
		fields["attestationObject"] = b64(att)
	} else {
		digest := sha256.Sum256(data)
		signed := sha256.Sum256(append(ad, digest[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, key, signed[:])
		if err != nil {
			t.Fatal(err)
		}
		fields["signature"] = b64(sig)
		fields["userHandle"] = b64([]byte(account))
		fields["authenticatorData"] = b64(ad)
	}
	credential, err := json.Marshal(map[string]any{"type": "public-key", "id": b64(id), "rawId": b64(id), "response": fields})
	if err != nil {
		t.Fatal(err)
	}
	return request{Ticket: o.Ticket, Credential: credential, Trust: true}
}

func TestRegisterLoginRecover(t *testing.T) {
	s, a := testService(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	post(t, s, "register/begin", "", request{}, 403)
	post(t, s, "register/begin", "one", request{}, 403)
	a.allow = true
	reg := response(t, key, begin(t, s, "register", "one", ""), true, 0, true)
	post(t, s, "register/finish", "two", reg, 403)
	post(t, s, "register/finish", "one", reg, 403)
	a.allow = true
	reg = response(t, key, begin(t, s, "register", "one", ""), true, 0, true)
	post(t, s, "register/finish", "one", reg, 200)
	post(t, s, "register/finish", "one", reg, 403)
	records, err := s.list(t.Context(), account)
	if err != nil || len(records) != 1 {
		t.Fatal("missing key")
	}
	login := response(t, key, begin(t, s, "login", "", ""), false, 1, true)
	w := post(t, s, "login/finish", "", login, 200)
	if a.login != records[0].ID || w.Header().Get("Set-Cookie") == "" {
		t.Fatal("session not established")
	}
	post(t, s, "login/finish", "", login, 403)
	post(t, s, "login/finish", "", response(t, key, begin(t, s, "login", "", "another"), false, 2, true), 403)
	post(t, s, "login/finish", "", response(t, key, begin(t, s, "login", "", ""), false, 2, false), 403)
	confirm := response(t, key, begin(t, s, "confirm", "one", ""), false, 2, true)
	post(t, s, "confirm/finish", "one", confirm, 200)
	if a.confirmed != "one" {
		t.Fatal("wrong session")
	}
	reset := response(t, key, begin(t, s, "recover", "", account), false, 3, true)
	reset.PIN = "724316"
	post(t, s, "recover/finish", "", reset, 200)
	if a.reset != a.login {
		t.Fatal("wrong recovery credential")
	}
	if _, err := s.db.Exec("UPDATE accounts SET state='suspended'"); err != nil {
		t.Fatal(err)
	}
	post(t, s, "login/finish", "", response(t, key, begin(t, s, "login", "", ""), false, 4, true), 403)
}
func TestInvalidOriginAndTime(t *testing.T) {
	s, _ := testService(t)
	if _, err := New(s.db, s.auth, "http://portal.example", "Portal"); err == nil {
		t.Fatal("insecure origin")
	}
	r := httptest.NewRequest("POST", origin+"/api/passkeys/login/begin", nil)
	r.Header.Set("Origin", "https://elsewhere.example")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("cross origin: %d", w.Code)
	}
	c := ceremony{action: "login"}
	c.data.Expires = time.Now().Add(-time.Second)
	ticket, err := s.put(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.take(ticket, "login"); ok {
		t.Fatal("expired challenge")
	}
}

type lookup struct{}

func (lookup) ByID(context.Context, string) (model.Account, error) {
	return model.Account{ID: account, State: "active"}, nil
}
func (lookup) ByClient(context.Context, int64) (model.Account, error) {
	return model.Account{}, errDenied
}

func TestSessionAndResetIntegration(t *testing.T) {
	s, a := testService(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a.allow = true
	reg := response(t, key, begin(t, s, "register", "one", ""), true, 0, true)
	post(t, s, "register/finish", "one", reg, 200)
	authService, err := auth.New(s.db, auth.Config{Lookup: lookup{}, Check: func(context.Context, string) (model.Client, error) { return model.Client{}, nil }, Pepper: bytes.Repeat([]byte{1}, 32), SessionKey: bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	s.auth = authService
	login := response(t, key, begin(t, s, "login", "", ""), false, 1, true)
	w := post(t, s, "login/finish", "", login, 200)
	result := w.Result()
	defer func() { _ = result.Body.Close() }()
	cookies := result.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "cs_session" || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("missing secure cookie")
	}
	raw := cookies[0].Value
	post(t, s, "register/begin", raw, request{}, 403)
	confirm := response(t, key, begin(t, s, "confirm", raw, ""), false, 2, true)
	post(t, s, "confirm/finish", raw, confirm, 200)
	post(t, s, "register/begin", raw, request{}, 200)
	post(t, s, "register/begin", raw, request{}, 403)
	if _, err = s.db.Exec("INSERT INTO passkeys (credential_id,account_id,created_at,payload) SELECT 'other',account_id,created_at,payload FROM passkeys"); err != nil {
		t.Fatal(err)
	}
	reset := response(t, key, begin(t, s, "recover", "", account), false, 3, true)
	reset.PIN = "724316"
	post(t, s, "recover/finish", "", reset, 200)
	if _, err := authService.Verify(t.Context(), raw); err == nil {
		t.Fatal("session survived recovery")
	}
	records, err := s.list(t.Context(), account)
	if err != nil || len(records) != 1 || records[0].ID == "other" {
		t.Fatal("wrong recovery key retention")
	}
	login = response(t, key, begin(t, s, "login", "", ""), false, 4, true)
	w = post(t, s, "login/finish", "", login, 200)
	next := w.Result()
	defer func() { _ = next.Body.Close() }()
	raw = next.Cookies()[0].Value
	listReq := httptest.NewRequest(http.MethodGet, origin+"/api/passkeys/list", nil)
	listReq.AddCookie(&http.Cookie{Name: "cs_session", Value: raw})
	w = httptest.NewRecorder()
	s.ServeHTTP(w, listReq)
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(records[0].ID)) || bytes.Contains(w.Body.Bytes(), []byte("publicKey")) {
		t.Fatal("unexpected list response")
	}
	post(t, s, "remove", raw, request{ID: records[0].ID}, 403)
	confirm = response(t, key, begin(t, s, "confirm", raw, ""), false, 5, true)
	post(t, s, "confirm/finish", raw, confirm, 200)
	post(t, s, "remove", raw, request{ID: records[0].ID}, 200)
	if _, err := authService.Verify(t.Context(), raw); err == nil {
		t.Fatal("linked session survived removal")
	}
	post(t, s, "login/finish", "", response(t, key, begin(t, s, "login", "", ""), false, 6, true), 403)
}
