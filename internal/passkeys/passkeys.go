// Package passkeys serves discoverable, user-verified WebAuthn credentials.
package passkeys

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type Auth interface {
	Verify(context.Context, string) (model.Identity, error)
	CheckActive(context.Context, string) error
	Login(context.Context, string, bool, string) (string, error)
	Confirm(context.Context, string) error
	Consume(context.Context, model.Identity) error
	ResetPIN(context.Context, string, string, string) error
	RevokePasskey(context.Context, string, string) error
	SetCookie(http.ResponseWriter, string, bool)
}

type Service struct {
	db      *sql.DB
	auth    Auth
	wa      *webauthn.WebAuthn
	origin  string
	mu      sync.Mutex
	pending map[string]ceremony
}

type ceremony struct {
	action, account, session string
	data                     webauthn.SessionData
}

type user struct {
	id   string
	keys webauthn.Credentials
}

func (u user) WebAuthnID() []byte                         { return []byte(u.id) }
func (u user) WebAuthnName() string                       { return u.id }
func (u user) WebAuthnDisplayName() string                { return u.id }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func New(db *sql.DB, sessions Auth, origin, title string) (*Service, error) {
	origin = strings.TrimSuffix(origin, "/")
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost")) {
		return nil, errors.New("invalid WebAuthn origin")
	}
	timeout := webauthn.TimeoutConfig{Timeout: 2 * time.Minute, Enforce: true}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: title, RPOrigins: []string{origin},
		RPTopOriginVerificationMode: protocol.TopOriginAutoVerificationMode,
		AuthenticatorSelection:      protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
		Timeouts:                    webauthn.TimeoutsConfig{Registration: timeout, Login: timeout},
	})
	if err != nil {
		return nil, err
	}
	return &Service{db: db, auth: sessions, wa: wa, origin: origin, pending: make(map[string]ceremony)}, nil
}

// Challenges are never restored from a backup. A restart simply requires a new
// ceremony. Each ticket can be consumed once, including failed attempts.
func (s *Service) put(c ceremony) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, p := range s.pending {
		if !p.data.Expires.After(now) {
			delete(s.pending, id)
		}
	}
	if len(s.pending) >= 1024 {
		return "", errors.New("too many pending challenges")
	}
	ticket := rand.Text()
	s.pending[ticket] = c
	return ticket, nil
}
func (s *Service) take(id, action string) (ceremony, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.pending[id]
	delete(s.pending, id)
	return c, ok && c.action == action && c.data.Expires.After(time.Now())
}

type request struct {
	Account    string          `json:"account"`
	Ticket     string          `json:"ticket"`
	Credential json.RawMessage `json:"credential"`
	Trust      bool            `json:"trust"`
	PIN        string          `json:"pin"`
	ID         string          `json:"id"`
}

var errDenied = errors.New("passkey verification failed")

func (s *Service) identity(r *http.Request, fresh bool) (model.Identity, error) {
	cookie, err := r.Cookie("cs_session")
	if err != nil {
		return model.Identity{}, errDenied
	}
	v, err := s.auth.Verify(r.Context(), cookie.Value)
	if err != nil || v.AccountID == "" || v.SessionID == "" || (fresh && time.Since(v.ConfirmedAt) > 5*time.Minute) {
		return model.Identity{}, errDenied
	}
	return v, s.auth.CheckActive(r.Context(), v.AccountID)
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/api/passkeys/list" {
		v, err := s.identity(r, false)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		records, err := s.list(r.Context(), v.AccountID)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(records)
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Origin") != s.origin {
		w.WriteHeader(403)
		return
	}
	var in request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&in); err != nil || len(in.Account) > 64 {
		w.WriteHeader(400)
		return
	}
	if r.URL.Path == "/api/passkeys/remove" {
		v, err := s.identity(r, true)
		if err != nil || in.ID == "" || s.auth.Consume(r.Context(), v) != nil || s.auth.RevokePasskey(r.Context(), v.AccountID, in.ID) != nil {
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		return
	}
	action, phase, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/passkeys/"), "/")
	if !ok || (action != "login" && action != "register" && action != "recover" && action != "confirm") {
		w.WriteHeader(404)
		return
	}
	switch phase {
	case "begin":
		options, err := s.begin(r, action, in.Account)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(options)
	case "finish":
		account, err := s.finish(w, r, action, in)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "account": account})
	default:
		w.WriteHeader(404)
	}
}

func (s *Service) begin(r *http.Request, action, account string) (any, error) {
	c := ceremony{action: action, account: account}
	if action == "register" || action == "confirm" {
		v, err := s.identity(r, action == "register")
		if err != nil {
			return nil, err
		}
		if action == "register" && s.auth.Consume(r.Context(), v) != nil {
			return nil, errDenied
		}
		c.account, c.session = v.AccountID, v.SessionID
	}
	var options any
	if action == "register" {
		u, err := s.load(r.Context(), c.account)
		if err != nil {
			return nil, err
		}
		registration, data, err := s.wa.BeginRegistration(u,
			webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
			webauthn.WithExclusions(u.keys.CredentialDescriptors()))
		if err != nil {
			return nil, err
		}
		c.data, options = *data, registration.Response
	} else {
		// The same response for every account prevents credential enumeration.
		assertion, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			return nil, err
		}
		c.data, options = *data, assertion.Response
	}
	ticket, err := s.put(c)
	return map[string]any{"ticket": ticket, "publicKey": options}, err
}

func (s *Service) finish(w http.ResponseWriter, r *http.Request, action string, in request) (string, error) {
	c, ok := s.take(in.Ticket, action)
	if !ok {
		return "", errDenied
	}
	if c.session != "" {
		v, err := s.identity(r, action == "register")
		if err != nil || c.session != v.SessionID || c.account != v.AccountID {
			return "", errDenied
		}
	}
	ctx := r.Context()
	if action == "register" {
		return c.account, s.register(ctx, c, in.Credential)
	}
	account, id, err := s.assert(ctx, c, in.Credential)
	if err != nil {
		return "", err
	}
	switch action {
	case "recover":
		err = s.auth.ResetPIN(ctx, account, in.PIN, id)
	case "confirm":
		cookie, e := r.Cookie("cs_session")
		if e != nil {
			return "", errDenied
		}
		err = s.auth.Confirm(ctx, cookie.Value)
	case "login":
		token, e := s.auth.Login(ctx, account, in.Trust, id)
		if e != nil {
			return "", e
		}
		s.auth.SetCookie(w, token, in.Trust)
	default:
		return "", errDenied
	}
	return account, err
}

func (s *Service) register(ctx context.Context, c ceremony, raw []byte) error {
	response, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return err
	}
	u, err := s.load(ctx, c.account)
	if err != nil {
		return err
	}
	credential, err := s.wa.CreateCredential(u, c.data, response)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	return changed(s.db.ExecContext(ctx, `INSERT INTO passkeys (credential_id,account_id,payload,created_at)
 SELECT $1,a.id,$2,$3 FROM accounts a JOIN auth_sessions b ON b.account_id=a.id
 WHERE a.id=$4 AND a.state='active' AND b.id=$5 AND b.expires>$3`,
		base64.RawURLEncoding.EncodeToString(credential.ID), string(payload), time.Now().Unix(), c.account, c.session))
}

func (s *Service) assert(ctx context.Context, c ceremony, raw []byte) (string, string, error) {
	response, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return "", "", err
	}
	var old string
	lookup := func(rawID, handle []byte) (webauthn.User, error) {
		if len(handle) > 64 || (c.account != "" && c.account != string(handle)) {
			return nil, errDenied
		}
		err := s.db.QueryRowContext(ctx, `SELECT p.payload FROM passkeys p JOIN accounts a ON p.account_id=a.id
 WHERE a.state='active' AND p.account_id=$1 AND p.credential_id=$2`, string(handle), base64.RawURLEncoding.EncodeToString(rawID)).Scan(&old)
		if err != nil {
			return nil, err
		}
		var key webauthn.Credential
		if err = json.Unmarshal([]byte(old), &key); err != nil {
			return nil, err
		}
		return user{string(handle), webauthn.Credentials{key}}, nil
	}
	owner, key, err := s.wa.ValidatePasskeyLogin(lookup, c.data, response)
	if err != nil || key.Authenticator.CloneWarning {
		return "", "", errDenied
	}
	account, id := string(owner.WebAuthnID()), base64.RawURLEncoding.EncodeToString(key.ID)
	payload, err := json.Marshal(key)
	if err != nil {
		return "", "", err
	}
	// Update the signature counter only if this exact credential still exists.
	err = changed(s.db.ExecContext(ctx, `UPDATE passkeys SET payload=$1 WHERE credential_id=$2 AND account_id=$3 AND payload=$4`, string(payload), id, account, old))
	return account, id, err
}

func changed(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errDenied
	}
	return nil
}

func (s *Service) load(ctx context.Context, account string) (user, error) {
	u := user{id: account}
	rows, err := s.db.QueryContext(ctx, "SELECT payload FROM passkeys WHERE account_id=$1", account)
	if err != nil {
		return user{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return user{}, err
		}
		var key webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &key); err != nil {
			return user{}, err
		}
		u.keys = append(u.keys, key)
	}
	return u, rows.Err()
}

type record struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"createdAt"`
}

func (s *Service) list(ctx context.Context, account string) ([]record, error) {
	records := []record{}
	rows, err := s.db.QueryContext(ctx, "SELECT credential_id,created_at FROM passkeys WHERE account_id=$1 ORDER BY created_at,credential_id", account)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var record record
		if err := rows.Scan(&record.ID, &record.CreatedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}
