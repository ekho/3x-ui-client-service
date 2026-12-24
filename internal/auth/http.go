package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

const cookieName = "cs_session"

func SetCookie(w http.ResponseWriter, raw string, trust bool) {
	c := &http.Cookie{Name: cookieName, Value: raw, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
	if trust {
		c.MaxAge = int(trustedMaxAge / time.Second)
	}
	if raw == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}
func (s *Service) SetCookie(w http.ResponseWriter, raw string, trust bool) { SetCookie(w, raw, trust) }

type request struct {
	Account, Key, PIN, NewPIN, Session, Purpose, Code string
	Trust                                             bool
}

func parse(w http.ResponseWriter, r *http.Request) (request, error) {
	var in request
	if r.Method != "POST" {
		return in, ErrDenied
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return in, ErrDenied
	}
	in.Account = strings.ToUpper(strings.TrimSpace(in.Account))
	return in, nil
}
func reply(w http.ResponseWriter, response any, err error) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var l limited
		if errors.As(err, &l) {
			w.Header().Set("Retry-After", strconv.FormatInt(l.wait, 10))
			w.WriteHeader(http.StatusTooManyRequests)
		} else {
			w.WriteHeader(http.StatusForbidden)
		}
		response = map[string]bool{"ok": false}
	} else if response == nil {
		response = map[string]bool{"ok": true}
	}
	_ = json.NewEncoder(w).Encode(response)
}

// AdminHandler is available only behind the caller's separate administrator middleware.
func (s *Service) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in, err := parse(w, r)
		if !s.cfg.Activation || err != nil || in.Account == "" {
			reply(w, nil, ErrDenied)
			return
		}
		switch r.URL.Path {
		case "/admin/issue":
			code, e := s.issue(r.Context(), in.Account, in.Purpose)
			reply(w, map[string]string{"code": code}, e)
		case "/admin/revoke":
			_, err = s.db.ExecContext(r.Context(), "DELETE FROM auth_codes WHERE account_id=$1 AND purpose=$2", in.Account, in.Purpose)
			reply(w, nil, err)
		default:
			http.NotFound(w, r)
		}
	})
}
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		path := r.URL.Path
		if path == "/api/auth/sessions" && r.Method == "GET" {
			user, err := s.identity(r)
			if err != nil {
				reply(w, nil, err)
				return
			}
			list, err := s.list(ctx, user)
			reply(w, map[string]any{"account": user.AccountID, "sessions": list}, err)
			return
		}
		in, err := parse(w, r)
		if err != nil {
			reply(w, nil, err)
			return
		}
		if in.Key != "" {
			if in.Account != "" || s.cfg.Resolve == nil {
				reply(w, nil, ErrDenied)
				return
			}
			in.Account, err = s.cfg.Resolve(ctx, in.Key)
			if err != nil {
				reply(w, nil, ErrDenied)
				return
			}
		}
		ip, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			ip = r.RemoteAddr
		}
		switch path {
		case "/api/auth/login":
			raw, e := s.loginPIN(ctx, in, ip)
			if e == nil {
				SetCookie(w, raw, in.Trust)
			}
			reply(w, map[string]any{"ok": true, "account": in.Account}, e)
		case "/api/auth/activate", "/api/auth/recover":
			err = s.redeem(ctx, in.Account, strings.TrimPrefix(path, "/api/auth/"), in.Code, in.PIN)
			reply(w, nil, err)
		case "/api/auth/logout":
			cookie, e := r.Cookie(cookieName)
			if e == nil {
				if user, e := s.Verify(ctx, cookie.Value); e == nil {
					_, err = s.db.ExecContext(ctx, "DELETE FROM auth_sessions WHERE id=$1", user.SessionID)
				}
			}
			SetCookie(w, "", false)
			reply(w, nil, err)
		default:
			user, e := s.identity(r)
			if e != nil {
				reply(w, nil, e)
				return
			}
			if path == "/api/auth/touch" {
				reply(w, nil, s.Touch(ctx, user))
				return
			}
			if path == "/api/auth/trust" {
				in.Account = user.AccountID
				raw, e := s.replaceSession(ctx, user, in, ip)
				if e == nil {
					SetCookie(w, raw, in.Trust)
				}
				reply(w, nil, e)
				return
			}
			reply(w, nil, s.modify(ctx, user, path, in, ip))
		}
	})
}
func (s *Service) identity(r *http.Request) (model.Identity, error) {
	c, e := r.Cookie(cookieName)
	if e != nil {
		return model.Identity{}, ErrDenied
	}
	user, e := s.Verify(r.Context(), c.Value)
	if e != nil {
		return model.Identity{}, e
	}
	return user, s.live(r.Context(), user.AccountID, "active")
}
func (s *Service) loginPIN(ctx context.Context, in request, ip string) (string, error) {
	if in.Account == "" || !digits(in.PIN, 6) {
		return "", ErrDenied
	}
	// Even unknown IDs consume the peer's failed attempt budget. Do not query
	// the panel for bad guesses. A token is only returned after a live check.
	raw, err := s.authenticate(ctx, in, ip)
	if err != nil {
		return "", err
	}
	if err = s.live(ctx, in.Account, "active"); err != nil {
		_, _ = s.db.ExecContext(ctx, "DELETE FROM auth_sessions WHERE token_hash=$1", mac(s.cfg.SessionKey, "session", raw))
		return "", err
	}
	return raw, nil
}
func (s *Service) authenticate(ctx context.Context, in request, ip string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.checkPIN(ctx, tx, in.Account, in.PIN, ip, s.now().Unix()); err != nil {
		return "", err
	}
	return s.insert(ctx, tx, in.Account, in.Trust, "")
}
func (s *Service) replaceSession(ctx context.Context, u model.Identity, in request, ip string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if in.Trust {
		if !digits(in.PIN, 6) {
			return "", ErrDenied
		}
		if err = s.checkPIN(ctx, tx, u.AccountID, in.PIN, ip, s.now().Unix()); err != nil {
			return "", err
		}
	}
	if !in.Trust {
		raw := token()
		max := expiry(s.now().Unix(), false)
		err = one(tx.ExecContext(ctx, "UPDATE auth_sessions SET trusted=FALSE,token_hash=$1,expires=CASE WHEN expires>$2 THEN $2 ELSE expires END,last_seen=$5 WHERE id=$3 AND account_id=$4", mac(s.cfg.SessionKey, "session", raw), max, u.SessionID, u.AccountID, s.now().Unix()))
		if err != nil {
			return "", err
		}
		return raw, tx.Commit()
	}
	if err = one(tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE account_id=$1 AND id=$2", u.AccountID, u.SessionID)); err != nil {
		return "", err
	}
	return s.insert(ctx, tx, u.AccountID, true, "")
}
func (s *Service) modify(ctx context.Context, u model.Identity, path string, in request, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now().Unix()
	if err = one(tx.ExecContext(ctx, "UPDATE auth_sessions SET last_seen=$1 WHERE id=$2 AND account_id=$3 AND expires>$1", now, u.SessionID, u.AccountID)); err != nil {
		return err
	}
	switch path {
	case "/api/auth/change", "/api/auth/confirm", "/api/auth/revoke":
	default:
		return ErrDenied
	}
	if path != "/api/auth/revoke" || in.Session == "" {
		if !digits(in.PIN, 6) {
			return ErrDenied
		}
		if err = s.checkPIN(ctx, tx, u.AccountID, in.PIN, ip, now); err != nil {
			return err
		}
	}
	switch path {
	case "/api/auth/change":
		if err = storePIN(ctx, tx, u.AccountID, in.NewPIN, s.cfg.Pepper); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM auth_codes WHERE account_id=$1", u.AccountID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE account_id=$1 AND id<>$2", u.AccountID, u.SessionID)
	case "/api/auth/confirm":
		_, err = tx.ExecContext(ctx, "UPDATE auth_sessions SET confirmed=$1,proof_until=$2 WHERE id=$3", now, now+60, u.SessionID)
	case "/api/auth/revoke":
		if in.Session == "" {
			_, err = tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE account_id=$1 AND id<>$2", u.AccountID, u.SessionID)
		} else {
			if now-u.ConfirmedAt.Unix() >= 300 || in.Session == u.SessionID {
				return ErrDenied
			}
			err = one(tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE account_id=$1 AND id=$2", u.AccountID, in.Session))
		}
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
