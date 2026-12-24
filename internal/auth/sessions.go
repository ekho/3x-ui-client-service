package auth

import (
	"context"
	"database/sql"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

func expiry(now int64, trust bool) int64 {
	if trust {
		return now + int64(trustedMaxAge/time.Second)
	}
	return now + int64(maxAge/time.Second)
}

func (s *Service) insert(ctx context.Context, tx *sql.Tx, id string, trust bool, passkey string) (string, error) {
	if err := state(ctx, tx, id, "active"); err != nil {
		return "", err
	}
	if err := clear(ctx, tx, id); err != nil {
		return "", err
	}
	now := s.now().Unix()
	if _, err := tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE expires<=$1 OR (trusted AND last_seen<=$2) OR (NOT trusted AND last_seen<=$3)", now, now-int64(trustedIdle/time.Second), now-int64(idle/time.Second)); err != nil {
		return "", err
	}
	label, _ := ctx.Value(browserKey{}).(string)
	raw := token()
	_, err := tx.ExecContext(ctx, `INSERT INTO auth_sessions(id,account_id,token_hash,created,confirmed,last_seen,expires,trusted,passkey_id,browser)
 VALUES($1,$2,$3,$4,$4,$4,$5,$6,$7,$8)`, token(), id, mac(s.cfg.SessionKey, "session", raw), now, expiry(now, trust), trust, passkey, label)
	if err != nil {
		return "", err
	}
	return raw, tx.Commit()
}
func hasKey(ctx context.Context, tx *sql.Tx, id, key string) error {
	if key == "" {
		return ErrDenied
	}
	var owner string
	return tx.QueryRowContext(ctx, "SELECT account_id FROM passkeys WHERE account_id=$1 AND credential_id=$2", id, key).Scan(&owner)
}

// Login is called after successful server-side WebAuthn verification.
func (s *Service) Login(ctx context.Context, id string, trust bool, passkeyID string) (string, error) {
	if err := s.live(ctx, id, "active"); err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err = hasKey(ctx, tx, id, passkeyID); err != nil {
		return "", err
	}
	return s.insert(ctx, tx, id, trust, passkeyID)
}
func (s *Service) reset(ctx context.Context, tx *sql.Tx, id, pin, keep string) error {
	if err := Suspend(ctx, tx, id, false); err != nil {
		return err
	}
	if err := clear(ctx, tx, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM passkeys WHERE account_id=$1 AND credential_id<>$2", id, keep); err != nil {
		return err
	}
	return storePIN(ctx, tx, id, pin, s.cfg.Pepper)
}

// ResetPIN retains only the credential used for WebAuthn recovery.
func (s *Service) ResetPIN(ctx context.Context, id, pin, keepPasskeyID string) error {
	if err := s.live(ctx, id, "active"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = state(ctx, tx, id, "active"); err != nil {
		return err
	}
	if err = hasKey(ctx, tx, id, keepPasskeyID); err != nil {
		return err
	}
	if err = s.reset(ctx, tx, id, pin, keepPasskeyID); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Service) RevokePasskey(ctx context.Context, id, key string) error {
	if key == "" {
		return ErrDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = one(tx.ExecContext(ctx, "DELETE FROM passkeys WHERE account_id=$1 AND credential_id=$2", id, key)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM auth_sessions WHERE account_id=$1 AND passkey_id=$2", id, key); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Service) RevokeAll(ctx context.Context, id, except string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM auth_sessions WHERE account_id=$1 AND id<>$2", id, except)
	return err
}

type session struct {
	Browser string `json:"browser"`
	ID      string `json:"id"`
	Current bool   `json:"current"`
	Trusted bool   `json:"trust"`
	Last    int64  `json:"lastSeen"`
	Expires int64  `json:"expires"`
	Created int64  `json:"created"`
}

func (v session) valid(now int64) bool {
	timeout := idle
	if v.Trusted {
		timeout = trustedIdle
	}
	return now < v.Expires && now-v.Last < int64(timeout/time.Second)
}
func (s *Service) list(ctx context.Context, user model.Identity) ([]session, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,trusted,last_seen,expires,created,browser FROM auth_sessions WHERE account_id=$1 ORDER BY last_seen DESC", user.AccountID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []session{}
	for rows.Next() {
		var item session
		if err = rows.Scan(&item.ID, &item.Trusted, &item.Last, &item.Expires, &item.Created, &item.Browser); err != nil {
			return nil, err
		}
		if item.valid(s.now().Unix()) {
			item.Current = item.ID == user.SessionID
			items = append(items, item)
		}
	}
	return items, rows.Err()
}

// Verify never extends a session. Only explicit user activity resets the idle timer.
func (s *Service) Verify(ctx context.Context, raw string) (model.Identity, error) {
	var item session
	var user model.Identity
	if len(raw) != 43 {
		return user, ErrDenied
	}
	now := s.now()
	digest := mac(s.cfg.SessionKey, "session", raw)
	prev := digest
	if len(s.cfg.PreviousSessionKey) > 0 && now.Before(s.cfg.PreviousSessionUntil) {
		prev = mac(s.cfg.PreviousSessionKey, "session", raw)
	}
	var confirmed int64
	err := s.db.QueryRowContext(ctx, `SELECT a.id,b.id,b.confirmed,b.trusted,b.last_seen,b.expires FROM auth_sessions b JOIN accounts a ON a.id=b.account_id
 WHERE a.state='active' AND b.token_hash IN ($1,$2)`, digest, prev).Scan(&user.AccountID, &user.SessionID, &confirmed, &item.Trusted, &item.Last, &item.Expires)
	if err != nil || !item.valid(now.Unix()) {
		return model.Identity{}, ErrDenied
	}
	user.ConfirmedAt = time.Unix(confirmed, 0)
	return user, nil
}

// Confirm marks a successful WebAuthn challenge in an existing session.
func (s *Service) Confirm(ctx context.Context, cookie string) error {
	user, err := s.Verify(ctx, cookie)
	if err != nil {
		return err
	}
	now := s.now().Unix()
	return one(s.db.ExecContext(ctx, "UPDATE auth_sessions SET confirmed=$1, last_seen=$1, proof_until=$2 WHERE id=$3 AND account_id=$4", now, now+60, user.SessionID, user.AccountID))
}

// Consume atomically redeems a fresh explicit confirmation exactly once.
func (s *Service) Consume(ctx context.Context, user model.Identity) error {
	return one(s.db.ExecContext(ctx, "UPDATE auth_sessions SET proof_until=0 WHERE id=$1 AND account_id=$2 AND proof_until>$3 AND expires>$3", user.SessionID, user.AccountID, s.now().Unix()))
}
func (s *Service) Touch(ctx context.Context, user model.Identity) error {
	return one(s.db.ExecContext(ctx, "UPDATE auth_sessions SET last_seen=$1 WHERE id=$2 AND account_id=$3 AND expires>$1", s.now().Unix(), user.SessionID, user.AccountID))
}

// CheckActive confirms current panel ownership before privileged actions.
func (s *Service) CheckActive(ctx context.Context, id string) error { return s.live(ctx, id, "active") }
