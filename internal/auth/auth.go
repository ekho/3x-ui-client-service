// Package auth stores credentials and sessions for the web cabinet.
// The caller supplies live panel checks, verified peer addresses and CSRF protection.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
	"golang.org/x/crypto/argon2"
)

const (
	maxAge        = 12 * time.Hour
	trustedMaxAge = 30 * 24 * time.Hour
	idle          = 30 * time.Minute
	trustedIdle   = 14 * 24 * time.Hour
)

var ErrDenied = errors.New("authentication denied")

type Config struct {
	Lookup                                             model.Lookup
	Check                                              func(context.Context, string) (model.Client, error)
	Resolve                                            func(context.Context, string) (string, error)
	Pepper, OTPKey, SessionKey                         []byte
	PreviousPepper, PreviousSessionKey, PreviousOTPKey []byte
	PreviousSessionUntil, PreviousOTPUntil             time.Time
	Activation                                         bool
}
type Service struct {
	db  *sql.DB
	cfg Config
	now func() time.Time
	// Only a single writer is supported. Serialize costly PIN operations and
	// one-time redemptions; recheck account and session state in the transaction.
	mu sync.Mutex
}

func New(db *sql.DB, c Config) (*Service, error) {
	if db == nil || c.Lookup == nil || c.Check == nil {
		return nil, errors.New("auth: missing account service")
	}
	for _, key := range [][]byte{c.Pepper, c.SessionKey} {
		if len(key) < 32 {
			return nil, errors.New("auth: invalid key length")
		}
	}
	if c.Activation && len(c.OTPKey) < 32 {
		return nil, errors.New("auth: invalid activation key")
	}
	for _, key := range [][]byte{c.PreviousPepper, c.PreviousOTPKey, c.PreviousSessionKey} {
		if len(key) != 0 && len(key) < 32 {
			return nil, errors.New("auth: invalid previous key")
		}
	}
	return &Service{db: db, cfg: c, now: time.Now}, nil
}

func token() string {
	var buf [32]byte
	rand.Read(buf[:])
	return base64.RawURLEncoding.EncodeToString(buf[:])
}
func mac(key []byte, scope, raw string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(scope + "\x00" + raw))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
func equal(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }
func digits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
func validPIN(pin string) bool {
	if !digits(pin, 6) || pin[:3] == pin[3:] || strings.Repeat(pin[:2], 3) == pin {
		return false
	}
	return !strings.Contains("0123456789012345", pin) && !strings.Contains("9876543210987654", pin)
}
func derive(pin, salt string, key []byte) string {
	v := argon2.IDKey([]byte(mac(key, "pin", pin)), []byte(salt), 2, 19*1024, 1, 32)
	return base64.RawURLEncoding.EncodeToString(v)
}
func storePIN(ctx context.Context, tx *sql.Tx, id, pin string, key []byte) error {
	if !validPIN(pin) {
		return ErrDenied
	}
	salt := token()
	_, err := tx.ExecContext(ctx, `INSERT INTO auth_credentials(account_id,salt,pin_hash,pepper_id) VALUES($1,$2,$3,$4)
 ON CONFLICT(account_id) DO UPDATE SET salt=excluded.salt,pin_hash=excluded.pin_hash,pepper_id=excluded.pepper_id`, id, salt, derive(pin, salt, key), mac(key, "pepper-id", ""))
	return err
}
func one(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrDenied
	}
	return nil
}
func state(ctx context.Context, tx *sql.Tx, id, want string) error {
	var st string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM accounts WHERE id=$1", id).Scan(&st); err != nil {
		return err
	}
	if st != want {
		return ErrDenied
	}
	return nil
}

// Suspend runs in the cabinet transaction. Purge permanently removes credentials.
func Suspend(ctx context.Context, tx *sql.Tx, id string, purge bool) error {
	tables := []string{"auth_sessions", "auth_codes"}
	if purge {
		tables = append(tables, "auth_credentials", "auth_attempts", "passkeys")
	}
	for _, t := range tables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t+" WHERE account_id=$1", id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) live(ctx context.Context, id, st string) error {
	a, err := s.cfg.Lookup.ByID(ctx, id)
	if err != nil || a.State != st || a.ID != id {
		return ErrDenied
	}
	_, err = s.cfg.Check(ctx, id)
	return err
}

type limited struct{ wait int64 }

func (l limited) Error() string { return "try again later" }
func delay(n int) int64 {
	switch {
	case n < 4:
		return 0
	case n <= 5:
		return 30
	case n <= 7:
		return 300
	case n <= 9:
		return 1800
	default:
		return 10800
	}
}

func (s *Service) checkPIN(ctx context.Context, tx *sql.Tx, id, pin, ip string, now int64) error {
	source := mac(s.cfg.SessionKey, "ip", ip)
	if _, err := tx.ExecContext(ctx, "DELETE FROM auth_ip_failures WHERE failed<=$1", now-900); err != nil {
		return err
	}
	var count int
	var oldest int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(MIN(failed),0) FROM auth_ip_failures WHERE source_hash=$1", source).Scan(&count, &oldest); err != nil {
		return err
	}
	if count >= 30 {
		return limited{oldest + 900 - now}
	}
	var failures int
	var last, next int64
	err := tx.QueryRowContext(ctx, "SELECT failures,last_failure,retry_after FROM auth_attempts WHERE account_id=$1", id).Scan(&failures, &last, &next)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if next > now {
		return limited{next - now}
	}
	if now-last >= 86400 {
		failures = 0
	}
	var salt, expected, version string
	err = tx.QueryRowContext(ctx, `SELECT salt,pin_hash,pepper_id FROM auth_credentials JOIN accounts ON accounts.id=auth_credentials.account_id WHERE account_id=$1 AND state='active'`, id).Scan(&salt, &expected, &version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	known := err == nil
	key := s.cfg.Pepper
	old := known && version != mac(key, "pepper-id", "")
	if old {
		key = s.cfg.PreviousPepper
		if len(key) == 0 || version != mac(key, "pepper-id", "") {
			return ErrDenied
		}
	}
	if !known {
		salt = token()
	}
	if !equal(derive(pin, salt, key), expected) || !known {
		if _, err := tx.ExecContext(ctx, "INSERT INTO auth_ip_failures(source_hash,failed) VALUES($1,$2)", source, now); err != nil {
			return err
		}
		failures++
		if known {
			_, err = tx.ExecContext(ctx, `INSERT INTO auth_attempts(account_id,failures,last_failure,retry_after) VALUES($1,$2,$3,$4)
 ON CONFLICT(account_id) DO UPDATE SET failures=excluded.failures,last_failure=excluded.last_failure,retry_after=excluded.retry_after`, id, failures, now, now+delay(failures))
			if err != nil {
				return err
			}
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		if delay(failures) > 0 {
			return limited{delay(failures)}
		}
		return ErrDenied
	}
	if old {
		if err = storePIN(ctx, tx, id, pin, s.cfg.Pepper); err != nil {
			return err
		}
	}
	return clear(ctx, tx, id)
}
func clear(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM auth_attempts WHERE account_id=$1", id)
	return err
}

func (s *Service) issue(ctx context.Context, id, purpose string) (string, error) {
	if !s.cfg.Activation {
		return "", ErrDenied
	}
	st := "active"
	switch purpose {
	case "activate":
		st = "pending"
	case "recover":
	default:
		return "", ErrDenied
	}
	if err := s.live(ctx, id, st); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err = state(ctx, tx, id, st); err != nil {
		return "", err
	}
	n, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return "", err
	}
	code := fmt.Sprintf("%08d", n)
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_codes(account_id,purpose,digest,attempts,expires) VALUES($1,$2,$3,0,$4)
 ON CONFLICT(account_id) DO UPDATE SET purpose=excluded.purpose,digest=excluded.digest,attempts=0,expires=excluded.expires`, id, purpose, mac(s.cfg.OTPKey, "otp:"+purpose+":"+id, code), s.now().Unix()+900)
	if err != nil {
		return "", err
	}
	return code, tx.Commit()
}

func (s *Service) redeem(ctx context.Context, id, purpose, code, pin string) error {
	if !s.cfg.Activation || !validPIN(pin) || !digits(code, 8) {
		return ErrDenied
	}
	st := "active"
	if purpose == "activate" {
		st = "pending"
	} else if purpose != "recover" {
		return ErrDenied
	}
	if err := s.live(ctx, id, st); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = state(ctx, tx, id, st); err != nil {
		return err
	}
	now := s.now()
	var digest string
	err = tx.QueryRowContext(ctx, `UPDATE auth_codes SET attempts=attempts+1 WHERE account_id=$1 AND purpose=$2 AND expires>$3 AND attempts<5 RETURNING digest`, id, purpose, now.Unix()).Scan(&digest)
	if err != nil {
		return ErrDenied
	}
	scope := "otp:" + purpose + ":" + id
	previousValid := len(s.cfg.PreviousOTPKey) > 0 && now.Before(s.cfg.PreviousOTPUntil) && equal(mac(s.cfg.PreviousOTPKey, scope, code), digest)
	if !equal(mac(s.cfg.OTPKey, scope, code), digest) && !previousValid {
		if err = tx.Commit(); err != nil {
			return err
		}
		return ErrDenied
	}
	if st == "pending" {
		if err = one(tx.ExecContext(ctx, "UPDATE accounts SET state='active',resume_state='active' WHERE id=$1 AND state='pending'", id)); err != nil {
			return err
		}
	}
	if err = s.reset(ctx, tx, id, pin, ""); err != nil {
		return err
	}
	return tx.Commit()
}
