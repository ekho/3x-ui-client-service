// Package subscriptions coordinates fail-closed rotation with durable, resumable
// requests. The panel remains authoritative for actual access.
package subscriptions

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"sync"
	"time"

	"github.com/ekho/client-service/internal/model"
)

// Verifier must provide independent evidence for every affected node.
// Preflight checks availability and captures old protocol credentials, routing
// and allocation metadata. Verify tests both denial of old and acceptance of
// new credentials, including non-UUID protocols, views and feed formats.
// Panel readback alone cannot fulfill this contract.
type Verifier interface {
	Preflight(context.Context, model.Client) ([]byte, error)
	Verify(context.Context, model.Client, model.Client, []byte) error
}

type writer interface {
	ReplaceLink(context.Context, model.Client, string) error
	VerifyLink(context.Context, string) error
	ReplaceKeys(context.Context, model.Client, string) error
}
type Config struct {
	DB        *sql.DB
	Panel     model.Panel
	Sessions  model.Sessions
	Live      func(context.Context, string) (model.Client, error)
	Key       []byte
	Version   string
	Previous  map[string][]byte
	Verifier  Verifier
	OnRotated func(context.Context, *sql.Tx, string, string) error
}
type Service struct {
	Config
	keys map[string]cipher.AEAD
	wake chan struct{}
}

var (
	errPending     = errors.New("rotation awaiting verification")
	errUnavailable = errors.New("rotation unavailable")
	errConfirm     = errors.New("fresh confirmation required")
	locks          [256]sync.Mutex
	seed           = maphash.MakeSeed()
)

// Lock serializes device mutations and rotation in the single running service.
// Pending requests also block mutations between attempts and across restarts.
func Lock(id string) func() {
	mu := &locks[maphash.String(seed, id)%uint64(len(locks))]
	mu.Lock()
	return mu.Unlock
}
func Pending(ctx context.Context, db *sql.DB, id string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM subscription_operations WHERE account_id=$1 AND status='pending'", id).Scan(&n)
	return n != 0, err
}

func New(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Panel == nil || cfg.Sessions == nil || cfg.Live == nil || cfg.Version == "" {
		return nil, errUnavailable
	}
	s := &Service{Config: cfg, keys: map[string]cipher.AEAD{}, wake: make(chan struct{}, 1)}
	add := func(v string, k []byte) error {
		if len(k) != 32 || v == "" || s.keys[v] != nil {
			return errUnavailable
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return err
		}
		a, err := cipher.NewGCMWithRandomNonce(b)
		if err != nil {
			return err
		}
		s.keys[v] = a
		return nil
	}
	if err := add(cfg.Version, cfg.Key); err != nil {
		return nil, err
	}
	for v, k := range cfg.Previous {
		if err := add(v, k); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type request struct {
	Before               model.Client
	SubID, UUID, Session string
	Proof                []byte
	Devices              []model.Device
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func digest(raw string) string { v := sha256.Sum256([]byte(raw)); return hex.EncodeToString(v[:]) }

type confirmation interface {
	Consume(context.Context, model.Identity) error
}

func (s *Service) available() bool {
	_, ok := s.Panel.(writer)
	_, confirms := s.Sessions.(confirmation)
	return ok && confirms && s.Verifier != nil
}

// begin never writes to the panel. Resubmission reuses the saved request.
func (s *Service) begin(ctx context.Context, id model.Identity) error {
	if !s.available() {
		return errUnavailable
	}
	defer Lock(id.AccountID)()
	var previous int64
	var status string
	err := s.DB.QueryRowContext(ctx, "SELECT status,confirmed_at FROM subscription_operations WHERE account_id=$1", id.AccountID).Scan(&status, &previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return errUnavailable
	}
	if status == "pending" {
		return nil
	}
	if d := time.Since(id.ConfirmedAt); d < 0 || d > time.Minute || id.ConfirmedAt.Unix() <= previous {
		return errConfirm
	}
	if s.Sessions.(confirmation).Consume(ctx, id) != nil {
		return errConfirm
	}
	c, err := s.Live(ctx, id.AccountID)
	if err != nil || !c.Enabled || c.ID <= 0 || c.UUID == "" || c.SubID == "" || c.Email == "" {
		return errUnavailable
	}
	evidence, err := s.Verifier.Preflight(ctx, c)
	if err != nil || len(evidence) == 0 {
		return errUnavailable
	}
	devices, err := s.Panel.Devices(ctx, c.Email)
	if err != nil {
		return errUnavailable
	}
	var token [16]byte
	rand.Read(token[:])
	op := request{Before: c, SubID: hex.EncodeToString(token[:]), UUID: newUUID(), Session: id.SessionID, Proof: evidence, Devices: devices}
	body, err := json.Marshal(op)
	if err != nil {
		return errUnavailable
	}
	enc := s.keys[s.Version].Seal(nil, nil, body, []byte(id.AccountID))
	result, err := s.DB.ExecContext(ctx, `INSERT INTO subscription_operations(account_id,status,version,payload,confirmed_at,started_at)
 VALUES($1,'pending',$2,$3,$4,$5)
 ON CONFLICT(account_id) DO UPDATE SET status='pending',version=excluded.version,payload=excluded.payload,
 confirmed_at=excluded.confirmed_at,started_at=excluded.started_at
 WHERE subscription_operations.status='complete' AND subscription_operations.confirmed_at<excluded.confirmed_at`,
		id.AccountID, s.Version, base64.RawStdEncoding.EncodeToString(enc), id.ConfirmedAt.Unix(), time.Now().Unix())
	if err != nil {
		return errUnavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errUnavailable
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func (s *Service) load(ctx context.Context, id string) (request, error) {
	var v, encoded string
	var op request
	if err := s.DB.QueryRowContext(ctx, "SELECT version,payload FROM subscription_operations WHERE account_id=$1 AND status='pending'", id).Scan(&v, &encoded); err != nil {
		return op, err
	}
	a := s.keys[v]
	if a == nil {
		return op, errPending
	}
	enc, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return op, errPending
	}
	plain, err := a.Open(nil, nil, enc, []byte(id))
	if err != nil {
		return op, errPending
	}
	err = json.Unmarshal(plain, &op)
	return op, err
}

func (op request) consistent(c model.Client) bool {
	b := op.Before
	return c.Enabled && c.ID == b.ID && c.Email == b.Email && c.CreatedAt == b.CreatedAt && c.Group == b.Group &&
		c.Total == b.Total && c.Expiry == b.Expiry && c.LimitHWID == b.LimitHWID && c.LimitIP == b.LimitIP &&
		c.Upload >= b.Upload && c.Download >= b.Download
}

func (s *Service) resume(ctx context.Context, id string) error {
	if !s.available() {
		return errUnavailable
	}
	defer Lock(id)()
	op, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	var state string
	if err = s.DB.QueryRowContext(ctx, `SELECT a.state FROM accounts a JOIN subscriptions b ON a.id=b.account_id
 WHERE a.id=$1 AND b.client_id=$2 AND b.email=$3 AND b.sub_id_hash=$4 AND b.uuid_hash=$5`,
		id, op.Before.ID, op.Before.Email, digest(op.Before.SubID), digest(op.Before.UUID)).Scan(&state); err != nil || state != "active" {
		return errPending
	}
	w := s.Panel.(writer)
	read := func() (model.Client, error) {
		c, e := s.Panel.Get(ctx, op.Before.Email)
		if e != nil || !op.consistent(c) {
			return model.Client{}, errPending
		}
		return c, nil
	}
	current, err := read()
	if err != nil {
		return err
	}
	if current.SubID == op.Before.SubID && current.UUID == op.Before.UUID {
		// Do not revoke sessions created by the owner while waiting for
		// verification of a link that has already been replaced.
		if err = s.Sessions.RevokeAll(ctx, id, op.Session); err != nil {
			return errPending
		}
		// Even on an ambiguous API timeout, read first; never generate a second key.
		_ = w.ReplaceLink(ctx, current, op.SubID)
		current, err = read()
		if err != nil {
			return err
		}
	}
	if current.SubID != op.SubID || w.VerifyLink(ctx, op.Before.SubID) != nil {
		return errPending
	}
	if current.UUID == op.Before.UUID {
		_ = w.ReplaceKeys(ctx, current, op.UUID)
		current, err = read()
		if err != nil {
			return err
		}
	}
	if current.UUID != op.UUID || current.SubID != op.SubID {
		return errPending
	}
	if err = s.clearDevices(ctx, op); err != nil {
		return err
	}
	if err = s.Verifier.Verify(ctx, op.Before, current, op.Proof); err != nil {
		return errPending
	}
	final, err := read()
	if err != nil || final.UUID != op.UUID || final.SubID != op.SubID || w.VerifyLink(ctx, op.Before.SubID) != nil {
		return errPending
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `UPDATE subscriptions SET sub_id_hash=$1,uuid_hash=$2,synced_at=$3
 WHERE account_id=$4 AND client_id=$5 AND sub_id_hash=$6 AND uuid_hash=$7 AND EXISTS(SELECT 1 FROM accounts WHERE id=$8 AND state='active')`,
		digest(op.SubID), digest(op.UUID), time.Now().Unix(), id, op.Before.ID, digest(op.Before.SubID), digest(op.Before.UUID), id)
	if err != nil {
		return err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return errPending
	}
	if s.OnRotated != nil {
		if err = s.OnRotated(ctx, tx, id, "rotated"); err != nil {
			return err
		}
	}
	result, err = tx.ExecContext(ctx, "UPDATE subscription_operations SET status='complete',payload='' WHERE account_id=$1 AND status='pending'", id)
	if err != nil {
		return err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return errPending
	}
	return tx.Commit()
}

func (s *Service) clearDevices(ctx context.Context, op request) error {
	// Never unlink a registration created after this request, or an admin block.
	for _, old := range op.Devices {
		if old.Blocked {
			continue
		}
		rows, err := s.Panel.Devices(ctx, op.Before.Email)
		if err != nil {
			return errPending
		}
		for _, row := range rows {
			if row.ID != old.ID || row.Blocked {
				continue
			}
			if row.ID <= 0 || row.FirstSeen != old.FirstSeen || row.Fingerprint != old.Fingerprint {
				return errPending
			}
			if s.Panel.Unlink(ctx, op.Before.Email, row.ID) != nil {
				return errPending
			}
		}
	}
	rows, err := s.Panel.Devices(ctx, op.Before.Email)
	if err != nil {
		return errPending
	}
	for _, row := range rows {
		if !row.Blocked {
			return errPending
		}
	}
	return nil
}
