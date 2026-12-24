// Package cabinet reconciles a single panel with locally owned user accounts.
package cabinet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/ekho/client-service/internal/model"
)

var (
	ErrDenied   = errors.New("cabinet access unavailable")
	ErrSnapshot = errors.New("incomplete or ambiguous panel snapshot")
)

const (
	Pending     = "pending"
	Active      = "active"
	Suspended   = "suspended"
	Quarantined = "quarantined"
	Archived    = "archived"
	Deleted     = "deleted"
	Rotated     = "rotated"
)

type Service struct {
	db    *sql.DB
	panel model.Panel
	mu    sync.Mutex
	now   func() time.Time
	// Configure before starting the first sync. Only real user subscriptions
	// should be eligible. A service identity must never receive a login.
	Eligible func(model.Client) bool
	// OnLifecycle runs in the sync transaction. Remove credentials on archive
	// and enqueue any remote cleanup on deletion. Do not make network calls here.
	OnLifecycle func(ctx context.Context, tx *sql.Tx, accountID, event string) error
}

func New(db *sql.DB, panel model.Panel) *Service {
	return &Service{db: db, panel: panel, now: time.Now}
}

var _ model.Lookup = (*Service)(nil)

func newID() string {
	const digits = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var b [12]byte
	rand.Read(b[:])
	for i, v := range b {
		b[i] = digits[v&31]
	}
	return string(b[:4]) + "-" + string(b[4:8]) + "-" + string(b[8:])
}

func fingerprint(v string) string {
	if v == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

type binding struct {
	model.Account
	generation               int64
	uuidHash, resume, reason string
	missing, scans, archived int64
}

const projection = `SELECT a.id,a.state,a.created_at,s.client_id,s.client_created_at,
 s.email,s.sub_id_hash,s.uuid_hash,a.resume_state,a.hold_reason,a.missing_since,a.missing_scans,a.archived_at
 FROM accounts a JOIN subscriptions s ON a.id=s.account_id`

type scanner interface{ Scan(...any) error }

func readBinding(row scanner) (binding, error) {
	var b binding
	var created int64
	err := row.Scan(&b.ID, &b.State, &created, &b.ClientID, &b.generation, &b.Email, &b.SubIDHash, &b.uuidHash,
		&b.resume, &b.reason, &b.missing, &b.scans, &b.archived)
	if err != nil {
		return binding{}, err
	}
	b.CreatedAt = time.Unix(created, 0).UTC()
	return b, nil
}

func (s *Service) ByID(ctx context.Context, id string) (model.Account, error) {
	b, err := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	return b.Account, err
}

func (s *Service) ByClient(ctx context.Context, id int64) (model.Account, error) {
	b, err := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE s.client_id=$1", id))
	return b.Account, err
}

func (s *Service) eligible(c model.Client) bool {
	return c.ID > 0 && c.SubID != "" && c.Email != "" && (s.Eligible == nil || s.Eligible(c))
}

func (b binding) matches(c model.Client) bool {
	if c.ID != b.ClientID {
		return false
	}
	if b.generation > 0 && b.generation != c.CreatedAt {
		return false
	}
	// A number or name alone cannot establish continuity after deletion.
	// Even creation timestamps may collide. Require continuity of one secret.
	return (b.uuidHash != "" && b.uuidHash == fingerprint(c.UUID)) ||
		(b.SubIDHash != "" && b.SubIDHash == fingerprint(c.SubID))
}

// Check validates an active or pending account against a fresh panel read.
// The caller must not authorize actions solely from cached lookup data.
func (s *Service) Check(ctx context.Context, id string) (model.Client, error) {
	return s.check(ctx, id, true)
}

func (s *Service) CheckAccess(ctx context.Context, id string) error {
	_, err := s.Check(ctx, id)
	return err
}

// Live requires completed activation. Expiry and quota affect VPN rights,
// independently of the account's ability to contact support.
func (s *Service) Live(ctx context.Context, id string) (model.Client, error) {
	return s.check(ctx, id, false)
}

func (s *Service) check(ctx context.Context, id string, allowPending bool) (model.Client, error) {
	b, err := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	if err != nil || (b.State != Active && (!allowPending || b.State != Pending)) {
		return model.Client{}, ErrDenied
	}
	c, err := s.panel.Get(ctx, b.Email)
	if err != nil || !s.verified(b, c) {
		return model.Client{}, ErrDenied
	}
	return c, nil
}
