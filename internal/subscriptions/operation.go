package subscriptions

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

func adminFlag(mode string) int {
	if mode == "protect" || mode == "emergency" || mode == "admin" {
		return 1
	}
	return 0
}

func (s *Service) Status(ctx context.Context, id string) (string, int64, error) {
	var status string
	var started int64
	err := s.DB.QueryRowContext(ctx, "SELECT status,started_at FROM subscription_operations WHERE account_id=$1", id).Scan(&status, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return "idle", 0, nil
	}
	return status, started, err
}

func (op request) sameOwner(c model.Client) bool {
	b := op.Before
	return c.ID == b.ID && c.Email == b.Email && c.CreatedAt == b.CreatedAt && c.Group == b.Group
}

// MatchesRotation accepts only the three possible states in the ordered
// transition. This supports owner authentication, not access to the profile.
func (s *Service) MatchesRotation(ctx context.Context, id string, c model.Client) (bool, error) {
	op, err := s.load(ctx, id)
	if err != nil {
		return false, err
	}
	return op.sameOwner(c) && ((c.SubID == op.Before.SubID && c.UUID == op.Before.UUID) ||
		(c.SubID == op.SubID && (c.UUID == op.Before.UUID || c.UUID == op.UUID))), nil
}

func (s *Service) checkBinding(ctx context.Context, id string, c model.Client, mode string) error {
	var state, hold string
	err := s.DB.QueryRowContext(ctx, `SELECT a.state,COALESCE((SELECT protection_status FROM protection_history WHERE account_id=a.id AND restored_at=0),'')
 FROM accounts a JOIN subscriptions b ON a.id=b.account_id
 WHERE a.id=$1 AND b.client_id=$2 AND b.email=$3 AND b.sub_id_hash=$4 AND b.uuid_hash=$5
 AND (b.client_created_at=0 OR b.client_created_at=$6)`, id, c.ID, c.Email, digest(c.SubID), digest(c.UUID), c.CreatedAt).Scan(&state, &hold)
	allowed := state == "active" || (state == "pending" && adminFlag(mode) == 1)
	if err != nil || !allowed {
		return errUnavailable
	}
	if mode == "protect" {
		if hold != "rotating" || c.Enabled {
			return errUnavailable
		}
	} else if hold != "" || !c.Enabled {
		return errUnavailable
	}
	return nil
}

// StartAdmin is only for the authenticated operator route. A protective
// request can begin only after disabling the client and recording the hold.
func (s *Service) StartAdmin(ctx context.Context, id, mode string) error {
	defer Lock(id)()
	return s.startAdminLocked(ctx, id, mode)
}

func (s *Service) startAdminLocked(ctx context.Context, id, mode string) error {
	if !s.available() || adminFlag(mode) != 1 {
		return errUnavailable
	}
	pending, err := Pending(ctx, s.DB, id)
	if err != nil {
		return err
	}
	if pending {
		op, err := s.load(ctx, id)
		if err != nil || op.Mode != mode {
			return errPending
		}
		return nil
	}
	var email string
	if err := s.DB.QueryRowContext(ctx, "SELECT email FROM subscriptions WHERE account_id=$1", id).Scan(&email); err != nil {
		return errUnavailable
	}
	c, err := s.Panel.Get(ctx, email)
	if err != nil || c.ID <= 0 || c.UUID == "" || c.Email == "" || c.SubID == "" {
		return errUnavailable
	}
	return s.enqueue(ctx, model.Identity{AccountID: id, ConfirmedAt: time.Now()}, c, mode)
}

func (s *Service) seal(id string, op request) (string, error) {
	body, err := json.Marshal(op)
	if err != nil {
		return "", err
	}
	enc := s.keys[s.Version].Seal(nil, nil, body, []byte(id))
	return base64.RawStdEncoding.EncodeToString(enc), nil
}

func (s *Service) save(ctx context.Context, id string, op request) error {
	payload, err := s.seal(id, op)
	if err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, "UPDATE subscription_operations SET payload=$1,version=$2 WHERE account_id=$3 AND status='pending'", payload, s.Version, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errPending
	}
	return nil
}

// Exclude persists an operator-confirmed decommissioning in this request only.
// The verifier rejects unrecognized IDs and still checks all remaining nodes.
func (s *Service) Exclude(ctx context.Context, id, node string) error {
	if !s.available() {
		return errUnavailable
	}
	defer Lock(id)()
	op, err := s.load(ctx, id)
	if err != nil {
		return errUnavailable
	}
	if slices.Contains(op.Excluded, node) {
		return nil
	}
	op.Excluded = append(op.Excluded, node)
	if !s.Verifier.CanExcludeSet(op.Proof, op.Excluded) {
		return errUnavailable
	}
	if err := s.save(ctx, id, op); err != nil {
		return err
	}
	s.expedite.Store(id, struct{}{})
	s.notify()
	return nil
}

func (s *Service) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
