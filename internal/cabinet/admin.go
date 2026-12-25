package cabinet

import (
	"context"
	"errors"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

var ErrPanel = errors.New("panel unavailable")

type enablePanel interface {
	SetEnabled(context.Context, model.Client, bool) error
}

// matchAdmin rejects recycled bindings and partially rotated credentials.
func (s *Service) matchAdmin(b binding, c model.Client) bool {
	return s.eligible(c) && b.sameOwner(c) && b.sameKeys(c) && !b.rotating
}

func (s *Service) changeEnabled(ctx context.Context, b binding, c model.Client, enabled bool) error {
	panel, ok := s.panel.(enablePanel)
	if !ok || !s.matchAdmin(b, c) {
		return ErrDenied
	}
	if c.Enabled == enabled {
		return nil
	}
	// Timeouts are ambiguous. Verify the fresh record, never blindly retry.
	_ = panel.SetEnabled(ctx, c, enabled)
	after, err := s.panel.Get(ctx, b.Email)
	if err != nil || !s.matchAdmin(b, after) || after.Enabled != enabled {
		return ErrPanel
	}
	return nil
}

// SetAdminBlock runs under the same per-account lock as device and key changes.
// Record the local hold before disabling the client, lift it only after readback.
func (s *Service) SetAdminBlock(ctx context.Context, id string, block bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	if e != nil || b.rotating || s.OnLifecycle == nil {
		return ErrDenied
	}
	if b.protected {
		var phase string
		err := s.db.QueryRowContext(ctx, "SELECT protection_status FROM protection_history WHERE account_id=$1 AND restored_at=0", id).Scan(&phase)
		if err != nil || phase != "blocked" {
			return ErrDenied
		}
	}
	c, e := s.panel.Get(ctx, b.Email)
	if e != nil {
		return ErrPanel
	}
	if !s.matchAdmin(b, c) {
		return ErrDenied
	}
	if block {
		if b.reason == "admin" {
			return s.changeEnabled(ctx, b, c, false)
		}
		if (b.State != Active && b.State != Pending) || (!c.Enabled && !b.protected) {
			return ErrDenied
		}
		tx, e := s.db.BeginTx(ctx, nil)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		res, e := tx.ExecContext(ctx, "UPDATE accounts SET resume_state=state,state='suspended',hold_reason='admin' WHERE id=$1 AND state=$2", id, b.State)
		if e != nil {
			return e
		}
		if n, e := res.RowsAffected(); e != nil || n != 1 {
			return ErrDenied
		}
		if err := s.event(ctx, tx, id, Suspended); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return s.changeEnabled(ctx, b, c, false)
	}
	if b.reason != "admin" || b.State != Suspended {
		return ErrDenied
	}
	// Never lift a protective hold, or restore a commercially expired client.
	entitled := (c.Expiry <= 0 || c.Expiry > s.now().UnixMilli()) && c.Upload >= 0 && c.Download >= 0 && (c.Total == 0 || c.Upload < c.Total-c.Download)
	enable := !b.protected && entitled
	if err := s.changeEnabled(ctx, b, c, enable); err != nil {
		return err
	}
	reason := ""
	if !b.protected && !entitled {
		reason = "commercial"
	}
	res, e := s.db.ExecContext(ctx, "UPDATE accounts SET state=resume_state,hold_reason=$1 WHERE id=$2 AND state='suspended' AND hold_reason='admin'", reason, id)
	if e != nil {
		return e
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 {
		return ErrDenied
	}
	return nil
}

// A direct renewal in the panel is never an unblock command. Do not write
// to unrelated or reassigned identities, even if the numeric ID is reused.
func (s *Service) enforceBlocks(ctx context.Context, current map[int64]model.Client, only string) error {
	rows, err := s.db.QueryContext(ctx, projection+" WHERE a.hold_reason='admin'")
	if err != nil {
		return err
	}
	defer rows.Close()
	var blocked []binding
	for rows.Next() {
		b, e := readBinding(rows)
		if e != nil {
			return e
		}
		if only == "" || b.ID == only {
			blocked = append(blocked, b)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, b := range blocked {
		if c, ok := current[b.ClientID]; ok && c.Enabled && s.matchAdmin(b, c) {
			if err := s.changeEnabled(ctx, b, c, false); err != nil {
				return err
			}
			c.Enabled = false
			current[b.ClientID] = c
		}
	}
	return nil
}

// Inspect permits an administrator to inspect a suspended client without
// granting access to the subscription, unlike Check, which requires access.
func (s *Service) Inspect(ctx context.Context, id string) (model.Client, error) {
	b, e := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	if e != nil || b.State == Archived || b.State == Quarantined {
		return model.Client{}, ErrDenied
	}
	c, e := s.panel.Get(ctx, b.Email)
	if e != nil {
		return model.Client{}, ErrPanel
	}
	if !s.matchAdmin(b, c) {
		return model.Client{}, ErrDenied
	}
	return c, nil
}
