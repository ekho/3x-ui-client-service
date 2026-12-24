package cabinet

import (
	"context"
	"database/sql"
)

// Restore is an internal operation for a verified operator only. It never
// accepts a replacement binding. Restoring to a different panel identity
// requires separate ownership verification outside this service.
func (s *Service) Restore(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	if err != nil || b.State != Archived || b.reason == "suspended" || b.generation <= 0 || s.OnLifecycle == nil {
		return ErrDenied
	}
	c, err := s.panel.Get(ctx, b.Email)
	if err != nil || (!c.Enabled && !b.protected) || !s.eligible(c) || !b.sameOwner(c) || !b.sameKeys(c) {
		return ErrDenied
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	fresh, err := readBinding(tx.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	if err != nil || fresh != b || s.now().Unix()-fresh.archived >= retentionSeconds {
		return ErrDenied
	}
	if b.rotating {
		return ErrDenied
	}
	// Purge all authenticators again, including codes issued prior to archive.
	// An archived account can only return to the activation queue.
	if err := s.event(ctx, tx, id, Archived); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE accounts SET state='pending',resume_state='pending',
 hold_reason='',missing_since=0,missing_scans=0,archived_at=0 WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}
