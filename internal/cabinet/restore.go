package cabinet

import (
	"context"
	"database/sql"

	"github.com/ekho/client-service/internal/model"
)

// Restore is an internal operation for a verified operator only. It never
// accepts a replacement binding. Restoring to a different panel identity
// requires separate ownership verification outside this service.
func (s *Service) Restore(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := readBinding(s.db.QueryRowContext(ctx, projection+" WHERE a.id=$1", id))
	if err != nil || b.State != Archived || b.generation <= 0 || s.OnLifecycle == nil {
		return ErrDenied
	}
	c, err := s.panel.Get(ctx, b.Email)
	if err != nil || !s.verified(b, c) {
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
	var pending bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM subscription_operations
 WHERE account_id=$1 AND status='pending')`, id).Scan(&pending); err != nil {
		return err
	}
	if pending {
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

func (s *Service) verified(b binding, c model.Client) bool {
	return c.Email == b.Email && c.Enabled && s.eligible(c) && b.matches(c) &&
		b.SubIDHash == fingerprint(c.SubID) && b.uuidHash == fingerprint(c.UUID)
}
