package subscriptions

import (
	"context"
	"log/slog"
	"time"
)

// retryDelay is measured from the beginning of the persisted operation.
func retryDelay(elapsed time.Duration) time.Duration {
	switch {
	case elapsed < 30*time.Second:
		return 3 * time.Second
	case elapsed < 2*time.Minute:
		return 10 * time.Second
	case elapsed < 15*time.Minute:
		return 30 * time.Second
	case elapsed < time.Hour:
		return time.Minute
	default:
		return 5 * time.Minute
	}
}

// Run resumes persisted operations on startup. A failure never restores the
// original credentials. Due times are local to this single worker; an unrelated
// operation waking it must not trigger extra upstream requests.
func (s *Service) Run(ctx context.Context) {
	if !s.available() {
		return
	}
	due := make(map[string]time.Time)
	for ctx.Err() == nil {
		if err := s.progressProtection(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("subscription protection awaiting reconciliation")
		}
		wait, err := s.reconcile(ctx, due)
		if err != nil && ctx.Err() == nil {
			slog.Warn("subscription rotation awaiting reconciliation")
		}
		for _, next := range s.protectionDue {
			wait = min(wait, max(time.Until(next), time.Second))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-s.wake:
		}
	}
}

func (s *Service) reconcile(ctx context.Context, due map[string]time.Time) (time.Duration, error) {
	const idle = 30 * time.Second
	// An approved exclusion should release only this operation from backoff.
	s.expedite.Range(func(key, _ any) bool {
		s.expedite.Delete(key)
		delete(due, key.(string))
		return true
	})
	rows, err := s.DB.QueryContext(ctx, "SELECT account_id,started_at FROM subscription_operations WHERE status='pending' ORDER BY started_at")
	if err != nil {
		return idle, err
	}
	type item struct {
		id      string
		started int64
	}
	var queue []item
	for rows.Next() {
		var rec item
		if e := rows.Scan(&rec.id, &rec.started); e != nil {
			_ = rows.Close()
			return idle, e
		}
		queue = append(queue, rec)
	}
	if e := rows.Close(); e != nil {
		return idle, e
	}
	if e := rows.Err(); e != nil {
		return idle, e
	}
	// Only keep deadlines for pending operations. Rows can also be removed
	// through the account lifecycle, outside of the rotation worker.
	next := make(map[string]time.Time, len(queue))
	for _, record := range queue {
		if ctx.Err() != nil {
			return idle, ctx.Err()
		}
		id := record.id
		if when := due[id]; time.Now().Before(when) {
			next[id] = when
			continue
		}
		started := time.Unix(record.started, 0)
		scoped, cancel := context.WithTimeout(ctx, 60*time.Second)
		if time.Since(started) >= 15*time.Minute && s.alert(scoped, id) != nil {
			err = errPending
		}
		if s.resume(scoped, id) != nil {
			err = errPending
			next[id] = time.Now().Add(retryDelay(time.Since(started)))
		}
		cancel()
	}
	clear(due)
	wait := idle
	for id, when := range next {
		due[id] = when
		wait = min(wait, max(time.Until(when), time.Millisecond))
	}
	return wait, err
}

// Before the operator bot is connected, emit one durable event and one
// redacted warning per delayed operation. The marker survives process restarts.
func (s *Service) alert(ctx context.Context, id string) error {
	defer Lock(id)()
	op, err := s.load(ctx, id)
	if err != nil || op.Notified {
		return err
	}
	op.Notified = true
	payload, err := s.seal(id, op)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, "UPDATE subscription_operations SET payload=$1,version=$2 WHERE account_id=$3 AND status='pending'", payload, s.Version, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errPending
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO security_events(occurred_at,event,outcome) VALUES($1,'rotation_delayed',202)", time.Now().Unix()); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	slog.Warn("subscription rotation delayed; operator attention required")
	return nil
}
