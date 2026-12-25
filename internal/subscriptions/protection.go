package subscriptions

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/auth"
	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/observability"
)

type switcher interface {
	SetEnabled(context.Context, model.Client, bool) error
}

type hold struct {
	key, account, status, link, uuid, email, reason    string
	client, created, blocked, verified, rotated, since int64
	proof, times                                       string
	lastAlert                                          int64
}

func (s *Service) hold(ctx context.Context, id string) (hold, error) {
	var h hold
	err := s.DB.QueryRowContext(ctx, `SELECT p.id,p.account_id,p.protection_status,p.sub_id_hash,p.uuid_hash,
 b.email,b.client_id,b.client_created_at,p.blocked_at,p.last_verified_at,p.rotation_completed_at,
 p.restore_since,p.restore_proof,p.conflict_times,p.last_alert_at,a.hold_reason
 FROM protection_history p JOIN accounts a ON p.account_id=a.id JOIN subscriptions b ON b.account_id=a.id
 WHERE a.id=$1 AND p.restored_at=0 AND a.state IN ('active','pending') AND a.hold_reason IN ('','commercial')`, id).
		Scan(&h.key, &h.account, &h.status, &h.link, &h.uuid, &h.email, &h.client, &h.created, &h.blocked, &h.verified, &h.rotated, &h.since, &h.proof, &h.times, &h.lastAlert, &h.reason)
	return h, err
}

func (h hold) identity(c model.Client) bool {
	return c.ID == h.client && c.Email == h.email && (h.created == 0 || c.CreatedAt == h.created)
}
func (h hold) matches(c model.Client) bool {
	return h.identity(c) && h.link == digest(c.SubID) && h.uuid == digest(c.UUID)
}

func auditCommit(ctx context.Context, tx *sql.Tx, event string) error {
	if err := observability.Lifecycle(ctx, tx, event); err != nil {
		return err
	}
	return tx.Commit()
}
func requireChange(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errUnavailable
	}
	return nil
}

// Protect installs a durable deny and invalidates browser sessions before any
// panel call. A disconnected master cannot prevent a verified operator's hold.
func (s *Service) Protect(ctx context.Context, id string) error {
	if _, ok := s.Panel.(switcher); !ok || !s.available() {
		return errUnavailable
	}
	defer Lock(id)()
	if h, err := s.hold(ctx, id); err == nil {
		if h.status == "restoring" || h.status == "conflict" {
			return errUnavailable
		}
		return nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = requireChange(tx.ExecContext(ctx, `INSERT INTO protection_history(id,account_id,protection_status,blocked_at,blocked_by,reason,sub_id_hash,uuid_hash)
 SELECT $1,a.id,'blocking',$2,'admin','link_leak',b.sub_id_hash,b.uuid_hash FROM accounts a JOIN subscriptions b ON b.account_id=a.id
 WHERE a.id=$3 AND a.state IN ('active','pending') AND a.hold_reason IN ('','commercial')
 AND b.sub_id_hash<>'' AND b.uuid_hash<>'' AND NOT EXISTS(SELECT 1 FROM subscription_operations WHERE account_id=a.id AND status='pending')`, newUUID(), time.Now().Unix(), id))
	if err != nil {
		return err
	}
	if s.Invalidate != nil {
		var hash string
		if err = tx.QueryRowContext(ctx, "SELECT sub_id_hash FROM subscriptions WHERE account_id=$1", id).Scan(&hash); err != nil {
			return err
		}
		defer s.Invalidate(hash)
	}
	if err = auth.Suspend(ctx, tx, id, false); err != nil {
		return err
	}
	if err = auditCommit(ctx, tx, "protection_started"); err != nil {
		return err
	}
	s.notify()
	return nil
}

func (s *Service) disable(ctx context.Context, c model.Client) error {
	panel, ok := s.Panel.(switcher)
	if !ok {
		return errUnavailable
	}
	_ = panel.SetEnabled(ctx, c, false)
	if s.Invalidate != nil {
		s.Invalidate(digest(c.SubID))
	}
	read, err := s.Panel.Get(ctx, c.Email)
	if err != nil || read.Enabled || read.ID != c.ID || read.CreatedAt != c.CreatedAt || read.Email != c.Email || read.SubID != c.SubID || read.UUID != c.UUID {
		return errPending
	}
	return nil
}

func (s *Service) protectLocked(ctx context.Context, h hold) error {
	c, err := s.Panel.Get(ctx, h.email)
	if err != nil {
		return errPending
	}
	if !h.matches(c) {
		return s.conflict(ctx, h, c)
	}
	if c.Enabled {
		// Record intent before the write so a lost response can be reconciled.
		if err = requireChange(s.DB.ExecContext(ctx, "UPDATE protection_history SET last_verified_at=$1 WHERE id=$2 AND protection_status='blocking'", time.Now().Unix(), h.key)); err != nil {
			return err
		}
		if err = s.disable(ctx, c); err != nil {
			return err
		}
	} else if h.verified == 0 && h.reason != "commercial" {
		// An earlier disable could have been administrative. Never re-enable it.
		return s.conflict(ctx, h, c)
	}
	if err = requireChange(s.DB.ExecContext(ctx, "UPDATE protection_history SET protection_status='rotating' WHERE id=$1 AND protection_status='blocking'", h.key)); err != nil {
		return err
	}
	return s.startAdminLocked(ctx, h.account, "protect")
}

func (s *Service) conflict(ctx context.Context, h hold, c model.Client) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = requireChange(tx.ExecContext(ctx, "UPDATE protection_history SET protection_status='conflict',restore_proof='',restore_since=0 WHERE id=$1 AND restored_at=0", h.key)); err != nil {
		return err
	}
	if err = auditCommit(ctx, tx, "protection_review_required"); err != nil {
		return err
	}
	// A reallocated ID is not a sufficient reason to disable another subscriber.
	if c.Enabled && h.identity(c) && (h.link == digest(c.SubID) || h.uuid == digest(c.UUID)) {
		return s.disable(ctx, c)
	}
	return errPending
}

func conflictWindow(raw string, now, last int64) (string, bool) {
	times := []string{}
	for _, v := range strings.Fields(raw) {
		n, e := strconv.ParseInt(v, 10, 64)
		if e == nil && n >= now-600 && n <= now {
			times = append(times, v)
		}
	}
	times = append(times, strconv.FormatInt(now, 10))
	if len(times) > 3 {
		times = times[len(times)-3:]
	}
	return strings.Join(times, " "), len(times) >= 3 && (last == 0 || now-last >= 3600)
}

func (s *Service) reinstate(ctx context.Context, h hold, c model.Client) error {
	now := time.Now().Unix()
	times, alert := conflictWindow(h.times, now, h.lastAlert)
	if alert {
		h.lastAlert = now
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = requireChange(tx.ExecContext(ctx, `UPDATE protection_history SET conflict_count=conflict_count+1,conflict_times=$1,last_alert_at=$2
 WHERE id=$3 AND restored_at=0`, times, h.lastAlert, h.key))
	if err != nil {
		return err
	}
	if alert {
		if err = observability.Lifecycle(ctx, tx, "protection_alert"); err != nil {
			return err
		}
	}
	if err = auditCommit(ctx, tx, "protection_reenabled"); err != nil {
		return err
	}
	return s.disable(ctx, c)
}

func (s *Service) checkHold(ctx context.Context, id string) error {
	defer Lock(id)()
	h, err := s.hold(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if h.status == "restoring" || h.status == "blocking" {
		return nil
	}
	c, err := s.Panel.Get(ctx, h.email)
	if err != nil {
		return err
	}
	if !h.identity(c) {
		return errPending
	}
	if !h.matches(c) {
		if h.status == "rotating" {
			matches, e := s.MatchesRotation(ctx, id, c)
			if e != nil {
				// Missing previous encryption keys or a temporary read failure
				// must not turn a recoverable rotation into a permanent conflict.
				return errPending
			}
			if !matches {
				return s.conflict(ctx, h, c)
			}
		} else if h.status != "conflict" {
			return s.conflict(ctx, h, c)
		} else if h.link != digest(c.SubID) && h.uuid != digest(c.UUID) {
			return errPending
		}
	}
	if c.Enabled {
		if err = s.reinstate(ctx, h, c); err != nil {
			return err
		}
	}
	_, err = s.DB.ExecContext(ctx, "UPDATE protection_history SET last_verified_at=$1 WHERE id=$2 AND restored_at=0", time.Now().Unix(), h.key)
	return err
}

// Reconcile is called only on ordinary cabinet sync, never on a dedicated
// protection poll. Interrupted operations have a separate retry worker.
func (s *Service) Reconcile(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM protection_history WHERE restored_at>0 AND restored_at<=$1`, time.Now().UTC().AddDate(-1, 0, 0).Unix()); err != nil {
		return err
	}
	ids, err := s.holdIDs(ctx, false)
	if err != nil {
		return err
	}
	var result error
	for _, id := range ids {
		if err = s.checkHold(ctx, id); err != nil {
			result = errPending
		}
	}
	return result
}

func (s *Service) holdIDs(ctx context.Context, work bool) ([]string, error) {
	query := "SELECT account_id FROM protection_history WHERE restored_at=0"
	if work {
		query += ` AND (protection_status IN ('blocking','restoring') OR (protection_status='rotating' AND NOT EXISTS (SELECT 1 FROM subscription_operations o WHERE o.account_id=protection_history.account_id AND o.status='pending')))`
	}
	rows, err := s.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Service) progressProtection(ctx context.Context) error {
	ids, err := s.holdIDs(ctx, true)
	if err != nil {
		return err
	}
	if s.protectionDue == nil {
		s.protectionDue = make(map[string]time.Time)
	}
	next := make(map[string]time.Time)
	var result error
	for _, id := range ids {
		if due := s.protectionDue[id]; due.After(time.Now()) {
			next[id] = due
			continue
		}
		scoped, cancel := context.WithTimeout(ctx, 60*time.Second)
		unlock := Lock(id)
		h, e := s.hold(scoped, id)
		if e == nil {
			switch h.status {
			case "blocking":
				e = s.protectLocked(scoped, h)
			case "rotating":
				e = s.startAdminLocked(scoped, id, "protect")
			case "restoring":
				e = s.restoreLocked(scoped, h)
			}
		}
		unlock()
		cancel()
		if e != nil {
			start := h.blocked
			if h.since > 0 {
				start = h.since
			}
			next[id] = time.Now().Add(retryDelay(time.Since(time.Unix(start, 0))))
			result = errPending
		}
	}
	s.protectionDue = next
	return result
}
