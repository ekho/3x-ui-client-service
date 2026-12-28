package admin

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Store is owned by one running service instance. Durable reservation precedes
// the panel call. Never repeat an ambiguous external effect after a crash.
type Store struct {
	Routing   *Routing
	DB        *sql.DB
	Completed func(string)
}

func (s Store) Recover(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, "UPDATE admin_operations SET status='manualReview',updated_at=$1 WHERE status='running'", time.Now().UnixMilli())
	return err
}
func (s Store) Expire(ctx context.Context) error {
	now := time.Now()
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM admin_events WHERE occurred_at<$1", now.Add(-90*24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM admin_operations WHERE status IN ('failed','completed') AND updated_at<$1", now.Add(-7*24*time.Hour).UnixMilli())
	return err
}

func (s Store) audit(ctx context.Context, q Request, id string, res Result) Result {
	if err := audit(ctx, s.DB, q, id, res); err != nil {
		return Unavailable()
	}
	return res
}

func audit(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, q Request, id string, res Result) error {
	_, err := db.ExecContext(ctx, "INSERT INTO admin_events(request_id,operation_id,occurred_at,action,account,initiator,outcome) VALUES($1,$2,$3,$4,$5,$6,$7)", q.ID, id, time.Now().UnixMilli(), q.Route, q.Account, q.Initiator, res.HTTPStatus())
	return err
}

func mutationResult(id, status string, code int, reason string, retry int) Result {
	if code >= 400 {
		return Result{Status: code, Code: reason, RetryAfter: retry}
	}
	return Result{Data: map[string]string{"operationId": id, "status": status}, Status: code}
}

func (s Store) Do(ctx context.Context, q Request, allow func() int, exec func() Result) Result {
	if !Routes[q.Route].Write {
		if sec := allow(); sec > 0 {
			return Limited(sec)
		}
		return s.audit(ctx, q, "", exec())
	}
	routing := strings.HasPrefix(q.Route, "routing/")
	if routing && s.Routing != nil {
		s.Routing.mu.Lock()
		defer s.Routing.mu.Unlock()
	}
	if err := s.Refresh(ctx, q.Account); err != nil {
		return Unavailable()
	}
	id := "op_" + rand.Text()
	body, _ := json.Marshal(q.Input)
	fingerprint := hash(q.Route + "\x00" + string(body))
	now := time.Now().UnixMilli()
	// A pending rotation may require several independent node exclusions.
	// manualReview retains its original key indefinitely but never locks out
	// a fresh, explicit operator decision, especially a protective block.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Unavailable()
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO admin_operations(operation_id,key_hash,body_hash,account,action,status,started_at,updated_at)
 SELECT $1,$2,$3,$4,$5,'running',$6,$6
 WHERE NOT EXISTS (SELECT 1 FROM admin_operations WHERE account=$4 AND status IN ('waiting','pending')
 AND ($5<>'subscriptions/exclude' OR action='subscriptions/exclude'))
 ON CONFLICT DO NOTHING`, id, hash(q.Key), fingerprint, q.Account, q.Route, now)
	if err != nil {
		return Unavailable()
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Unavailable()
	}
	if n == 0 {
		_ = tx.Rollback()
		var prev, status, reason, domain string
		var code, retry int
		err := s.DB.QueryRowContext(ctx, "SELECT operation_id,body_hash,status,outcome,error_code,retry_after,error_domain FROM admin_operations WHERE key_hash=$1", hash(q.Key)).Scan(&id, &prev, &status, &code, &reason, &retry, &domain)
		if errors.Is(err, sql.ErrNoRows) {
			return s.audit(ctx, q, "", Error(409, "OPERATION_IN_PROGRESS"))
		}
		if err != nil {
			return Unavailable()
		}
		if prev != fingerprint {
			return s.audit(ctx, q, "", Error(409, "IDEMPOTENCY_CONFLICT"))
		}
		replay := mutationResult(id, status, code, reason, retry)
		replay.Domain = domain
		return s.audit(ctx, q, id, replay)
	}
	if sec := allow(); sec > 0 {
		if err := tx.Rollback(); err != nil {
			return Unavailable()
		}
		return s.audit(ctx, q, "", Limited(sec))
	}
	if routing {
		return s.changeRouting(ctx, tx, q, id)
	}
	if tx.Commit() != nil {
		return Unavailable()
	}
	result := exec()
	status := "completed"
	code := result.HTTPStatus()
	switch {
	case code == 202:
		status = "pending"
	case code >= 500 && (q.Route == "accounts/sync" || q.Route == "sync/run" || q.Route == "cache/invalidate"):
		// Reconciliation and invalidation are repeatable. A dependency outage
		// must not turn a failed sync into a permanently blocked account.
		if err := s.release(ctx, id); err != nil {
			return Unavailable()
		}
		return s.audit(ctx, q, id, result)
	case code >= 500:
		status = "manualReview"
		code = 202
		result.Code = ""
		result.RetryAfter = 0
	case code >= 400:
		status = "failed"
	}
	// A caller timeout does not cancel recording the outcome.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err = s.DB.ExecContext(finish, "UPDATE admin_operations SET status=$1,outcome=$2,error_code=$3,retry_after=$4,updated_at=$5 WHERE operation_id=$6", status, code, result.Code, result.RetryAfter, time.Now().UnixMilli(), id)
	if err != nil {
		return Unavailable()
	}
	return s.audit(finish, q, id, mutationResult(id, status, code, result.Code, result.RetryAfter))
}

// Refresh consults the durable state machine only, never replays a panel call.
func (s Store) Refresh(ctx context.Context, account string) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT a.operation_id,a.account,a.action,a.status,COALESCE(o.status,''),COALESCE(p.protection_status,'')
 FROM admin_operations a LEFT JOIN subscription_operations o ON o.account_id=a.account
 LEFT JOIN protection_history p ON p.account_id=a.account AND p.restored_at=0
 WHERE a.status IN ('pending','waiting') AND ($1='' OR a.account=$1)`, account)
	if err != nil {
		return err
	}
	defer rows.Close()
	type update struct{ id, account, action, status, rotation, hold string }
	var updates []update
	for rows.Next() {
		var u update
		if err := rows.Scan(&u.id, &u.account, &u.action, &u.status, &u.rotation, &u.hold); err != nil {
			return err
		}
		updates = append(updates, u)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range updates {
		done := u.rotation == "complete"
		switch u.action {
		case "subscriptions/protect":
			done = u.hold == "blocked"
		case "subscriptions/restore":
			done = u.hold == ""
		}
		next, code := "waiting", 202
		if done {
			next, code = "completed", 200
		}
		if u.hold == "conflict" && (u.action == "subscriptions/protect" || u.action == "subscriptions/restore") {
			next, code = "manualReview", 202
		}
		if next == u.status {
			continue
		}
		r, err := s.DB.ExecContext(ctx, "UPDATE admin_operations SET status=$1,outcome=$2,updated_at=$3 WHERE operation_id=$4 AND status=$5", next, code, time.Now().UnixMilli(), u.id, u.status)
		if err != nil {
			return err
		}
		if count, _ := r.RowsAffected(); count == 1 && done && (u.action == "subscriptions/rotate" || u.action == "subscriptions/emergency") && s.Completed != nil {
			s.Completed(u.account)
		}
	}
	return nil
}

func (s Store) release(ctx context.Context, id string) error {
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.DB.ExecContext(finish, "DELETE FROM admin_operations WHERE operation_id=$1", id)
	return err
}
