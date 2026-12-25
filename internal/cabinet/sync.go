package cabinet

import (
	"context"
	"crypto/rand"
	"database/sql"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

const quarantineSeconds = int64(24 * time.Hour / time.Second)
const retentionSeconds = 30 * quarantineSeconds

// Sync requires Panel.List to validate paging and return an error for partial
// results. Expiry of confirmed archives is independent of panel availability.
// The reconciliation itself commits atomically on a complete scan.
func (s *Service) Sync(ctx context.Context) error {
	return s.sync(ctx, "")
}

// SyncAccount uses the same validated snapshot but reconciles just one known
// binding. A targeted refresh must not create or suspend unrelated accounts.
func (s *Service) SyncAccount(ctx context.Context, id string) error {
	if id == "" {
		return ErrDenied
	}
	return s.sync(ctx, id)
}

func (s *Service) sync(ctx context.Context, only string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if only == "" {
		if err := s.expireArchives(ctx); err != nil {
			return err
		}
	}
	// Do not hold any DB connection during a panel call. If rotation spans
	// the call, defer that binding to avoid applying a stale snapshot.
	before, err := rotationSnapshot(ctx, s.db)
	if err != nil {
		return err
	}
	clients, err := s.panel.List(ctx)
	if err != nil {
		return err
	}
	current := make(map[int64]model.Client, len(clients))
	emails := make(map[string]bool)
	keys := make(map[string]bool)
	for _, c := range clients {
		if _, ok := current[c.ID]; ok || c.ID <= 0 || c.Email == "" || emails[c.Email] || (c.SubID != "" && keys[c.SubID]) {
			return ErrSnapshot
		}
		current[c.ID] = c
		emails[c.Email] = true
		keys[c.SubID] = true
	}
	if err := s.enforceBlocks(ctx, current, only); err != nil {
		return err
	}
	if s.OnSnapshot != nil {
		s.OnSnapshot(clients)
	}
	// A rotation may have replaced both secrets already. Check its proof
	// before opening a transaction (SQLite uses a single connection).
	confirmed := make(map[string]bool)
	for id, op := range before {
		if c, found := current[op.client]; op.pending && found && s.MatchesRotation != nil {
			if ok, err := s.MatchesRotation(ctx, id, c); err == nil {
				confirmed[id] = ok
			}
		}
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	after, err := rotationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, projection)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var bindings []binding
	for rows.Next() {
		b, err := readBinding(rows)
		if err != nil {
			return err
		}
		bindings = append(bindings, b)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	now := s.now().Unix()
	for _, b := range bindings {
		if only != "" && b.ID != only {
			continue
		}
		c, found := current[b.ClientID]
		delete(current, b.ClientID)
		if before[b.ID] != after[b.ID] {
			continue
		}
		attested, checked := confirmed[b.ID]
		if b.rotating && !checked && found && b.sameOwner(c) && !b.matches(c) {
			// A temporary inability to read a pending operation does not
			// prove identity substitution. Deny access, defer this binding.
			continue
		}
		if err := s.reconcile(ctx, tx, b, c, found, attested, now); err != nil {
			return err
		}
	}
	if only != "" {
		return tx.Commit()
	}
	for _, c := range current {
		if !s.eligible(c) {
			continue
		}
		if err := create(ctx, tx, c, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func create(ctx context.Context, tx *sql.Tx, c model.Client, now int64) error {
	state := Pending
	if !c.Enabled {
		state = Suspended
	}
	id := newID()
	_, err := tx.ExecContext(ctx, `INSERT INTO accounts (id,state,created_at,resume_state,chat_id)
 VALUES ($1,$2,$3,'pending',$4)`, id, state, now, rand.Text()+rand.Text())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO subscriptions (account_id,client_id,client_created_at,email,sub_id_hash,uuid_hash,synced_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, c.ID, c.CreatedAt, c.Email, fingerprint(c.SubID), fingerprint(c.UUID), now)
	return err
}

func (s *Service) event(ctx context.Context, tx *sql.Tx, id, event string) error {
	if s.OnLifecycle == nil {
		return nil
	}
	return s.OnLifecycle(ctx, tx, id, event)
}

func (s *Service) reconcile(ctx context.Context, tx *sql.Tx, b binding, c model.Client, found, confirmed bool, now int64) error {
	previous := b.State
	// A human must resolve contradictory identities and approve restores.
	if previous == Archived || b.reason == "identity" || b.reason == "admin" {
		return nil
	}
	if previous == Pending || previous == Active {
		b.resume = previous
	}
	switch {
	case !found:
		if b.scans == 0 {
			b.missing = now
		}
		b.scans++
		// Keep restrictions that still matter if the very same record
		// reappears. Quarantine must never lift an independent suspension.
		switch {
		case b.protected && (previous == Suspended || b.reason == "suspended"):
			b.reason = "suspended"
		case b.reason != "commercial":
			b.reason = "missing"
		}
		b.State = Quarantined
		if b.scans >= 3 && now-b.missing >= quarantineSeconds {
			b.State, b.archived = Archived, now
		}
	case !s.eligible(c) || b.identityConflict(c, confirmed):
		b.State, b.reason = Quarantined, "identity"
	default:
		commercial := !c.Enabled && b.commercial(c, s.now().UnixMilli())
		suspended := b.protected && (previous == Suspended || b.reason == "suspended")
		b.State, b.reason, b.scans, b.missing = b.resume, "", 0, 0
		switch {
		case suspended:
			b.State = Suspended
		case commercial:
			b.reason = "commercial"
		case !c.Enabled && !b.protected:
			b.State = Suspended
		}
		// During an operation the coordinator alone commits new hashes.
		// External edits while protected must be reviewed, never adopted.
		if !b.rotating && !b.protected {
			if !b.sameKeys(c) {
				if err := s.event(ctx, tx, b.ID, Rotated); err != nil {
					return err
				}
			}
			if err := update(ctx, tx, b.ID, c, now); err != nil {
				return err
			}
		}
	}
	if b.State != previous && (b.State == Suspended || b.State == Quarantined || b.State == Archived) {
		if err := s.event(ctx, tx, b.ID, b.State); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE accounts SET state=$1,resume_state=$2,hold_reason=$3,
 missing_since=$4,missing_scans=$5,archived_at=$6 WHERE id=$7`,
		b.State, b.resume, b.reason, b.missing, b.scans, b.archived, b.ID)
	return err
}

func (b binding) identityConflict(c model.Client, confirmed bool) bool {
	if b.rotating || b.protected {
		if !b.sameOwner(c) {
			return true
		}
		if b.rotating && confirmed {
			return false
		}
		// Never infer ownership from a reused panel ID or email. Leave an
		// unverified partial operation frozen, including its original hashes.
	}
	return !b.matches(c) || (b.State == Quarantined && (b.generation <= 0 || !b.sameKeys(c)))
}

type rotation struct {
	client                  int64
	pending                 bool
	subHash, uuidHash, hold string
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func rotationSnapshot(ctx context.Context, db querier) (map[string]rotation, error) {
	rows, err := db.QueryContext(ctx, `SELECT s.account_id,s.client_id,COALESCE(o.status='pending',false),
 s.sub_id_hash,s.uuid_hash,COALESCE(p.id,'')
 FROM subscriptions s LEFT JOIN subscription_operations o ON s.account_id=o.account_id
 LEFT JOIN protection_history p ON p.account_id=s.account_id AND p.restored_at=0
 WHERE o.account_id IS NOT NULL OR p.id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	seen := make(map[string]rotation)
	for rows.Next() {
		var id string
		var r rotation
		if err := rows.Scan(&id, &r.client, &r.pending, &r.subHash, &r.uuidHash, &r.hold); err != nil {
			return nil, err
		}
		seen[id] = r
	}
	return seen, rows.Err()
}

func update(ctx context.Context, db *sql.Tx, id string, c model.Client, now int64) error {
	res, err := db.ExecContext(ctx, `UPDATE subscriptions SET email=$1,client_created_at=$2,sub_id_hash=$3,
 uuid_hash=$4,synced_at=$5 WHERE account_id=$6 AND client_id=$7`, c.Email, c.CreatedAt, fingerprint(c.SubID),
		fingerprint(c.UUID), now, id, c.ID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrDenied
	}
	return nil
}

func (s *Service) expireArchives(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM accounts WHERE state='archived' AND archived_at <= $1`, s.now().Unix()-retentionSeconds)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.event(ctx, tx, id, Deleted); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM subscriptions WHERE account_id=$1`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM accounts WHERE id=$1`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
