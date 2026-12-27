package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

// Routing belongs to one service instance. Readers see a complete checked
// policy and never require SQL. Only overrides can cross the admin boundary.
type Routing struct {
	mu         sync.RWMutex
	current    atomic.Pointer[profiles.Config]
	base       profiles.Config
	path       string
	invalidate func()
	revision   int64
}

type revision struct {
	Number int64          `json:"revision"`
	Rules  profiles.Rules `json:"rules"`
}

type snapshot struct {
	Revision revision `json:"policy"`
	Checksum string   `json:"sha256"`
}

func (v revision) checksum() string {
	raw, _ := json.Marshal(v)
	return hash(string(raw))
}

func NewRouting(base profiles.Config, path string, invalidate func()) (*Routing, error) {
	r := &Routing{base: base, path: path, invalidate: invalidate}
	cfg, err := base.WithRules(profiles.Rules{})
	if err != nil {
		return nil, err
	}
	if path != "" {
		// A new volume, corruption or crash between SQL commit and publication
		// requires the database. Never serve a guessed version on cold start.
		if _, e := os.Stat(path + ".pending"); !errors.Is(e, os.ErrNotExist) {
			return r, nil
		}
		b, e := os.ReadFile(path)
		var snap snapshot
		if e != nil || json.Unmarshal(b, &snap) != nil || snap.Revision.Number < 0 ||
			snap.Checksum != snap.Revision.checksum() {
			return r, nil
		}
		cfg, err = base.WithRules(snap.Revision.Rules)
		if err != nil {
			return r, nil
		}
		r.revision = snap.Revision.Number
	}
	r.current.Store(&cfg)
	return r, nil
}

func (r *Routing) Current() *profiles.Config { return r.current.Load() }

// The durable pending file also fences offline startup until the database
// has confirmed which revision won. It never contains the base or DNS URLs.
func (r *Routing) stage(v revision) error {
	if r.path == "" {
		return nil
	}
	b, err := json.Marshal(snapshot{Revision: v, Checksum: v.checksum()})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), ".routing-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), r.path+".pending"); err != nil {
		return err
	}
	// Persist the directory entry before allowing the SQL commit.
	dir, err := os.Open(filepath.Dir(r.path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

func (r *Routing) publish(n int64, cfg profiles.Config) {
	if r.path != "" {
		if err := os.Rename(r.path+".pending", r.path); err != nil {
			log.Print("routing snapshot pending, cold startup requires database")
		}
	}
	r.current.Store(&cfg)
	r.revision = n
	if r.invalidate != nil {
		r.invalidate()
	}
}

type rowQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadRevision(ctx context.Context, db rowQuery, n *int64) (revision, error) {
	var v revision
	var raw string
	err := db.QueryRowContext(ctx, "SELECT revision,rules FROM routing_revisions WHERE CAST($1 AS BIGINT) IS NULL OR revision=$1 ORDER BY revision DESC LIMIT 1", n).Scan(&v.Number, &raw)
	if err != nil {
		return v, err
	}
	if !validRuleFields([]byte(raw), false) || json.Unmarshal([]byte(raw), &v.Rules) != nil || v.Rules.Validate() != nil {
		return v, errors.New("invalid routing revision")
	}
	return v, nil
}

func (s Store) RestoreRouting(ctx context.Context) error {
	r := s.Routing
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v, err := loadRevision(ctx, s.DB, nil)
	if err != nil {
		return err
	}
	if v.Number < r.revision {
		return errors.New("routing database older than snapshot")
	}
	cfg, err := r.base.WithRules(v.Rules)
	if err != nil {
		return err
	}
	if v.Number == 0 && r.Current() != nil {
		return nil
	}
	if err = r.stage(v); err != nil {
		return err
	}
	r.publish(v.Number, cfg)
	return nil
}

func (s Store) ReadRouting(ctx context.Context, q Request) Result {
	if s.Routing == nil {
		return Error(403, "FEATURE_DISABLED")
	}
	s.Routing.mu.RLock()
	defer s.Routing.mu.RUnlock()
	if q.Route == "routing/get" {
		v, err := loadRevision(ctx, s.DB, q.Revision)
		if errors.Is(err, sql.ErrNoRows) {
			return Error(404, "REVISION_NOT_FOUND")
		}
		if err != nil {
			return Unavailable()
		}
		return Result{Data: v}
	}
	var before int64
	if q.Cursor != "" {
		n, err := strconv.ParseInt(q.Cursor, 10, 64)
		if err != nil || n <= 0 {
			return Error(422, "INVALID_PARAMETERS")
		}
		before = n
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT revision,created_at,operation_id FROM routing_revisions WHERE CAST($1 AS BIGINT)=0 OR revision<$1 ORDER BY revision DESC LIMIT $2", before, q.Limit+1)
	if err != nil {
		return Unavailable()
	}
	defer rows.Close()
	items := []map[string]any{}
	var cursor any
	for rows.Next() {
		if len(items) == q.Limit {
			cursor = strconv.FormatInt(before, 10)
			break
		}
		var ms int64
		var op string
		if rows.Scan(&before, &ms, &op) != nil {
			return Unavailable()
		}
		item := map[string]any{"revision": before}
		if before > 0 {
			item["createdAt"] = instant(ms)
			item["operationId"] = op
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return Unavailable()
	}
	return Result{Data: map[string]any{"items": items, "nextCursor": cursor}}
}

// The reservation, immutable revision, result and audit event share a single
// SQL transaction. No panel operation or asynchronous reconciliation is needed.
func (s Store) changeRouting(ctx context.Context, tx *sql.Tx, q Request, id string) Result {
	var v revision
	finish := func(code int, reason string) Result {
		status := "completed"
		if code >= 400 {
			status = "failed"
		}
		out := mutationResult(id, status, code, reason, 0)
		_, err := tx.ExecContext(ctx, "UPDATE admin_operations SET status=$1,outcome=$2,error_code=$3,updated_at=$4 WHERE operation_id=$5", status, code, reason, time.Now().UnixMilli(), id)
		if err != nil || audit(ctx, tx, q, id, out) != nil {
			return Unavailable()
		}
		if code == 200 {
			if err := s.Routing.stage(v); err != nil {
				return Error(503, "SNAPSHOT_UNAVAILABLE")
			}
		}
		if tx.Commit() != nil {
			return Unavailable()
		}
		return out
	}
	r := s.Routing
	if r == nil {
		return finish(403, "FEATURE_DISABLED")
	}
	var last int64
	if tx.QueryRowContext(ctx, "SELECT MAX(revision) FROM routing_revisions").Scan(&last) != nil {
		return Unavailable()
	}
	if last != r.revision || last != *q.ExpectedRevision {
		return finish(409, "REVISION_CONFLICT")
	}
	v.Number = last + 1
	if q.Route == "routing/rollback" {
		old, err := loadRevision(ctx, tx, q.Revision)
		if errors.Is(err, sql.ErrNoRows) {
			return finish(404, "REVISION_NOT_FOUND")
		}
		if err != nil {
			return Unavailable()
		}
		v.Rules = old.Rules
	} else {
		v.Rules = *q.Rules
	}
	cfg, err := r.base.WithRules(v.Rules)
	if err != nil {
		return finish(422, "INVALID_RULES")
	}
	raw, err := json.Marshal(v.Rules)
	if err != nil {
		return Unavailable()
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO routing_revisions(revision,rules,created_at,operation_id) VALUES($1,$2,$3,$4)", v.Number, string(raw), time.Now().UnixMilli(), id)
	if err != nil {
		return Unavailable()
	}
	out := finish(200, "")
	if out.HTTPStatus() == 200 {
		r.publish(v.Number, cfg)
	}
	return out
}
