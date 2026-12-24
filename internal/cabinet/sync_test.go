package cabinet

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/storage"
)

type fakePanel struct {
	model.Panel
	users []model.Client
	err   error
}

func (p *fakePanel) List(context.Context) ([]model.Client, error) { return p.users, p.err }
func (p *fakePanel) Get(_ context.Context, email string) (model.Client, error) {
	for _, c := range p.users {
		if c.Email == email {
			return c, p.err
		}
	}
	return model.Client{}, sql.ErrNoRows
}
func fixture(t *testing.T) (*Service, *fakePanel, *time.Time) {
	t.Helper()
	db, err := storage.Open(t.Context(), ":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	p := &fakePanel{users: []model.Client{{ID: 7, Email: "owner", SubID: "example-one", UUID: "example-two", Enabled: true, CreatedAt: 400}}}
	s := New(db, p)
	now := time.Unix(500, 0)
	s.now = func() time.Time { return now }
	return s, p, &now
}
func syncState(t *testing.T, s *Service, state string) model.Account {
	t.Helper()
	if err := s.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	a, err := s.ByClient(t.Context(), 7)
	if err != nil || a.State != state {
		t.Fatalf("got %s, expected %s, lookup error %v", a.State, state, err)
	}
	return a
}

func TestSyncAuthorization(t *testing.T) {
	s, p, _ := fixture(t)
	ctx := t.Context()
	p.users = append(p.users, model.Client{ID: 8, Email: "service", Enabled: true})
	a := syncState(t, s, Pending)
	if !regexp.MustCompile("^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}$").MatchString(a.ID) {
		t.Fatal("invalid ID")
	}
	if _, err := s.ByClient(ctx, 8); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("created technical account")
	}
	if err := s.CheckAccess(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Live(ctx, a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("pending authorized")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE accounts SET state='active' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	p.users[0].Email = "renamed"
	p.users[0].Total = 10
	p.users[0].Download = 10
	p.users[0].Expiry = 2
	if got := syncState(t, s, Active); got.ID != a.ID || got.Email != "renamed" {
		t.Fatal("lost binding on rename")
	}
	if _, err := s.Live(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	p.users[0].Enabled = false
	if _, err := s.Live(ctx, a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("stale live check")
	}
	syncState(t, s, Suspended)
	p.users[0].Enabled = true
	syncState(t, s, Active)
	p.users[0].SubID = "replacement"
	if err := s.CheckAccess(ctx, a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("stale subscription")
	}
	syncState(t, s, Active)
	if err := s.CheckAccess(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineArchiveDeletion(t *testing.T) {
	s, p, now := fixture(t)
	ctx := t.Context()
	var events []string
	s.OnLifecycle = func(ctx context.Context, tx *sql.Tx, id, event string) error {
		var chat string
		if err := tx.QueryRowContext(ctx, "SELECT chat_id FROM accounts WHERE id=$1", id).Scan(&chat); err != nil {
			return err
		}
		if chat == "" {
			t.Fatal("empty chat id")
		}
		events = append(events, event)
		return nil
	}
	id := syncState(t, s, Pending).ID
	owner := p.users
	p.users = nil
	syncState(t, s, Quarantined)
	p.users = owner
	if syncState(t, s, Pending).ID != id {
		t.Fatal("changed ID on recovery")
	}
	p.users = nil
	syncState(t, s, Quarantined)
	*now = now.Add(24 * time.Hour)
	p.err = errors.New("panel unavailable")
	if s.Sync(ctx) == nil {
		t.Fatal("expected failure")
	}
	p.err = nil
	syncState(t, s, Quarantined)
	syncState(t, s, Archived)
	p.users = owner
	*now = now.Add(30*24*time.Hour - time.Second)
	syncState(t, s, Archived)
	*now = now.Add(time.Second)
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ByID(ctx, id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("account not purged")
	}
	if len(events) != 4 || events[0] != Quarantined || events[1] != Quarantined || events[2] != Archived || events[3] != Deleted {
		t.Fatalf("lifecycle %v", events)
	}
	if syncState(t, s, Pending).ID == id {
		t.Fatal("identity reused")
	}
}

func TestIdentityConflictRequiresManualResolution(t *testing.T) {
	s, p, now := fixture(t)
	id := syncState(t, s, Pending).ID
	p.users[0].CreatedAt++
	syncState(t, s, Quarantined)
	p.users[0].CreatedAt--
	*now = now.Add(40 * 24 * time.Hour)
	if got := syncState(t, s, Quarantined); got.ID != id {
		t.Fatal("identity replaced")
	}
}

func TestRollbackAndIncompleteScan(t *testing.T) {
	s, p, _ := fixture(t)
	ctx := t.Context()
	a := syncState(t, s, Pending)
	p.users = append(p.users, p.users[0])
	if !errors.Is(s.Sync(ctx), ErrSnapshot) {
		t.Fatal("duplicate snapshot accepted")
	}
	p.users = nil
	s.OnLifecycle = func(context.Context, *sql.Tx, string, string) error { return errors.New("failed revocation") }
	if s.Sync(ctx) == nil {
		t.Fatal("hook failure ignored")
	}
	if got, err := s.ByID(ctx, a.ID); err != nil || got.State != Pending {
		t.Fatalf("changes survived rollback: %v", err)
	}
}

func TestPendingRotationDoesNotConsumePartialPanelChange(t *testing.T) {
	s, p, _ := fixture(t)
	ctx := t.Context()
	a := syncState(t, s, Pending)
	if _, err := s.db.ExecContext(ctx, "UPDATE accounts SET state='active' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO subscription_operations
 (account_id,status,version,payload,confirmed_at,started_at) VALUES ($1,'pending','1','',1,1)`, a.ID); err != nil {
		t.Fatal(err)
	}
	p.users[0].SubID = "different"
	if after := syncState(t, s, Active); after.SubIDHash != a.SubIDHash {
		t.Fatal("overrode pending operation")
	}
	p.users[0].Enabled = false
	syncState(t, s, Suspended)
}

func TestRestoreRequiresOriginalIdentityAndActivation(t *testing.T) {
	s, p, now := fixture(t)
	ctx := t.Context()
	a := syncState(t, s, Pending)
	if _, err := s.db.ExecContext(ctx, "UPDATE accounts SET state='active' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	owner := p.users[0]
	p.users = nil
	syncState(t, s, Quarantined)
	syncState(t, s, Quarantined)
	*now = now.Add(24 * time.Hour)
	syncState(t, s, Archived)
	var revoked bool
	s.OnLifecycle = func(_ context.Context, _ *sql.Tx, id, event string) error {
		revoked = id == a.ID && event == Archived
		return nil
	}
	p.users = []model.Client{owner}
	p.users[0].CreatedAt++
	if !errors.Is(s.Restore(ctx, a.ID), ErrDenied) {
		t.Fatal("restored a recycled ID")
	}
	p.users[0] = owner
	if err := s.Restore(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Fatal("credentials not purged")
	}
	if got := syncState(t, s, Pending); got.ID != a.ID {
		t.Fatal("restored as another account")
	}
	if _, err := s.Live(ctx, a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("restored as active")
	}
}

func TestArchiveExpiryDoesNotRequirePanel(t *testing.T) {
	s, p, now := fixture(t)
	ctx := t.Context()
	a := syncState(t, s, Pending)
	if _, err := s.db.ExecContext(ctx, "UPDATE accounts SET state='archived',archived_at=$1 WHERE id=$2", now.Unix(), a.ID); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(30 * 24 * time.Hour)
	p.err = errors.New("offline")
	if err := s.Sync(ctx); !errors.Is(err, p.err) {
		t.Fatalf("expected panel error: %v", err)
	}
	if _, err := s.ByID(ctx, a.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("expired archive retained")
	}
}
