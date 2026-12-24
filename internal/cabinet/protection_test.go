package cabinet

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

func hold(t *testing.T, s *Service, id string) {
	t.Helper()
	_, err := s.db.ExecContext(t.Context(), `INSERT INTO protection_history
 (id,account_id,protection_status,blocked_at,blocked_by,reason,sub_id_hash,uuid_hash)
 SELECT 'hold',account_id,'blocked',100,'test','test',sub_id_hash,uuid_hash
 FROM subscriptions WHERE account_id=$1`, id)
	if err != nil {
		t.Fatal(err)
	}
}

func activeOwner(t *testing.T, s *Service) model.Account {
	t.Helper()
	a := syncState(t, s, Pending)
	if _, err := s.db.ExecContext(t.Context(), "UPDATE accounts SET state='active',resume_state='active' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	return syncState(t, s, Active)
}

func pendingRotation(t *testing.T, s *Service, id string) {
	t.Helper()
	_, err := s.db.ExecContext(t.Context(), `INSERT INTO subscription_operations
 (account_id,status,version,payload,confirmed_at,started_at) VALUES ($1,'pending','1','opaque',1,1)`, id)
	if err != nil {
		t.Fatal(err)
	}
}

func checkSupportOnly(t *testing.T, s *Service, id string) {
	t.Helper()
	if err := s.CheckAccess(t.Context(), id); err != nil {
		t.Fatalf("support denied: %v", err)
	}
	if _, err := s.Live(t.Context(), id); !errors.Is(err, ErrDenied) {
		t.Fatal("VPN operation allowed")
	}
}

func TestProtectedRotationPreservesAccessWithoutRebinding(t *testing.T) {
	s, p, _ := fixture(t)
	a := activeOwner(t, s)
	hold(t, s, a.ID)
	p.users[0].Enabled = false
	syncState(t, s, Active)
	checkSupportOnly(t, s, a.ID)
	pendingRotation(t, s, a.ID)
	s.MatchesRotation = func(ctx context.Context, id string, c model.Client) (bool, error) {
		// Nested DB read must not run inside a transaction.
		_, err := s.ByID(ctx, id)
		return id == a.ID && c.SubID == "new" && (c.UUID == "example-two" || c.UUID == "new-id"), err
	}
	p.users[0].SubID = "new"
	for _, uuid := range []string{"example-two", "new-id"} {
		p.users[0].UUID = uuid
		if after := syncState(t, s, Active); after.SubIDHash != a.SubIDHash {
			t.Fatal("sync consumed pending transition")
		}
		checkSupportOnly(t, s, a.ID)
	}
	p.users[0].Enabled = true
	syncState(t, s, Active)
	checkSupportOnly(t, s, a.ID)
	p.users[0].CreatedAt++
	if err := s.CheckAccess(t.Context(), a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted recycled ID")
	}
	syncState(t, s, Quarantined)
}

func TestRotationProofUnavailableAndRejected(t *testing.T) {
	s, p, _ := fixture(t)
	a := activeOwner(t, s)
	pendingRotation(t, s, a.ID)
	p.users[0].SubID, p.users[0].UUID = "other", "other"
	s.MatchesRotation = func(context.Context, string, model.Client) (bool, error) { return false, errors.New("key unavailable") }
	syncState(t, s, Active)
	if err := s.CheckAccess(t.Context(), a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("authorization without verified proof")
	}
	s.MatchesRotation = func(context.Context, string, model.Client) (bool, error) { return false, nil }
	syncState(t, s, Quarantined)
}

func TestProtectedExternalEditAndAdministrativeSuspension(t *testing.T) {
	s, p, _ := fixture(t)
	a := activeOwner(t, s)
	hold(t, s, a.ID)
	p.users[0].SubID = "unexpected"
	if after := syncState(t, s, Active); after.SubIDHash != a.SubIDHash {
		t.Fatal("adopted external link during hold")
	}
	if err := s.CheckAccess(t.Context(), a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted unknown link")
	}
	p.users[0].SubID = "example-one"
	if _, err := s.db.Exec("UPDATE accounts SET state='suspended'"); err != nil {
		t.Fatal(err)
	}
	syncState(t, s, Suspended)
	owner := p.users
	p.users = nil
	syncState(t, s, Quarantined)
	syncState(t, s, Quarantined)
	p.users = owner
	syncState(t, s, Suspended)
	if err := s.CheckAccess(t.Context(), a.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("bypassed administrative ban")
	}
}

func TestCommercialRestorationWithoutVPN(t *testing.T) {
	for _, kind := range []string{"expired", "quota"} {
		t.Run(kind, func(t *testing.T) {
			s, p, now := fixture(t)
			a := activeOwner(t, s)
			if _, err := s.db.Exec("UPDATE accounts SET hold_reason='commercial'"); err != nil {
				t.Fatal(err)
			}
			c := &p.users[0]
			c.Enabled = false
			if kind == "expired" {
				c.Expiry = now.UnixMilli()
			} else {
				c.Upload, c.Download, c.Total = 2, 3, 5
			}
			syncState(t, s, Active)
			checkSupportOnly(t, s, a.ID)
			c.Enabled = true
			c.Expiry, c.Total = 0, 0
			syncState(t, s, Active)
			if _, err := s.Live(t.Context(), a.ID); err != nil {
				t.Fatal(err)
			}
			c.Enabled = false
			c.Expiry = now.UnixMilli()
			syncState(t, s, Suspended)
		})
	}
}

func TestProtectionSurvivesQuarantineAndArchivedRestore(t *testing.T) {
	s, p, now := fixture(t)
	ctx := t.Context()
	if _, err := s.db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	a := activeOwner(t, s)
	s.OnLifecycle = func(context.Context, *sql.Tx, string, string) error { return nil }
	hold(t, s, a.ID)
	p.users[0].Enabled = false
	owner := p.users
	p.users = nil
	syncState(t, s, Quarantined)
	p.users = owner
	syncState(t, s, Active)
	checkSupportOnly(t, s, a.ID)
	p.users = nil
	syncState(t, s, Quarantined)
	syncState(t, s, Quarantined)
	*now = now.Add(24 * time.Hour)
	syncState(t, s, Archived)
	p.users = owner
	if err := s.Restore(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	syncState(t, s, Pending)
	checkSupportOnly(t, s, a.ID)
	p.users = nil
	syncState(t, s, Quarantined)
	syncState(t, s, Quarantined)
	*now = now.Add(24 * time.Hour)
	syncState(t, s, Archived)
	*now = now.Add(30 * 24 * time.Hour)
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM protection_history").Scan(&count); err != nil || count != 0 {
		t.Fatal("orphaned protection record", err)
	}
}
