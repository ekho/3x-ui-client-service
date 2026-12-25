package cabinet

import (
	"context"
	"database/sql"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type switchPanel struct {
	*fakePanel
	writes int
}

func (p *switchPanel) SetEnabled(_ context.Context, b model.Client, enable bool) error {
	if b != p.users[0] {
		return ErrDenied
	}
	p.users[0].Enabled = enable
	p.writes++
	return context.DeadlineExceeded // the write succeeded before a timeout
}

func TestAdminBlock(t *testing.T) {
	for _, mode := range []string{"normal", "expired", "protected", "reused"} {
		t.Run(mode, func(t *testing.T) {
			s, base, _ := fixture(t)
			ctx := t.Context()
			p := &switchPanel{base, 0}
			s.panel = p
			b := syncState(t, s, Pending)
			revoked := false
			s.OnLifecycle = func(_ context.Context, _ *sql.Tx, id, event string) error {
				if event == Suspended && id == b.ID {
					revoked = true
				}
				return nil
			}
			if mode == "protected" {
				_, err := s.db.Exec(`INSERT INTO protection_history(id,account_id,protection_status,blocked_at,blocked_by,reason,sub_id_hash,uuid_hash) VALUES('hold',$1,'blocked',1,'operator','test','','')`, b.ID)
				if err != nil {
					t.Fatal(err)
				}
				p.users[0].Enabled = false
			}
			if err := s.SetAdminBlock(ctx, b.ID, true); err != nil || !revoked || p.users[0].Enabled {
				t.Fatalf("block failed %v", err)
			}
			p.users[0].Enabled = true
			syncState(t, s, Suspended)
			if p.users[0].Enabled {
				t.Fatal("renewal bypass")
			}
			switch mode {
			case "reused":
				p.users[0].CreatedAt++
				p.users[0].Enabled = true
				old := p.writes
				syncState(t, s, Suspended)
				if s.SetAdminBlock(ctx, b.ID, false) == nil || p.writes != old {
					t.Fatal("modified replacement account")
				}
				return
			case "expired":
				p.users[0].Expiry = 2
			}
			if err := s.SetAdminBlock(ctx, b.ID, false); err != nil || p.users[0].Enabled != (mode == "normal") {
				t.Fatalf("incorrect unblock %v", err)
			}
			syncState(t, s, Pending)
		})
	}
}
func TestTargetedSync(t *testing.T) {
	s, p, _ := fixture(t)
	b := syncState(t, s, Pending)
	p.users = append(p.users, model.Client{ID: 99, Email: "other", SubID: "other"})
	p.users[0].Enabled = false
	if err := s.SyncAccount(t.Context(), b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ByClient(t.Context(), 99); err != sql.ErrNoRows {
		t.Fatalf("unrelated account changed %v", err)
	}
	if a, e := s.ByID(t.Context(), b.ID); e != nil || a.State != Suspended {
		t.Fatal("target not updated")
	}
}
