package subscriptions

import (
	"context"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

func (s *Service) retry(ctx context.Context) error {
	_, err := s.reconcile(ctx, make(map[string]time.Time))
	return err
}

func TestRetrySchedule(t *testing.T) {
	for _, tc := range []struct{ age, seconds int }{
		{0, 3}, {29, 3}, {30, 10}, {119, 10}, {120, 30}, {899, 30}, {900, 60}, {3599, 60}, {3600, 300}, {86400, 300},
	} {
		if d := retryDelay(time.Duration(tc.age) * time.Second); d != time.Duration(tc.seconds)*time.Second {
			t.Fatalf("age %d, delay %s", tc.age, d)
		}
	}
}

func TestEmergencyDelayedAndOperatorExclusion(t *testing.T) {
	s, p, a := fixture(t)
	ctx := t.Context()
	p.preflightError = true
	p.nodesOffline = true
	a.admin = true
	if s.StartAdmin(ctx, account, "garbage") == nil {
		t.Fatal("unrecognized admin mode accepted")
	}
	if err := s.StartAdmin(ctx, account, "emergency"); err != nil {
		t.Fatal(err)
	}
	if err := s.StartAdmin(ctx, account, "emergency"); err != nil {
		t.Fatal("resubmit", err)
	}
	if _, err := s.DB.Exec("UPDATE subscription_operations SET started_at=$1", time.Now().Add(-16*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	due := make(map[string]time.Time)
	if _, err := s.reconcile(ctx, due); err == nil || p.cutoff.IsZero() || a.revoked != 1 || p.client.SubID == "old-link" || p.client.UUID == "old-uuid" {
		t.Fatal("incomplete emergency revocation")
	}
	if d := time.Until(due[account]); d <= 59*time.Second || d > time.Minute {
		t.Fatal(d)
	}
	if s.Exclude(ctx, account, "9") == nil {
		t.Fatal("unaffected node exclusion")
	}
	op, err := s.load(ctx, account)
	if err != nil || !op.Notified {
		t.Fatal("no durable alert", err)
	}
	if err = s.retry(ctx); err == nil {
		t.Fatal("premature completion")
	}
	var count int
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM security_events WHERE event='rotation_delayed'").Scan(&count); err != nil || count != 1 {
		t.Fatal("missing or duplicate alert", err, count)
	}
	if _, err = s.reconcile(ctx, due); err != nil {
		t.Fatal("early wake-up", err)
	}
	if pending, err := Pending(ctx, s.DB, account); err != nil || !pending {
		t.Fatal("rechecked before scheduled deadline")
	}
	for range 2 {
		if err = s.Exclude(ctx, account, "2"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.reconcile(ctx, due); err != nil {
		t.Fatal(err)
	}
	if s.Exclude(ctx, account, "2") == nil {
		t.Fatal("excluded on completed rotation")
	}
}

func TestMatchesRotationAndNoStaleNodeEvidence(t *testing.T) {
	s, p, _ := fixture(t)
	ctx := t.Context()
	old := p.client
	call(t, s, "POST", approve, "valid", 202, "pending")
	op, err := s.load(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	check := func(c model.Client, want bool) {
		t.Helper()
		ok, err := s.MatchesRotation(ctx, account, c)
		if err != nil || ok != want {
			t.Fatal("inconsistent binding", ok, want, err)
		}
	}
	c := old
	check(c, true)
	c.UUID = op.UUID
	check(c, false)
	c.SubID = op.SubID
	check(c, true)
	c.UUID = old.UUID
	check(c, true)
	c.CreatedAt++
	check(c, false)
	p.nodesOffline = true
	if s.retry(ctx) == nil {
		t.Fatal("offline node lost")
	}
	p.client = old
	p.nodesOffline = false
	n := len(p.writes)
	if s.retry(ctx) == nil || len(p.writes) != n {
		t.Fatal("accepted reset to stale keys")
	}
}

func TestDisabledProtectPendingAccount(t *testing.T) {
	s, p, a := fixture(t)
	ctx := t.Context()
	p.client.Enabled = false
	a.admin = true
	if s.StartAdmin(ctx, account, "protect") == nil {
		t.Fatal("missing hold")
	}
	if _, err := s.DB.Exec("UPDATE accounts SET state='pending'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO protection_history(id,account_id,protection_status,blocked_at,blocked_by,reason,sub_id_hash,uuid_hash) VALUES('hold',$1,'rotating',1,'operator','leak',$2,$3)`, account, digest(p.client.SubID), digest(p.client.UUID)); err != nil {
		t.Fatal(err)
	}
	if err := s.StartAdmin(ctx, account, "protect"); err != nil {
		t.Fatal(err)
	}
	p.client.Total++
	p.client.Upload = 0
	if err := s.retry(ctx); err != nil {
		t.Fatal(err)
	}
	var status, link, key string
	if err := s.DB.QueryRow("SELECT protection_status,sub_id_hash,uuid_hash FROM protection_history").Scan(&status, &link, &key); err != nil || status != "blocked" || link != digest(p.client.SubID) || key != digest(p.client.UUID) || p.client.Enabled || p.client.Total != 101 || p.client.Upload != 0 {
		t.Fatal("inconsistent protection result", err)
	}
	p.client.Enabled = true
	if s.StartAdmin(ctx, account, "emergency") == nil {
		t.Fatal("active hold bypassed")
	}
}
