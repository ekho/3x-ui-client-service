package admin

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

func TestRoutingConcurrentAndAuditFailure(t *testing.T) {
	ctx := t.Context()
	s := fixture(t)
	base := profiles.Config{DirectDNSURL: "https://192.0.2.1/dns-query", ProxyDNSURL: "https://192.0.2.2/dns-query"}
	path := filepath.Join(t.TempDir(), "state.json")
	r, err := NewRouting(base, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Routing = r
	if err = s.RestoreRouting(ctx); err != nil {
		t.Fatal(err)
	}
	change := func(n int, expected int64) Request {
		q := NewRequest("routing/apply")
		q.Key = fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
		q.Acknowledge = true
		q.ExpectedRevision = &expected
		q.Rules = &profiles.Rules{ForceProxy: []string{fmt.Sprintf("new%d.example", n)}}
		return q
	}
	apply := func(q Request) Result { return s.Do(ctx, q, func() int { return 0 }, nil) }
	results := make(chan Result, 2)
	for i := range 2 {
		go func() { results <- apply(change(i, 0)) }()
	}
	counts := map[int]int{}
	for range 2 {
		counts[(<-results).HTTPStatus()]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatalf("concurrent writers: %v", counts)
	}
	if _, err = s.DB.Exec("DROP TABLE admin_events"); err != nil {
		t.Fatal(err)
	}
	old := r.Current()
	if got := apply(change(3, 1)); got.HTTPStatus() != 503 {
		t.Fatalf("audit failure: %v", got)
	}
	last, err := loadRevision(ctx, s.DB, nil)
	if err != nil || last.Number != 1 || r.Current() != old {
		t.Fatal("audit failure changed active revision")
	}
	restart, err := NewRouting(base, path, nil)
	if err != nil || restart.Current() == nil || restart.revision != 1 {
		t.Fatal("audit failure changed persistent snapshot")
	}
}

func TestRoutingRestartRejectsOlderDatabaseDespitePendingWrite(t *testing.T) {
	ctx := t.Context()
	s := fixture(t)
	path := filepath.Join(t.TempDir(), "state.json")
	r, err := NewRouting(profiles.Config{}, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.stage(revision{Number: 3}); err != nil {
		t.Fatal(err)
	}
	r.publish(revision{Number: 3}, profiles.Config{})
	if err = r.stage(revision{Number: 4}); err != nil {
		t.Fatal(err)
	}
	s.Routing, err = NewRouting(profiles.Config{}, path, nil)
	if err != nil || s.Routing.Current() != nil || s.RestoreRouting(ctx) == nil {
		t.Fatal("old DB replaced a known newer snapshot", err)
	}
}
