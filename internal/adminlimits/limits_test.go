package adminlimits

import (
	"sync"
	"testing"
	"time"
)

func fixed(t *testing.T, data string, enforce bool) (*Limiter, *time.Time) {
	t.Helper()
	c, e := Parse(data)
	if e != nil {
		t.Fatal(e)
	}
	c.Enforce = enforce
	l := New(c)
	now := time.Unix(100, 0)
	l.now = func() time.Time { return now }
	return l, &now
}

func TestAuthGlobalAndBan(t *testing.T) {
	l, now := fixed(t, "{}", false)
	for i := 0; i < 10; i++ {
		release, retry := l.Enter("127.0.0.1:8123", false)
		if retry != 0 {
			t.Fatal(retry)
		}
		release()
	}
	if _, w := l.Enter("[::ffff:127.0.0.1]:8888", false); w != 60 {
		t.Fatal(w)
	}
	if _, w := l.Enter("127.0.0.1", false); w != 900 {
		t.Fatal(w)
	}
	if _, w := l.Enter("127.0.0.1", true); w != 900 {
		t.Fatal(w)
	}
	for i := 0; i < 10; i++ {
		release, retry := l.Enter("::1", true)
		if retry != 0 {
			t.Fatal(retry)
		}
		release()
	}
	if _, w := l.Enter("::2", true); w != 1 {
		t.Fatal(w)
	}
	*now = now.Add(time.Second)
	if _, w := l.Enter("::2", true); w != 0 {
		t.Fatal(w)
	}
	*now = now.Add(899 * time.Second)
	if _, w := l.Enter("127.0.0.1", true); w != 0 {
		t.Fatal(w)
	}
	stats := l.Snapshot()
	if stats.Bans != 1 || stats.IPHits != 3 || stats.GlobalHits != 1 || stats.InvalidTokens != 12 {
		t.Fatal(stats)
	}
}

func TestInFlight(t *testing.T) {
	l, now := fixed(t, `{"concurrent":2}`, false)
	var releases []func()
	for i := 0; i < 2; i++ {
		f, w := l.Enter("::1", true)
		if w != 0 {
			t.Fatal(w)
		}
		releases = append(releases, f)
	}
	*now = now.Add(2 * time.Second)
	if _, w := l.Enter("::1", true); w == 0 {
		t.Fatal("in-flight limit bypassed")
	}
	releases[0]()
	if _, w := l.Enter("::1", true); w != 0 {
		t.Fatal(w)
	}
}

func TestCategories(t *testing.T) {
	for route, n := range map[string]int{
		"accounts/get": 120, "subscriptions/link": 20, "devices/unlink": 30, "accounts/block": 20,
		"subscriptions/rotate": 5, "subscriptions/protect": 10, "issue": 20, "operations/get": 120,
		"metrics": 60, "sync/run": 1,
	} {
		t.Run(route, func(t *testing.T) {
			l, now := fixed(t, "{}", true)
			for i := 0; i < n; i++ {
				if w := l.Allow(route, "test"); w != 0 {
					t.Fatal(i, w)
				}
			}
			if w := l.Allow("/admin/v1/"+route, "test"); w != 60 {
				t.Fatal(w)
			}
			*now = now.Add(59*time.Second + 1*time.Millisecond)
			if w := l.Allow(route, "test"); w != 1 {
				t.Fatal(w)
			}
			*now = now.Add(999 * time.Millisecond)
			if w := l.Allow(route, "test"); w != 0 {
				t.Fatal(w)
			}
		})
	}
}
func TestHourRollbackAndCooldown(t *testing.T) {
	l, now := fixed(t, `{"rotationPerHour":2,"rotationPerMinute":1}`, true)
	if l.Allow("subscriptions/rotate", "a") != 0 || l.Allow("subscriptions/rotate", "b") != 60 {
		t.Fatal("rotation limit")
	}
	l.Completed("a")
	if w := l.Allow("subscriptions/emergency", "a"); w != 300 {
		t.Fatal(w)
	}
	if w := l.Allow("subscriptions/protect", "a"); w != 0 {
		t.Fatal(w)
	}
	*now = now.Add(time.Minute)
	if w := l.Allow("subscriptions/emergency", "b"); w != 0 {
		t.Fatal(w)
	}
	*now = now.Add(5 * time.Minute)
	if w := l.Allow("subscriptions/rotate", "a"); w != 3240 {
		t.Fatal(w)
	}
	*now = now.Add(3239 * time.Second)
	if w := l.Allow("subscriptions/rotate", "a"); w != 1 {
		t.Fatal(w)
	}
	*now = now.Add(time.Second)
	if w := l.Allow("subscriptions/rotate", "a"); w != 0 {
		t.Fatal(w)
	}
}
func TestObserveAndParallel(t *testing.T) {
	l, _ := fixed(t, "{}", false)
	l.Completed("secret")
	if w := l.Allow("subscriptions/rotate", "secret"); w != 0 {
		t.Fatal(w)
	}
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Go(func() {
			if w := l.Allow("sync/run", ""); w != 0 {
				t.Errorf("blocked %d", w)
			}
			stats := l.Snapshot()
			delete(stats.CategoryHits, "sync")
		})
	}
	wg.Wait()
	s := l.Snapshot()
	if s.Enforcing || s.CategoryHits["sync"] != 39 || s.CategoryHits["rotationCooldown"] != 1 {
		t.Fatal(s)
	}
}

func TestRoutingQuotas(t *testing.T) {
	for method, want := range map[string]string{"add": "accounts", "update": "accounts", "remove": "accounts", "import": "accounts", "check": "diagnostics", "preview": "diagnostics", "entries": "read", "export": "read", "diff": "read"} {
		if got := category("routing/" + method); got != want {
			t.Errorf("%s: %s", method, got)
		}
	}
}
