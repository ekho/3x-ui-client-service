package security

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func clock(enforce bool) (*Limiter, func(time.Duration)) {
	l := New(enforce)
	now := time.Unix(1_750_000_000, 0)
	l.now = func() time.Time { return now }
	return l, func(dt time.Duration) { now = now.Add(dt) }
}
func req(i int) *http.Request {
	r := httptest.NewRequest("GET", "/test", nil)
	r.RemoteAddr = fmt.Sprintf("192.0.2.%d:8000", i)
	return r
}

func TestEnumeration(t *testing.T) {
	for _, hourly := range []bool{false, true} {
		l, advance := clock(true)
		source := req(1)
		ask := func(key string, code int, retry string) {
			t.Helper()
			w := httptest.NewRecorder()
			h := l.Subscription(func(*http.Request) string { return key }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
			h.ServeHTTP(w, source)
			if w.Code != code || w.Header().Get("Retry-After") != retry {
				t.Fatalf("expected %d retry %q, got %d,%s", code, retry, w.Code, w.Header().Get("Retry-After"))
			}
		}
		for i := 0; i < 50; i++ {
			l.Missing(source, "0")
		}
		ask("unknown", 204, "")
		n := 10
		if hourly {
			n = 30
		}
		for i := 1; i < n; i++ {
			if hourly {
				advance(10 * time.Second)
			}
			ask("unknown", 204, "")
			l.Missing(source, strconv.Itoa(i))
		}
		ask("unknown", 429, "900")
		source.Header.Set("X-Forwarded-For", "192.0.2.5")
		advance(time.Minute)
		ask("unknown", 429, "840")
		l.Confirm(req(2), "registered")
		ask("registered", 204, "")
		advance(14 * time.Minute)
		ask("unknown", 204, "")
		l.Missing(source, "0")
		ask("unknown", 204, "")
		for i := 0; i < 10; i++ {
			l.Missing(source, fmt.Sprintf("new-%d", i))
		}
		ask("unknown", 429, "3600")
		advance(day)
		ask("unknown", 204, "")
		if len(l.known) != 0 {
			t.Fatal("expired digests retained")
		}
	}
}

func TestBurst(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		l, advance := clock(enforce)
		h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
		r := req(1)
		for i := 0; i <= 30; i++ {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if i == 30 && enforce {
				if w.Code != 429 || w.Header().Get("Retry-After") != "10" {
					t.Fatal(w)
				}
			} else if w.Code != 204 {
				t.Fatal(w.Code)
			}
		}
		advance(100 * time.Millisecond)
		if code, _ := l.gateway(r, ""); code != 0 {
			t.Fatal("refill")
		}
		if l.Snapshot().IPHits != 1 {
			t.Fatal(l.Snapshot())
		}
	}
	l, _ := clock(true)
	for i := 0; i < 200; i++ {
		if code, _ := l.gateway(req(i), ""); code != 0 {
			t.Fatal(i)
		}
	}
	if code, retry := l.gateway(req(202), ""); code != 503 || retry != 30 {
		t.Fatal(code, retry)
	}
}

func TestChatWindows(t *testing.T) {
	for _, guest := range []bool{false, true} {
		l, advance := clock(true)
		acct := "account"
		minute, hour, dayCap := 10, 60, 200
		if guest {
			acct = ""
			minute, hour, dayCap = 5, 20, 50
		}
		chat := func(send bool, want int) {
			t.Helper()
			done, status, delay := l.Chat(req(1), acct, send)
			if status != want || (status != 0 && delay <= 0) {
				t.Fatalf("want %d got %d delay %d", want, status, delay)
			}
			if done != nil {
				done()
			}
		}
		for sent := 0; sent < dayCap; {
			for i := 0; i < minute; i++ {
				chat(true, 0)
				sent++
			}
			chat(true, 429)
			advance(time.Second)
			chat(false, 0)
			advance(time.Minute)
			if sent%hour == 0 {
				chat(true, 429)
				advance(time.Hour)
			}
		}
		chat(true, 429)
		advance(day)
		chat(true, 0)
	}
}

func TestChatConcurrent(t *testing.T) {
	l, advance := clock(true)
	start := func(id string, status int) func() {
		t.Helper()
		done, code, _ := l.ChatDialog(req(1), "", id, true)
		if code != status {
			t.Fatal(id, code)
		}
		return done
	}
	first := start("a", 0)
	start("a", 429)
	start("b", 0)()
	first()
	first()
	start("a", 0)()
	advance(time.Minute)
	for i := 0; i < 20; i++ {
		if i%10 == 0 {
			advance(time.Second)
		}
		done, code, _ := l.Chat(req(i+1), strconv.Itoa(i), false)
		if code != 0 {
			t.Fatal(i)
		}
		defer done()
	}
	advance(time.Second)
	if _, code, _ := l.Chat(req(22), "another", false); code != 503 {
		t.Fatal(code)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPanelLimit(t *testing.T) {
	l := New(true)
	tr := l.PanelTransport(transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}))
	var wg sync.WaitGroup
	release := make(chan struct{})
	var held sync.WaitGroup
	for i := 0; i < 50; i++ {
		held.Add(1)
		wg.Go(func() {
			res, err := tr.RoundTrip(req(1))
			held.Done()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() {
				if err := res.Body.Close(); err != nil {
					t.Error(err)
				}
			}()
			<-release
		})
	}
	held.Wait()
	res, err := tr.RoundTrip(req(1))
	close(release)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := res.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	if res.StatusCode != 503 || l.Snapshot().PanelHits != 1 {
		t.Fatal(res.StatusCode)
	}
	bad := l.PanelTransport(transportFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("bad upstream") }))
	if _, err := bad.RoundTrip(req(1)); err == nil || l.panel != 0 {
		t.Fatal(err, l.panel)
	}
}

func TestChatIPAndHistory(t *testing.T) {
	l, advance := clock(true)
	for i := 0; i < 60; i++ {
		if i%10 == 0 {
			advance(time.Second)
		}
		done, code, _ := l.Chat(req(1), strconv.Itoa(i), false)
		if code != 0 {
			t.Fatal(i, code)
		}
		done()
	}
	if _, code, _ := l.Chat(req(1), "another", false); code != 429 {
		t.Fatal(code)
	}
	if l.Snapshot().ChatIPHits != 1 {
		t.Fatal(l.Snapshot())
	}
	advance(time.Minute)
	for i := 0; i < 10; i++ {
		done, code, _ := l.Chat(req(i+1), "same", false)
		if code != 0 {
			t.Fatal(i, code)
		}
		done()
	}
	if _, code, _ := l.Chat(req(11), "same", false); code != 429 {
		t.Fatal(code)
	}
	if _, code, _ := l.Chat(req(12), "another", false); code != 503 {
		t.Fatal(code)
	}
}

func TestObserveAndExpiry(t *testing.T) {
	l, advance := clock(false)
	for i := 0; i < 8; i++ {
		done, code, _ := l.Chat(req(1), "", true)
		if code != 0 {
			t.Fatal("blocked in observe mode")
		}
		done()
	}
	if l.Snapshot().ChatAccountHits != 3 {
		t.Fatal(l.Snapshot())
	}
	advance(day)
	l.Confirm(req(1), "known")
	if len(l.chatIPs)+len(l.chats) != 0 {
		t.Fatal("not expired")
	}
}
