package admin

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/storage"
)

const sample = "ABCD-1234-EFGH"
const key = "550e8400-e29b-41d4-a716-446655440000"

func TestStrictRequest(t *testing.T) {
	for body, want := range map[string]int{
		`{"account":"ABCD-1234-EFGH","acknowledge":true}`:                     200,
		`{"account":"ABCD-1234-EFGH","acknowledge":false}`:                    422,
		`{"account":"ABCD-1234-EFGH","acknowledge":false,"acknowledge":true}`: 400,
		`{"ACCOUNT":"ABCD-1234-EFGH","acknowledge":true}`:                     400,
		`{"account":null,"acknowledge":true}`:                                 400,
		`{"account":"ABCD-1234-EFGH","name":"wrong"}`:                         400,
		`{"account":"ABCD-1234-EFGH","acknowledge":true}{}`:                   400,
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		q := NewRequest("subscriptions/rotate")
		if got := q.Parse(r).HTTPStatus(); got != want {
			t.Errorf("%s: %d != %d", body, got, want)
		}
	}
}

func fixture(t *testing.T) Store {
	db, err := storage.Open(t.Context(), ":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return Store{DB: db}
}
func order() Request {
	q := NewRequest("accounts/block")
	q.Key = key
	q.Account = sample
	q.Acknowledge = true
	return q
}
func TestConcurrentOnce(t *testing.T) {
	s := fixture(t)
	var n, admitted atomic.Int32
	var wg sync.WaitGroup
	ctx := t.Context()
	for i := 0; i < 20; i++ {
		wg.Go(func() {
			v := s.Do(ctx, order(), func() int { admitted.Add(1); return 0 }, func() Result { n.Add(1); return Result{Data: "no-secrets"} })
			if code := v.HTTPStatus(); code != 200 && code != 202 {
				t.Error(code)
			}
			if b, _ := json.Marshal(v); strings.Contains(string(b), "no-secrets") {
				t.Error("opaque result leaked")
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 || admitted.Load() != 1 {
		t.Fatal("duplicate mutation or quota")
	}
	q := order()
	q.Account = "DEFG-1234-ABCD"
	if s.Do(ctx, q, nil, nil).Code != "IDEMPOTENCY_CONFLICT" {
		t.Fatal("conflicting payload accepted")
	}
	list := NewRequest("events/list")
	list.Limit = 2
	if v := s.List(ctx, list); v.HTTPStatus() != 200 || v.Data.(map[string]any)["nextCursor"] == nil {
		t.Fatal(v)
	}
}
func TestRetentionAndInterrupted(t *testing.T) {
	s := fixture(t)
	q := order()
	ctx, cancel := context.WithCancel(t.Context())
	s.Do(ctx, q, func() int { return 0 }, func() Result { cancel(); return Result{} })
	ctx = t.Context()
	if v := s.Do(ctx, order(), nil, nil); v.HTTPStatus() != 200 {
		t.Fatal(v)
	}
	if _, err := s.DB.Exec("UPDATE admin_operations SET status='running',updated_at=0"); err != nil {
		t.Fatal(err)
	}
	if s.Expire(ctx) != nil || s.Recover(ctx) != nil {
		t.Fatal("recovery failed")
	}
	if v := s.Do(ctx, order(), nil, nil); v.Data.(map[string]string)["status"] != "manualReview" {
		t.Fatal(v)
	}
	if _, err := s.DB.Exec("UPDATE admin_operations SET status='completed',updated_at=0"); err != nil {
		t.Fatal(err)
	}
	if s.Expire(ctx) != nil {
		t.Fatal("expiry failed")
	}
	if v := s.Do(ctx, order(), func() int { return 20 }, nil); v.HTTPStatus() != 429 {
		t.Fatal(v)
	}
}

func TestSyncOutageDoesNotLockAccount(t *testing.T) {
	for _, route := range []string{"sync/run", "accounts/sync"} {
		s := fixture(t)
		ctx := t.Context()
		newQuery := func() Request {
			q := NewRequest(route)
			q.Key = key
			if route == "accounts/sync" {
				q.Account = sample
			}
			return q
		}
		allow := func() int { return 0 }
		if v := s.Do(ctx, newQuery(), allow, func() Result { return Error(503, "PANEL_UNAVAILABLE") }); v.HTTPStatus() != 503 {
			t.Fatal(v)
		}
		if v := s.Do(ctx, newQuery(), allow, func() Result { return Result{} }); v.HTTPStatus() != 200 {
			t.Fatal(v)
		}
	}
}
func TestInterruptedReviewDoesNotDenyProtection(t *testing.T) {
	s := fixture(t)
	ctx := t.Context()
	allow := func() int { return 0 }
	if v := s.Do(ctx, order(), allow, func() Result { return Unavailable() }); v.HTTPStatus() != 202 {
		t.Fatal(v)
	}
	if v := s.Do(ctx, order(), nil, nil); v.Data.(map[string]string)["status"] != "manualReview" {
		t.Fatal(v)
	}
	q := order()
	q.Route = "subscriptions/protect"
	q.Key = "other-key"
	if v := s.Do(ctx, q, allow, func() Result { return Result{Status: 202} }); v.HTTPStatus() != 202 {
		t.Fatal(v)
	}
	for _, key := range []string{"excluded-one", "excluded-two"} {
		q := order()
		q.Key = key
		q.Route = "subscriptions/exclude"
		if v := s.Do(ctx, q, allow, func() Result { return Result{} }); v.HTTPStatus() != 200 {
			t.Fatal(v)
		}
	}
	q = order()
	q.Key = "locked"
	if v := s.Do(ctx, q, nil, nil); v.Code != "OPERATION_IN_PROGRESS" {
		t.Fatal(v)
	}
}
