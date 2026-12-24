package support

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/storage"
)

type fake struct {
	model.Account
	valid   bool
	limited bool
}

func (f *fake) ByClient(context.Context, int64) (model.Account, error) { return f.Account, nil }
func (f *fake) ByID(context.Context, string) (model.Account, error)    { return f.Account, nil }
func (f *fake) Verify(_ context.Context, v string) (model.Identity, error) {
	if f.valid && v == "session" {
		return model.Identity{AccountID: f.ID, SessionID: "confirmed"}, nil
	}
	return model.Identity{}, errors.New("revoked")
}
func (f *fake) RevokeAll(context.Context, string, string) error { return nil }
func (f *fake) ChatDialog(*http.Request, string, string, bool) (func(), int, int) {
	if f.limited {
		return nil, 429, 42
	}
	return func() {}, 0, 0
}

type fixture struct {
	*Service
	*fake
	calls   chan request
	handler func(request) reply
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{fake: &fake{Account: model.Account{ID: "test", ClientID: 42, SubIDHash: digest("sub-key"), State: "active"}, valid: true}, calls: make(chan request, 10)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "workflow" || pass != "sample" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			t.Error("wrong upstream headers")
		}
		var in request
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Contract != contract {
			t.Error("wrong contract")
		}
		f.calls <- in
		_ = json.NewEncoder(w).Encode(f.handler(in))
	}))
	t.Cleanup(server.Close)
	db, e := storage.Open(t.Context(), ":memory:", "")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, e = db.Exec("INSERT INTO accounts(id,state,created_at,resume_state,chat_id) VALUES('test','active',1,'active','opaque-id')"); e != nil {
		t.Fatal(e)
	}
	f.Service, e = New(db, Config{URL: server.URL, Username: "workflow", Password: "sample", ContractV1: true, TicketKey: bytes.Repeat([]byte{1}, 32), Lookup: f.fake, Sessions: f.fake, Limit: f.fake,
		Resolve: func(ctx context.Context, key string) (model.Client, error) {
			return model.Client{ID: 42, SubID: "sub-key"}, nil
		}, Check: func(context.Context, string) error { return nil }})
	if e != nil {
		t.Fatal(e)
	}
	f.client.Transport = server.Client().Transport
	f.handler = func(in request) reply { return reply{Mode: in.Mode, Contract: contract, Output: "received"} }
	return f
}
func (f *fixture) post(t *testing.T, in input, cookie bool, want int) response {
	t.Helper()
	body, _ := json.Marshal(in)
	r := httptest.NewRequest("POST", "/api/support/chat", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://example.test")
	if cookie {
		r.AddCookie(&http.Cookie{Name: "cs_session", Value: "session"})
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	if w.Code != want || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || strings.Contains(w.Body.String(), "opaque-id") {
		t.Fatalf("status %d expected %d; private response expected", w.Code, want)
	}
	var out response
	if want == 200 && json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("invalid reply")
	}
	if want == 429 && w.Header().Get("Retry-After") != "42" {
		t.Fatal("missing delay")
	}
	return out
}

func TestTemporaryAndAppendOnly(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct{ key, state, mode string }{{"", "active", temporary}, {"sub-key", "pending", temporary}, {"sub-key", "active", appendOnly}} {
		f.State = tc.state
		out := f.post(t, input{Key: tc.key, Action: history}, false, 200)
		if out.Mode != tc.mode || out.Context == "" || len(f.calls) != 0 || len(out.Messages) > 0 {
			t.Fatal("unauthorized load reached history")
		}
		in := input{Key: tc.key, Action: send, ChatInput: "help", Context: out.Context}
		f.post(t, in, false, 200)
		x := <-f.calls
		if x.Mode != tc.mode || x.SessionID == "" || x.SessionID == x.HistoryID || (x.HistoryID != "") != (tc.mode == appendOnly) {
			t.Fatal("wrong context isolation")
		}
		f.post(t, in, false, 200)
		if (<-f.calls).SessionID != x.SessionID {
			t.Fatal("lost dialog")
		}
		in.Context = ""
		f.post(t, in, false, 200)
		if (<-f.calls).SessionID == x.SessionID {
			t.Fatal("reused dialog")
		}
		in.Context = out.Context + "a"
		f.post(t, in, false, 403)
	}
}

func TestHistoryAndInvalidation(t *testing.T) {
	f := setup(t)
	f.handler = func(x request) reply {
		return reply{Contract: contract, Mode: full, Messages: []message{{Role: "user", Text: "help", Unauthenticated: true}}}
	}
	in := input{Account: "test", Action: history}
	f.post(t, in, false, 403)
	out := f.post(t, in, true, 200)
	if x := <-f.calls; x.HistoryID != "opaque-id" || x.SessionID != x.HistoryID || len(out.Messages) != 1 || !out.Messages[0].Unauthenticated {
		t.Fatal("wrong history")
	}
	in.Context = out.Context
	f.valid = false
	f.post(t, in, true, 403)
	f.post(t, input{Key: "sub-key", Context: out.Context, Action: history}, false, 403)
	f.post(t, input{Key: "old-key", Action: history}, false, 403)
	f.limited = true
	f.post(t, input{Action: history}, false, 429)
	if len(f.calls) != 0 {
		t.Fatal("invalid request reached upstream")
	}
}

func TestFailClosed(t *testing.T) {
	f := setup(t)
	cfg := f.cfg
	cfg.ContractV1 = false
	if _, e := New(f.db, cfg); e == nil {
		t.Fatal("missing opt-in")
	}
	f.handler = func(x request) reply {
		return reply{Mode: appendOnly, Contract: contract, Messages: []message{{Role: "user", Text: "private"}}, Output: "no"}
	}
	f.post(t, input{Action: send, Key: "sub-key", ChatInput: "hello"}, false, 502)
	f.handler = func(x request) reply { return reply{Output: "wrong protocol"} }
	f.post(t, input{Action: send, ChatInput: "help"}, false, 502)
}

func TestLifecycleRetries(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	tx, e := f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = Lifecycle(ctx, tx, "test", "deleted"); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = f.Flush(ctx); e == nil {
		t.Fatal("did not require ack")
	}
	f.handler = func(x request) reply { return reply{Contract: contract, Deleted: true} }
	if e = f.Flush(ctx); e != nil {
		t.Fatal(e)
	}
	if e = f.Flush(ctx); e != nil {
		t.Fatal(e)
	}
	if len(f.calls) != 2 {
		t.Fatal("wrong retry count")
	}
	for len(f.calls) > 0 {
		if q := <-f.calls; q.Action != "deleteHistory" || q.HistoryID != "opaque-id" {
			t.Fatal("wrong deletion")
		}
	}
}

func TestTicketRotation(t *testing.T) {
	f := setup(t)
	acc := access{mode: temporary}
	old, _, _ := f.ticket(acc, "", "")
	f.cfg.PreviousTicketKey = f.cfg.TicketKey
	f.cfg.PreviousUntil = time.Now().Add(time.Minute)
	f.cfg.TicketKey = bytes.Repeat([]byte{2}, 32)
	if _, _, ok := f.ticket(acc, "", old); !ok {
		t.Fatal("rejected grace period")
	}
	f.cfg.PreviousUntil = time.Now().Add(-time.Minute)
	if _, _, ok := f.ticket(acc, "", old); ok {
		t.Fatal("accepted retired key")
	}
}

func TestBrowserCannotChoosePrivateWorkflowFields(t *testing.T) {
	f := setup(t)
	for _, raw := range []string{
		`{"action":"loadPreviousSession","sessionId":"untrusted"}`,
		`{"action":"sendMessage","chatInput":"help","mode":"full"}`,
		`{"action":"loadPreviousSession","historyId":"unknown"}`,
		`{"action":"loadPreviousSession","key":"sub-key","account":"test"}`,
		`{"action":"deleteHistory"}`,
		`{"action":"loadPreviousSession"}{}`,
		`{"action":"sendMessage","chatInput":"` + strings.Repeat("x", 16<<10) + `"}`,
	} {
		r := httptest.NewRequest("POST", "/api/support/chat", strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		if w.Code != 400 || len(f.calls) > 0 {
			t.Fatal("accepted invalid request")
		}
	}
}

func TestRevocationWhileReadingHistory(t *testing.T) {
	f := setup(t)
	started, release := make(chan struct{}), make(chan struct{})
	f.handler = func(x request) reply {
		close(started)
		<-release
		return reply{Contract: contract, Mode: full, Messages: []message{{Role: "user", Text: "private"}}}
	}
	r := httptest.NewRequest("POST", "/api/support/chat", strings.NewReader(`{"action":"loadPreviousSession","account":"test"}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: "cs_session", Value: "session"})
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); f.ServeHTTP(w, r) }()
	select {
	case <-started:
	case <-done:
		t.Fatal("workflow not reached")
	}
	f.valid = false
	close(release)
	<-done
	if w.Code != 403 || w.Body.Len() != 0 {
		t.Fatal("history exposed after session revocation")
	}
}

func TestLinkRotationInvalidatesSurvivingSessionTicket(t *testing.T) {
	f := setup(t)
	in := input{Account: "test", Action: history}
	out := f.post(t, in, true, 200)
	f.SubIDHash = digest("replacement")
	in.Context = out.Context
	f.post(t, in, true, 403)
	if len(f.calls) != 1 {
		t.Fatal("replayed pre-rotation support ticket")
	}
}
