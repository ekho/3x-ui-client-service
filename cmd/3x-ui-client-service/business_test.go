package main

import (
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/admin"
)

func TestBusinessIntegration(t *testing.T) {
	f := newRotationFixture(t, "")
	h := f.app.private.Load()
	in := admin.Input{Account: f.id, Acknowledge: true}
	call := func(route string, input admin.Input, want int) admin.Result {
		t.Helper()
		res := f.app.business(t.Context(), h, route, input)
		if res.Status == 0 {
			res.Status = 200
		}
		if res.Status != want {
			t.Fatalf("%s returned %d %s", route, res.Status, res.Code)
		}
		return res
	}
	for _, find := range []admin.Input{{ClientID: 7}, {Email: "fixture"}} {
		got := call("accounts/find", find, 200).Data.(map[string]any)
		if got["account"] != f.id || got["hasPin"] != true || got["sessionsCount"] != int64(1) {
			t.Fatal("wrong account details")
		}
	}
	call("accounts/find", admin.Input{ClientID: 7, Email: "fixture"}, 422)
	call("accounts/find", admin.Input{Email: "unknown"}, 404)
	if got := call("subscriptions/link", in, 200).Data.(map[string]any)["link"]; got != "https://portal.example.test/sub/initial-link" {
		t.Fatal("wrong link")
	}
	call("accounts/block", in, 200)
	if f.panel.snapshot().Enabled {
		t.Fatal("client still enabled")
	}
	if _, err := h.sessions.Verify(t.Context(), f.cookie.Value); err == nil {
		t.Fatal("session survived admin block")
	}
	call("subscriptions/link", in, 403)
	call("accounts/sync", in, 200)
	call("accounts/unblock", in, 200)
	if !f.panel.snapshot().Enabled {
		t.Fatal("client still disabled")
	}
	call("subscriptions/exclude", in, 422)
	call("subscriptions/rotate", in, 202)
	call("subscriptions/link", in, 409)
	call("subscriptions/status", in, 200)
}
