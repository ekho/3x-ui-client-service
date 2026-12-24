package devices

import (
	"context"
	"database/sql"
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

type testPanel struct {
	model.Panel
	devices []model.Device
}

func (p *testPanel) Devices(context.Context, string) ([]model.Device, error) { return p.devices, nil }
func (p *testPanel) Unlink(_ context.Context, email string, id int64) error {
	for i, d := range p.devices {
		if email == "owner@example.invalid" && d.ID == id && !d.Blocked {
			p.devices = append(p.devices[:i], p.devices[i+1:]...)
			return nil
		}
	}
	return errors.New("invalid target")
}

type testBlocking struct{ *testPanel }

func (p testBlocking) UserBlocked(_ context.Context, _ model.Client, d model.Device) (bool, error) {
	return d.ID == 32, nil
}
func (p testBlocking) SetUserBlocked(_ context.Context, _ model.Client, d model.Device, value bool) error {
	for i, row := range p.devices {
		if row.ID == d.ID && row.ID == 32 {
			p.devices[i].Blocked = value
			return nil
		}
	}
	return errors.New("not allowed")
}

type sessions struct{ model.Sessions }

func (s sessions) Verify(_ context.Context, token string) (model.Identity, error) {
	id := model.Identity{AccountID: "owner", ConfirmedAt: time.Now()}
	switch token {
	case "old":
		id.ConfirmedAt = id.ConfirmedAt.Add(-6 * time.Minute)
	case "other":
		id.AccountID = "other"
	case "valid":
	default:
		return model.Identity{}, errors.New("bad cookie")
	}
	return id, nil
}

type fixture struct {
	db      *sql.DB
	handler http.Handler
	panel   *testPanel
	sub     string
	pending bool
}

func setup(t *testing.T, blocking bool) *fixture {
	t.Helper()
	db, err := storage.Open(t.Context(), ":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec("INSERT INTO accounts (id,state,created_at,resume_state,chat_id) VALUES ('owner','active',1,'active','chat')")
	if err != nil {
		t.Fatal(err)
	}
	p := &testPanel{devices: []model.Device{
		{ID: 32, App: "Happ/1.0 private", OS: "TestOS", Model: "Tablet", Fingerprint: "raw-secret", FirstSeen: 12, LastSeen: 1700000000000},
		{ID: 33, App: "INCY", Model: "admin-blocked", Blocked: true},
	}}
	f := &fixture{db: db, panel: p, sub: "example-token"}
	var panel model.Panel = p
	if blocking {
		panel = testBlocking{p}
	}
	live := func(context.Context, string) (model.Client, error) {
		return model.Client{ID: 99, Email: "owner@example.invalid", Enabled: true, LimitHWID: 2, SubID: f.sub}, nil
	}
	f.handler, err = New(db, panel, sessions{}, live, make([]byte, 32), RotationGuard{
		Lock:    func(string) func() { return func() {} },
		Pending: func(context.Context, *sql.DB, string) (bool, error) { return f.pending, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *fixture) request(t *testing.T, token, action, body string, status int) list {
	t.Helper()
	method := "GET"
	if action != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "/api/devices"+action, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.AddCookie(&http.Cookie{Name: "cs_session", Value: token})
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != status || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("%s: got %d; want %d", action, w.Code, status)
	}
	for _, private := range []string{"owner@example.invalid", "example-token", "private", "raw-secret", "admin-blocked", "fingerprint", "firstSeen"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatalf("private value in response: %s", private)
		}
	}
	var out list
	if status == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestListRenameAndUnlink(t *testing.T) {
	f := setup(t, false)
	f.request(t, "", "", "", 401)
	f.request(t, "invalid", "", "", 401)
	a := f.request(t, "old", "", "", 200)
	if a.CanBlock || a.Limit != 2 || len(a.Devices) != 1 || a.Devices[0].App != "Happ" || a.Devices[0].LastSeen != 1700000000 {
		t.Fatal(a)
	}
	ref := a.Devices[0].Ref
	cmd := `{"ref":"` + ref + `"}`
	f.request(t, "old", "/unlink", cmd, 403)
	f.request(t, "other", "/unlink", cmd, 409)
	f.request(t, "valid", "/block", cmd, 501)
	f.request(t, "valid", "/clear", cmd, 404)
	f.request(t, "valid", "/rename", cmd, 400)
	f.request(t, "valid", "/rename", `{"ref":"`+ref+`","name":"a\nb"}`, 400)
	f.request(t, "valid", "/unlink", `{"ref":"`+ref+`","email":"fake"}`, 400)
	label := f.request(t, "valid", "/rename", `{"ref":"`+ref+`","name":"  My phone "}`, 200)
	if label.Devices[0].Name != "My phone" {
		t.Fatal(label)
	}
	f.pending = true
	f.request(t, "valid", "/unlink", cmd, 503)
	f.pending = false
	f.sub = "rotated"
	f.request(t, "valid", "/unlink", cmd, 409)
	f.sub = "example-token"
	f.panel.devices[0].FirstSeen++
	f.request(t, "valid", "/unlink", cmd, 409)
	if f.request(t, "valid", "", "", 200).Devices[0].Name != "" {
		t.Fatal("old name inherited by reused ID")
	}
	f.panel.devices[0].FirstSeen--
	deleted := f.request(t, "valid", "/unlink", cmd, 200)
	if deleted.Devices == nil || len(deleted.Devices) != 0 || len(f.panel.devices) != 1 || !f.panel.devices[0].Blocked {
		t.Fatal("incorrect unlink")
	}
	f.request(t, "valid", "/unlink", cmd, 409)
}

func TestConditionalBlock(t *testing.T) {
	f := setup(t, true)
	row := f.request(t, "valid", "", "", 200)
	if !row.CanBlock || len(row.Devices) != 1 {
		t.Fatal(row)
	}
	cmd := `{"ref":"` + row.Devices[0].Ref + `"}`
	blocked := f.request(t, "valid", "/block", cmd, 200)
	if len(blocked.Devices) != 1 || !blocked.Devices[0].Blocked {
		t.Fatal(blocked)
	}
	f.request(t, "valid", "/unlink", cmd, 409)
	cmd = `{"ref":"` + blocked.Devices[0].Ref + `"}`
	f.request(t, "valid", "/unlink", cmd, 409)
	active := f.request(t, "valid", "/unblock", cmd, 200)
	if active.Devices[0].Blocked || !f.panel.devices[1].Blocked {
		t.Fatal("wrong ownership")
	}
}

func TestLifecycle(t *testing.T) {
	f := setup(t, false)
	row := f.request(t, "valid", "", "", 200)
	for _, event := range []string{"quarantined", "archived", "rotated", "deleted"} {
		f.request(t, "valid", "/rename", `{"ref":"`+row.Devices[0].Ref+`","name":"test"}`, 200)
		tx, err := f.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = OnLifecycle(t.Context(), tx, "owner", event); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		out := f.request(t, "valid", "", "", 200)
		if (out.Devices[0].Name == "") != (event == "rotated" || event == "deleted") {
			t.Fatal(event)
		}
	}
}
