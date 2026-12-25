package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/adminlimits"
	"github.com/ekho/3x-ui-client-service/internal/config"
)

// A master with two remote listeners. Client reads use a numeric ID, whereas
// clients/update receives the VLESS UUID in its "id" field.
type rotationMaster struct {
	mu      sync.Mutex
	client  masterClient
	offline bool
}

type masterClient struct {
	Enabled bool
	Link    string
	UUID    string
	Total   int64
	Updated int64
}

func (p *rotationMaster) snapshot() masterClient {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.client
}

func (p *rotationMaster) setOffline(v bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.offline = v
}

func (p *rotationMaster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := &p.client
	path := r.URL.Path
	if !strings.HasPrefix(path, "/panel/api/") {
		if !c.Enabled || !strings.HasSuffix(path, "/"+c.Link) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("feed-allowed"))
		return
	}
	var obj any
	switch strings.TrimPrefix(path, "/panel/api/") {
	case "clients/list/paged":
		items := []any{}
		if k := r.URL.Query().Get("search"); k == "" || k == c.Link {
			items = append(items, map[string]any{"email": "fixture", "subId": c.Link, "createdAt": 123})
		}
		obj = map[string]any{"page": 1, "total": 1, "filtered": len(items), "pageSize": 200, "items": items}
	case "clients/get/fixture":
		obj = map[string]any{
			"client": map[string]any{
				"id": 7, "email": "fixture", "subId": c.Link, "uuid": c.UUID, "enable": c.Enabled,
				"createdAt": 123, "updatedAt": c.Updated, "totalGB": c.Total, "up": 1, "down": 2,
			},
			"inboundIds": []int{11, 12},
		}
	case "clients/update/fixture":
		var edit struct {
			ID      string
			Enable  *bool
			SubID   string
			TotalGB int64
		}
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&edit) != nil || edit.Enable == nil || edit.ID == "" || edit.SubID == "" {
			w.WriteHeader(400)
			return
		}
		*c = masterClient{*edit.Enable, edit.SubID, edit.ID, edit.TotalGB, time.Now().UnixMilli()}
	case "clients/hwids/fixture":
		obj = []any{}
	case "inbounds/list":
		obj = []map[string]any{
			{"id": 11, "nodeId": 2, "enable": true, "protocol": "vless"},
			{"id": 12, "nodeId": 3, "enable": true, "protocol": "vless"},
		}
	case "nodes/list":
		status := "online"
		if p.offline {
			status = "offline"
		}
		node := func(id int, guid, state string) map[string]any {
			return map[string]any{"id": id, "guid": guid, "status": state,
				"xrayState": "running", "configDirty": false, "lastHeartbeat": time.Now().Unix()}
		}
		obj = []any{
			node(2, "51df8399-af09-4047-88cd-0ce257b30ee1", status),
			node(3, "0abf6006-ae7e-4604-b541-f06584c2e000", "online"),
		}
	default:
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": obj})
}

// The app reads the full client list, so every test needs a separate schema.
func rotationDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("no PostgreSQL fixture")
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("expected PostgreSQL fixture URL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var id [10]byte
	rand.Read(id[:])
	schema := "rotation_" + hex.EncodeToString(id[:])
	if _, err = db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

type rotationFixture struct {
	t      *testing.T
	panel  *rotationMaster
	app    *app
	id     string
	cookie *http.Cookie
}

func newRotationFixture(t *testing.T, dsn string) *rotationFixture {
	t.Helper()
	p := &rotationMaster{client: masterClient{Enabled: true, Link: "initial-link", UUID: "74ae7883-bd65-4565-801b-f9dffb263ee7", Total: 1000}}
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	c := config.Config{
		Public: "https://portal.example.test", Raw: "/sub", JSON: "/json", Clash: "/clash", Title: "Test",
		PanelURL: server.URL, Upstream: server.URL, Admin: true, Activation: true, Cabinet: true,
		Rotation: true, RotationVersion: "v1", Groups: []string{"ungrouped"}, SQLitePath: t.TempDir() + "/test.db",
		Secrets: map[string]string{"DB_DSN": dsn, "ROTATION_KEY": strings.Repeat("x", 32)},
	}
	for _, k := range []string{"SESSION_KEY", "PIN_PEPPER", "ADMIN_API_TOKEN", "OTP_KEY", "XUI_API_TOKEN"} {
		c.Secrets[k] = strings.Repeat(k, 6)
	}
	// The fixture polls the private status endpoint in a tight loop.
	c.AdminLimits, _ = adminlimits.Parse(`{"perSecond":10000}`)
	a, err := newApp(c)
	if err != nil {
		t.Fatal(err)
	}
	f := &rotationFixture{t: t, panel: p, app: a}
	f.open()
	id, err := a.private.Load().accounts.ByClient(t.Context(), 7)
	if err != nil {
		t.Fatal(err)
	}
	f.id = id.ID
	w := f.request("/admin/issue", `{"account":"`+f.id+`","purpose":"activate"}`, 200)
	var code struct{ Code string }
	if json.Unmarshal(w.Body.Bytes(), &code) != nil || len(code.Code) != 8 {
		t.Fatal("activation code not issued")
	}
	f.request("/api/auth/activate", `{"account":"`+f.id+`","pin":"493712","code":"`+code.Code+`"}`, 200)
	f.login()
	return f
}

func (f *rotationFixture) open() {
	h, err := f.app.open(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = h.db.Close() })
	f.app.private.Store(h)
	if err = h.accounts.Sync(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rotationFixture) login() {
	res := f.request("/api/auth/login", `{"account":"`+f.id+`","pin":"493712"}`, 200)
	if len(res.Result().Cookies()) != 1 {
		f.t.Fatal("missing login cookie")
	}
	f.cookie = res.Result().Cookies()[0]
}

func (f *rotationFixture) request(path, body string, want int) *httptest.ResponseRecorder {
	f.t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", f.app.c.Public)
	w := httptest.NewRecorder()
	if strings.HasPrefix(path, "/admin/") {
		r.Header.Set("Authorization", "Bearer "+f.app.c.Secrets["ADMIN_API_TOKEN"])
		f.app.admin(w, r)
	} else {
		if f.cookie != nil {
			r.AddCookie(f.cookie)
		}
		f.app.ServeHTTP(w, r)
	}
	if w.Code != want {
		f.t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
	}
	return w
}

func (f *rotationFixture) run() {
	ctx, cancel := context.WithCancel(f.t.Context())
	h := f.app.private.Load()
	done := make(chan struct{})
	go func() { defer close(done); h.rotation.Run(ctx) }()
	f.t.Cleanup(func() { cancel(); <-done })
}

func (f *rotationFixture) wait(message string, ready func() bool) {
	f.t.Helper()
	deadline := time.Now().Add(14 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.t.Fatal(message)
}

func (f *rotationFixture) account(pending, protected bool, link string) {
	f.t.Helper()
	res := f.request("/api/account", "", 200)
	var view struct {
		Pending, Protected bool
		Enabled            bool `json:"rotation_enabled"`
		SubID              *string
	}
	if json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Pending != pending || view.Protected != protected || !view.Enabled {
		f.t.Fatal("incorrect account state")
	}
	if link == "" && (view.SubID != nil || strings.Contains(res.Body.String(), "subId")) || link != "" && (view.SubID == nil || *view.SubID != link) {
		f.t.Fatal("wrong link visibility")
	}
}

func (f *rotationFixture) denied(key string) {
	f.t.Helper()
	for _, path := range []string{"/sub/" + key, "/json/" + key, "/clash/" + key, "/sub/" + key + "?html=1", "/sub/" + key + "?format=base64"} {
		res := f.request(path, "", 404)
		if strings.Contains(res.Body.String(), key) || strings.Contains(res.Body.String(), "feed-allowed") {
			f.t.Fatal("blocked profile leaked")
		}
	}
}

func (f *rotationFixture) command(action string) {
	f.t.Helper()
	f.request("/admin/subscriptions/"+action, `{"account":"`+f.id+`","acknowledge":true}`, 202)
}

func (f *rotationFixture) status(protection, rotation string) bool {
	f.t.Helper()
	w := f.request("/admin/subscriptions/status", `{"account":"`+f.id+`"}`, 200)
	var status struct{ Protection, Rotation string }
	if json.Unmarshal(w.Body.Bytes(), &status) != nil {
		f.t.Fatal("invalid operator status")
	}
	return status.Protection == protection && status.Rotation == rotation
}

func TestRotationResumesWithFreshMasterReport(t *testing.T) {
	f := newRotationFixture(t, "")
	before := f.panel.snapshot()
	f.account(false, false, before.Link)
	f.request("/sub/"+before.Link, "", 200)
	const endpoint = "/api/subscriptions/rotate"
	const ack = `{"acknowledge":true}`
	f.request(endpoint, ack, 403)
	f.panel.setOffline(true)
	f.request("/api/auth/confirm", `{"pin":"493712"}`, 200)
	f.request(endpoint, ack, 503)
	if f.panel.snapshot() != before || !f.status("none", "idle") {
		t.Fatal("offline preflight started a replacement")
	}
	f.panel.setOffline(false)
	f.request("/api/auth/confirm", `{"pin":"493712"}`, 200)
	f.request(endpoint, ack, 202)
	f.account(true, false, "")
	f.denied(before.Link)
	// Restart with a persisted operation and an unreachable node. No HTTP
	// request must trigger an independent second credential replacement.
	f.panel.setOffline(true)
	if err := f.app.private.Load().db.Close(); err != nil {
		t.Fatal(err)
	}
	f.open()
	f.run()
	f.wait("new keys were not written", func() bool { return f.panel.snapshot().UUID != before.UUID })
	after := f.panel.snapshot()
	if after.Link == before.Link || !f.status("none", "pending") {
		t.Fatal("unconfirmed rotation completed")
	}
	f.denied(after.Link)
	f.account(true, false, "")
	f.panel.setOffline(false)
	f.wait("fresh heartbeat did not complete rotation", func() bool { return f.status("none", "complete") })
	if f.panel.snapshot() != after {
		t.Fatal("retry rotated keys twice")
	}
	f.account(false, false, after.Link)
	f.denied(before.Link)
	f.request("/sub/"+after.Link, "", 200)
}

func TestProtectAndRestoreThroughHTTP(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			dsn := ""
			if engine == "postgres" {
				dsn = rotationDSN(t)
			}
			f := newRotationFixture(t, dsn)
			before := f.panel.snapshot()
			h := f.app.private.Load()
			// A browser session alone must never authorize this action.
			for _, handler := range []http.HandlerFunc{f.app.ServeHTTP, f.app.admin} {
				r := httptest.NewRequest("POST", "/admin/subscriptions/protect", strings.NewReader(`{"account":"`+f.id+`","acknowledge":true}`))
				r.Header.Set("Content-Type", "application/json")
				r.AddCookie(f.cookie)
				w := httptest.NewRecorder()
				handler(w, r)
				if w.Code != 401 && w.Code != 404 {
					t.Fatal("operator route available to browser")
				}
			}
			f.command("protect")
			f.request("/api/account", "", 401)
			f.denied(before.Link)
			f.run()
			f.wait("protection did not finish", func() bool { return f.status("blocked", "complete") })
			after := f.panel.snapshot()
			if after.Link == before.Link || after.UUID == before.UUID || after.Enabled {
				t.Fatal("hold did not replace both credentials while disabled")
			}
			if err := h.accounts.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			f.login()
			f.account(false, true, "")
			// An external renewal enables the panel but cannot clear the hold.
			f.panel.mu.Lock()
			f.panel.client.Enabled = true
			f.panel.client.Total = 2000
			f.panel.mu.Unlock()
			f.denied(after.Link)
			if err := h.rotation.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if c := f.panel.snapshot(); c.Enabled || c.Total != 2000 {
				t.Fatal("renewal lost or access reopened")
			}
			f.command("restore")
			f.wait("hold not released", func() bool { return f.status("none", "complete") })
			if c := f.panel.snapshot(); !c.Enabled || c.Total != 2000 || c.UUID != after.UUID {
				t.Fatal("restore lost rights or changed credentials")
			}
			f.account(false, false, after.Link)
			f.denied(before.Link)
			f.request("/sub/"+after.Link, "", 200)
			var n int
			if err := h.db.QueryRow("SELECT COUNT(*) FROM protection_history WHERE account_id=$1 AND restored_at>0 AND conflict_count=1", f.id).Scan(&n); err != nil || n != 1 {
				t.Fatalf("missing conflict or restoration history %v", err)
			}
		})
	}
}

func TestEmergencyRotationRequiresOperatorExclusion(t *testing.T) {
	f := newRotationFixture(t, "")
	before := f.panel.snapshot()
	f.panel.setOffline(true)
	f.command("emergency")
	f.run()
	f.wait("offline master member stopped emergency replacement", func() bool { return f.panel.snapshot().UUID != before.UUID })
	after := f.panel.snapshot()
	if after.Link == before.Link || !f.status("none", "pending") {
		t.Fatal("emergency replacement bypassed synchronization")
	}
	f.request("/api/account", "", 401)
	f.login()
	f.account(true, false, "")
	f.denied(after.Link)
	const route = "/admin/subscriptions/exclude"
	body := `{"account":"` + f.id + `","acknowledge":true,`
	f.request(route, body+`"node":"2"}`, 400)
	f.request(route, body+`"node":"9","decommissioned":true}`, 409)
	if !f.status("none", "pending") {
		t.Fatal("invalid exclusion released new credentials")
	}
	f.request(route, body+`"node":"2","decommissioned":true}`, 202)
	f.wait("remaining healthy node did not confirm", func() bool { return f.status("none", "complete") })
	f.account(false, false, after.Link)
	f.denied(before.Link)
	f.request("/sub/"+after.Link, "", 200)
}
