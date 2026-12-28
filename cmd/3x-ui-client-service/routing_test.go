package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/adminlimits"
	"github.com/ekho/3x-ui-client-service/internal/config"
)

func TestRoutingRevisions(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			c := config.Config{Public: "https://portal.example.test", PanelURL: "https://panel.example.test", Upstream: "https://panel.example.test", Raw: "/sub", JSON: "/json", Clash: "/clash", Admin: true, Cabinet: true, SQLitePath: dir + "/test.db", PolicyPath: dir + "/policy.json", Secrets: map[string]string{}}
			for _, k := range []string{"SESSION_KEY", "PIN_PEPPER", "ADMIN_API_TOKEN", "OTP_KEY", "XUI_API_TOKEN"} {
				c.Secrets[k] = strings.Repeat(k, 6)
			}
			if engine == "postgres" {
				c.Secrets["DB_DSN"] = rotationDSN(t)
			}
			c.AdminLimits, _ = adminlimits.Parse(`{"perSecond":1000}`)
			const policy = `{"direct_dns_url":"https://192.0.2.1/dns-query","proxy_dns_url":"https://192.0.2.2/dns-query","rules":{"forceDirect":["fixed.example"]}}`
			if err := os.WriteFile(c.PolicyPath, []byte(policy), 0600); err != nil {
				t.Fatal(err)
			}
			boot := func() *app {
				a, err := newApp(c)
				if err != nil {
					t.Fatal(err)
				}
				return a
			}
			connect := func(a *app) *privateAPI {
				h, err := a.open(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				a.private.Store(h)
				t.Cleanup(func() { _ = h.db.Close() })
				return h
			}
			a := boot()
			if a.routing.Current() != nil {
				t.Fatal("cold boot without snapshot accepted")
			}
			h := connect(a)
			check := func(method, body string, n, want int) string {
				t.Helper()
				var key string
				if n > 0 {
					key = fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
				}
				w := v1(a, "routing/"+method, body, key)
				data := w.Body.String()
				if w.Code != want || strings.Contains(data, "dns-query") || strings.Contains(data, "fixed.example") {
					t.Fatalf("%s: %d %s", method, w.Code, data)
				}
				return data
			}
			if !strings.Contains(check("get", "{}", 0, 200), `"revision":0`) {
				t.Fatal("missing initial revision")
			}
			for _, rules := range []string{`{"Block":[]}`, `{"block":[],"block":[]}`, `{"rev":null}`, `{"fwd":{"forceProxy":[null]}}`, `{"rev":{"block":[]}}`, `{"dns":"unsafe"}`} {
				check("apply", `{"expectedRevision":0,"acknowledge":true,"rules":`+rules+`}`, 1, 400)
			}
			check("apply", `{"expectedRevision":0,"acknowledge":true,"rules":{"forceProxy":["fixed.example"]}}`, 1, 422)
			const apply = `{"expectedRevision":0,"acknowledge":true,"rules":{"forceProxy":["new.example"],"rev":{"forceDirect":["rev.example"]}}}`
			a.feeds.entries["cached"] = &feedEntry{}
			check("apply", apply, 2, 200)
			if len(a.feeds.entries) != 0 || len(a.routing.Current().Rules.ForceProxy) != 1 {
				t.Fatal("activation did not update policy and clear cache")
			}
			a.feeds.entries["cached"] = &feedEntry{}
			check("apply", apply, 2, 200)
			check("apply", apply, 3, 409)
			if len(a.feeds.entries) != 1 {
				t.Fatal("replay or conflict cleared cache")
			}
			path := c.SQLitePath + ".routing.json"
			if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
				t.Fatal("snapshot permissions")
			}
			snapshot, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(snapshot), "dns-query") || strings.Contains(string(snapshot), "fixed.example") {
				t.Fatal("snapshot unexpectedly contains base")
			}
			if err := h.db.Close(); err != nil {
				t.Fatal(err)
			}
			check("get", "{}", 0, 503)
			a = boot()
			if p := a.routing.Current(); p == nil || len(p.Rules.ForceProxy) != 1 || len(p.Rules.ForceDirect) != 1 {
				t.Fatal("offline startup lost overrides or base")
			}
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if boot().routing.Current() != nil {
				t.Fatal("corrupt snapshot accepted")
			}
			if err := os.WriteFile(path, snapshot, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path+".pending", []byte("partial"), 0600); err != nil {
				t.Fatal(err)
			}
			a = boot()
			if a.routing.Current() != nil {
				t.Fatal("ambiguous pending revision served")
			}
			h = connect(a)
			if len(a.routing.Current().Rules.ForceProxy) != 1 {
				t.Fatal("database recovery failed")
			}
			check("rollback", `{"expectedRevision":1,"revision":0,"acknowledge":true}`, 4, 200)
			if len(a.routing.Current().Rules.ForceProxy) != 0 || len(a.routing.Current().Rules.ForceDirect) != 1 {
				t.Fatal("rollback lost base or retained overrides")
			}
			if !strings.Contains(check("get", `{"revision":1}`, 0, 200), "new.example") {
				t.Fatal("revision overwritten")
			}
			if !strings.Contains(check("list", `{"limit":1}`, 0, 200), `"nextCursor":"2"`) || !strings.Contains(check("list", `{"cursor":"2"}`, 0, 200), `"revision":1`) {
				t.Fatal("invalid paging")
			}
			var n int
			if err := h.db.QueryRow("SELECT COUNT(*) FROM admin_events WHERE action='routing/rollback' AND outcome=200").Scan(&n); err != nil || n != 1 {
				t.Fatal("missing audit")
			}
			if err := os.Mkdir(path+".pending", 0700); err != nil {
				t.Fatal(err)
			}
			check("rollback", `{"expectedRevision":2,"revision":1,"acknowledge":true}`, 5, 503)
			if !strings.Contains(check("get", "{}", 0, 200), `"revision":2`) {
				t.Fatal("failed activation committed")
			}
			if err := os.Remove(path + ".pending"); err != nil {
				t.Fatal(err)
			}
			check("rollback", `{"expectedRevision":2,"revision":1,"acknowledge":true}`, 5, 200)
			const rows = `"entries":[{"list":"foreignIps","value":"203.0.113.1","comment":"support"}]`
			check("preview", `{"operation":"add","expectedRevision":3,`+rows+`}`, 0, 200)
			check("add", `{"expectedRevision":3,"acknowledge":true,`+rows+`}`, 6, 200)
			if got := check("entries", `{"list":"foreignIps"}`, 0, 200); !strings.Contains(got, "support") {
				t.Fatal(got)
			}
			check("update", `{"expectedRevision":4,"acknowledge":true,"previous":"203.0.113.1","entries":[{"list":"foreignIps","value":"203.0.113.2"}]}`, 7, 200)
			check("import", `{"expectedRevision":5,"acknowledge":true,"list":"block","format":"txt","content":"blocked.test"}`, 8, 200)
			check("remove", `{"expectedRevision":6,"acknowledge":true,"entries":[{"list":"block","value":"blocked.test"}]}`, 9, 200)
			check("rollback", `{"expectedRevision":7,"acknowledge":true,"list":"foreignIps","revision":4}`, 10, 200)
			if got := check("export", `{"format":"csv"}`, 0, 200); !strings.Contains(got, "203.0.113.1/32,support") || strings.Contains(got, "203.0.113.2") {
				t.Fatal(got)
			}
			check("diff", `{"fromRevision":5,"revision":8}`, 0, 200)
			check("check", `{"target":"203.0.113.1"}`, 0, 200)
			// Simulate restoring an older DB while retaining the latest local state.
			if _, err := h.db.Exec("DELETE FROM routing_revisions WHERE revision>1"); err != nil {
				t.Fatal(err)
			}
			if err := h.operations.RestoreRouting(t.Context()); err == nil {
				t.Fatal("database rollback accepted")
			}
		})
	}
}
