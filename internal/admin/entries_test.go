package admin

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

func parseEntryRequest(route, body string) (Request, Result) {
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", key)
	q := NewRequest("routing/" + route)
	out := q.Parse(r)
	return q, out
}

func TestRoutingStrictEntryInputs(t *testing.T) {
	for _, tc := range []struct {
		route, body string
		status      int
	}{
		{"check", `{"targets":["example.org"],"target":"example.com"}`, 422},
		{"check", `{"target":"example.org"}`, 200},
		{"check", `{"targets":[]}`, 422},
		{"check", `{"targets":[` + strings.Repeat(`"a.example",`, 100) + `"a.example"]}`, 422},
		{"entries", `{"list":"forceProxy","limit":201}`, 422},
		{"entries", `{"list":"forceProxy","search":"` + strings.Repeat("x", 8192) + `"}`, 400},
		{"preview", `{"operation":"get","expectedRevision":1}`, 422},
		{"preview", `{"operation":"apply","expectedRevision":1,"rules":{},"list":"block"}`, 422},
		{"preview", `{"operation":"apply","expectedRevision":1,"rules":{}}`, 200},
		{"add", `{"expectedRevision":1,"entries":[{"list":"block","value":"example.org"}]}`, 422},
		{"add", `{"expectedRevision":1,"acknowledge":true,"entries":[{"list":"block","value":"abc","value":"other"}]}`, 400},
		{"add", `{"expectedRevision":1,"acknowledge":true,"entries":[{"list":"block","value":"abc","comment":null}]}`, 400},
		{"add", `{"expectedRevision":1,"acknowledge":true,"entries":[{"list":"block","VALUE":"abc"}]}`, 400},
		{"import", `{"expectedRevision":1,"acknowledge":true,"mode":"replace","format":"json","entries":[]}`, 422},
		{"import", `{"expectedRevision":1,"acknowledge":true,"format":"txt","list":"block","content":"` + strings.Repeat("a", 4<<20) + `"}`, 400},
	} {
		_, out := parseEntryRequest(tc.route, tc.body)
		if out.HTTPStatus() != tc.status {
			t.Fatalf("%s (length %d): %d != %d", tc.route, len(tc.body), out.HTTPStatus(), tc.status)
		}
	}
}

func TestRoutingEntriesAndBoundedImport(t *testing.T) {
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
	call := func(route string, body string, status int) string {
		t.Helper()
		q, out := parseEntryRequest(route, body)
		if out.Code == "" {
			q.Key = hash(route + body)
			out = s.Do(ctx, q, func() int { return 0 }, func() Result { return s.ReadRouting(ctx, q) })
		}
		if status != out.HTTPStatus() {
			t.Fatalf("%s: %d != %d (%s)", route, out.HTTPStatus(), status, out.Code)
		}
		result, err := json.Marshal(out.Data)
		if err != nil {
			t.Fatal(err)
		}
		return string(result)
	}
	const rows = `"entries":[{"list":"forceProxy","value":"Example.org","comment":"first note"},{"list":"foreignIps","value":"203.0.113.8"}]`
	delta := call("preview", `{"operation":"add","expectedRevision":0,`+rows+`}`, 200)
	if !strings.Contains(delta, "first note") || r.revision != 0 {
		t.Fatal("preview was incomplete or changed live state")
	}
	add := `{"initiator":"bob","description":"reason","acknowledge":true,"expectedRevision":0,` + rows + `}`
	first := call("add", add, 200)
	if first != call("add", add, 200) || r.revision != 1 {
		t.Fatal("add not idempotent")
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), "first note") {
		t.Fatal("snapshot must not expose comments")
	}
	if err = s.RestoreRouting(ctx); err != nil || r.comments["forceProxy:domain:example.org"] != "first note" {
		t.Fatal("lost comments on restart", err)
	}
	if got := call("entries", `{"list":"forceProxy","search":"NOTE"}`, 200); !strings.Contains(got, `"createdBy":"bob"`) {
		t.Fatal(got)
	}
	call("update", `{"initiator":"joe","expectedRevision":1,"acknowledge":true,"previous":"example.org","entries":[{"list":"forceProxy","value":"example.org","comment":"second"}]}`, 200)
	if result := call("diff", `{"fromRevision":1}`, 200); !strings.Contains(result, "first note") || !strings.Contains(result, "second") {
		t.Fatal(result)
	}
	call("import", `{"expectedRevision":2,"acknowledge":true,"format":"csv","content":"list,value,comment\nblock,a.test,valid\nblock,*,invalid"}`, 422)
	call("import", `{"expectedRevision":2,"acknowledge":true,"format":"csv","content":"list,value,comment\nblock,a.test,valid\nblock,b.test,ok"}`, 200)
	if s := call("entries", `{"list":"block","limit":1}`, 200); !strings.Contains(s, `"nextCursor":"3:1"`) {
		t.Fatal(s)
	}
	if s := call("entries", `{"list":"block","cursor":"3:1"}`, 200); !strings.Contains(s, "b.test") || strings.Contains(s, "a.test") {
		t.Fatal(s)
	}
	for _, f := range []string{"json", "csv", "txt"} {
		if s := call("export", `{"format":"`+f+`","list":"block"}`, 200); !strings.Contains(s, "a.test") || !strings.Contains(s, "b.test") {
			t.Fatal(s)
		}
	}
	call("rollback", `{"expectedRevision":3,"revision":1,"list":"forceProxy","acknowledge":true}`, 200)
	if len(r.Current().Rules.Block) != 2 || r.comments["forceProxy:domain:example.org"] != "first note" {
		t.Fatal("partial rollback corrupted other lists or metadata")
	}
	call("remove", `{"expectedRevision":4,"entries":[{"list":"block","value":"a.test"}],"acknowledge":true}`, 200)
	call("import", `{"expectedRevision":5,"format":"json","mode":"remove","entries":[{"list":"block","value":"b.test"}],"acknowledge":true}`, 200)
	if len(r.Current().Rules.Block) != 0 {
		t.Fatal("remove failed")
	}
	call("apply", `{"expectedRevision":6,"rules":{},"acknowledge":true}`, 200)
	var data strings.Builder
	for i := range 4096 {
		fmt.Fprintf(&data, "host%d.test\\n", i)
	}
	call("import", `{"expectedRevision":7,"format":"txt","mode":"replace","list":"block","content":"`+data.String()+`","acknowledge":true}`, 200)
	if len(r.Current().Rules.Block) != 4096 {
		t.Fatal("bulk import truncated")
	}
	call("add", `{"expectedRevision":8,"acknowledge":true,`+rows+`}`, 422)
	call("rollback", `{"expectedRevision":8,"revision":1,"acknowledge":true}`, 200)
	if r.revision != 9 || len(r.Current().Rules.Block) != 0 {
		t.Fatal("full rollback failed")
	}
	if s := call("list", `{}`, 200); !strings.Contains(s, "reason") || !strings.Contains(s, "requestId") {
		t.Fatal(s)
	}
}

func TestRoutingClashDNSConflict(t *testing.T) {
	checkRoutingRejection(t, profiles.Config{AllowMixed: map[string]bool{"clash": true}},
		profiles.Rules{ForceProxy: []string{"Example.org"}}, "CLASH_DNS_CONFLICT", "domain:example.org", "DNS")
}

func TestRoutingProfileTooLarge(t *testing.T) {
	base := profiles.Config{DisplayNames: map[string]string{}}
	for i := range 20 {
		base.DisplayNames[fmt.Sprintf("🇳🇱NL_fwd_node%d_vx", i)] = fmt.Sprintf("🇳🇱 Нидерланды %d", i+1)
	}
	var rules profiles.Rules
	for i := range 4096 {
		rules.RUDomains = append(rules.RUDomains, fmt.Sprintf("%d.%s.%s.test", i, strings.Repeat("a", 60), strings.Repeat("b", 60)))
	}
	checkRoutingRejection(t, base, rules, "PROFILE_TOO_LARGE", "", "размер профиля")
}

func checkRoutingRejection(t *testing.T, base profiles.Config, candidate profiles.Rules, code, domain, message string) {
	t.Helper()
	ctx := t.Context()
	s := fixture(t)
	base.DirectDNSURL = "https://192.0.2.1/dns-query"
	base.ProxyDNSURL = "https://192.0.2.2/dns-query"
	path := filepath.Join(t.TempDir(), "state.json")
	r, err := NewRouting(base, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Routing = r
	if err := s.RestoreRouting(ctx); err != nil {
		t.Fatal(err)
	}
	before := r.Current()
	snapshot, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	rules := `"expectedRevision":0,"rules":` + string(data) + "}"
	for _, route := range []string{"preview", "apply", "apply"} {
		body := `{"acknowledge":true,` + rules
		if route == "preview" {
			body = `{"operation":"apply",` + rules
		}
		q, parsed := parseEntryRequest(route, body)
		if parsed.Code != "" {
			t.Fatal(parsed.Code)
		}
		out := s.Do(ctx, q, func() int { return 0 }, func() Result { return s.ReadRouting(ctx, q) })
		w := httptest.NewRecorder()
		out.Send(w, q.ID)
		var reply struct {
			Error struct {
				Code, Message, Domain string
				Retryable             bool
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if w.Code != 422 || reply.Error.Code != code || reply.Error.Domain != domain || !strings.Contains(reply.Error.Message, message) || reply.Error.Retryable {
			t.Fatalf("%s: %d %s", route, w.Code, w.Body.String())
		}
		current, err := loadRevision(ctx, s.DB, nil)
		if err != nil || current.Number != 0 || r.Current() != before || r.revision != 0 {
			t.Fatalf("%s changed state: %v", route, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != string(snapshot) {
			t.Fatalf("%s changed snapshot: %v", route, err)
		}
	}
}
