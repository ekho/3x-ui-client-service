package xui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type masterFixture struct {
	client map[string]any
	ids    []int
	nodes  []node
	inputs []map[string]any
}

func masterClient(t *testing.T) (*Client, *masterFixture, model.Client) {
	t.Helper()
	n := time.Now().Unix()
	clean := false
	f := &masterFixture{
		client: map[string]any{"email": "user", "id": 9, "createdAt": 7, "enable": true, "uuid": "old-uuid", "subId": "old-sub", "auth": "old-secret", "updatedAt": (n - 15) * 1000},
		ids:    []int{1, 2},
		nodes: []node{
			{1, "first", "online", "running", &clean, n - 10},
			{2, "second", "online", "running", &clean, n - 10},
			{3, "unrelated", "offline", "", nil, 0},
		},
		inputs: []map[string]any{{"id": 1, "nodeId": 1, "protocol": "vless"}, {"id": 2, "nodeId": 2, "protocol": "hysteria"}, {"id": 3, "nodeId": 3, "protocol": "vless"}},
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.Method != "GET" {
			t.Error("unexpected request")
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/prefix/panel/api/clients/get/user":
			success(w, map[string]any{"client": f.client, "inboundIds": f.ids})
		case "/prefix/panel/api/inbounds/list":
			success(w, f.inputs)
		case "/prefix/panel/api/nodes/list":
			success(w, f.nodes)
		default:
			t.Error("unexpected endpoint")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	c, e := New(s.URL+"/prefix", "fixture", s.Client())
	if e != nil {
		t.Fatal(e)
	}
	cl, e := c.Get(t.Context(), "user")
	if e != nil {
		t.Fatal(e)
	}
	return c, f, cl
}

// Age an otherwise real proof so timing tests need no sleeps.
func age(t *testing.T, data []byte) []byte {
	t.Helper()
	var p snapshot
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	p.Captured -= 10
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMasterPreflight(t *testing.T) {
	for label, change := range map[string]func(*masterFixture){
		"offline":            func(f *masterFixture) { f.nodes[1].Status = "offline" },
		"not running":        func(f *masterFixture) { f.nodes[1].XrayState = "stopped" },
		"dirty":              func(f *masterFixture) { dirty := true; f.nodes[1].ConfigDirty = &dirty },
		"missing dirty":      func(f *masterFixture) { f.nodes[1].ConfigDirty = nil },
		"future":             func(f *masterFixture) { f.nodes[1].LastHeartbeat += 1000 },
		"no heartbeat":       func(f *masterFixture) { f.nodes[1].LastHeartbeat = 0 },
		"missing assignment": func(f *masterFixture) { f.ids = nil },
		"duplicate":          func(f *masterFixture) { f.ids = []int{1, 1} },
		"missing inbound":    func(f *masterFixture) { f.inputs = f.inputs[:1] },
		"missing node":       func(f *masterFixture) { f.nodes = f.nodes[:1] },
		"duplicate node":     func(f *masterFixture) { f.nodes[1].ID = 1 },
		"duplicate inbound":  func(f *masterFixture) { f.inputs = append(f.inputs, f.inputs[0]) },
		"local listener":     func(f *masterFixture) { delete(f.inputs[0], "nodeId") },
		"unsupported key":    func(f *masterFixture) { f.client["privateKey"] = "key" },
	} {
		t.Run(label, func(t *testing.T) {
			c, f, cl := masterClient(t)
			change(f)
			if _, err := c.Preflight(t.Context(), cl); err == nil {
				t.Fatal("preflight accepted")
			}
		})
	}
}

func TestMasterRotate(t *testing.T) {
	ctx := t.Context()
	c, f, cl := masterClient(t)
	proof, err := c.Preflight(ctx, cl)
	if err != nil || bytes.Contains(proof, []byte("old-")) {
		t.Fatal("unsafe proof", err)
	}
	proof = age(t, proof)
	n := time.Now().Unix()
	cutoff := time.Unix(n-4, 0)
	after := cl
	after.UUID, after.SubID = "new-uuid", "new-sub"
	f.client["uuid"], f.client["subId"], f.client["updatedAt"] = after.UUID, after.SubID, cutoff.UnixMilli()
	f.nodes[0].LastHeartbeat, f.nodes[1].LastHeartbeat = n-1, n-1
	if c.VerifySince(ctx, after, after, proof, cutoff, nil) == nil {
		t.Fatal("unchanged credentials for an enabled account")
	}
	if c.VerifySince(ctx, cl, after, proof, cutoff, nil) == nil {
		t.Fatal("unchanged auth credential")
	}
	f.client["auth"] = "new-secret"
	if err = c.Verify(ctx, cl, after, proof); err != nil {
		t.Fatal(err)
	}
	if err = c.VerifySince(ctx, cl, after, proof, cutoff, nil); err != nil {
		t.Fatal(err)
	}
	f.nodes[1].LastHeartbeat = cutoff.Unix()
	if c.VerifySince(ctx, cl, after, proof, cutoff, nil) == nil {
		t.Fatal("same-second heartbeat counted")
	}
	f.nodes[1].LastHeartbeat = n - 1
	f.nodes[1].GUID = "replaced"
	if c.VerifySince(ctx, cl, after, proof, cutoff, nil) == nil {
		t.Fatal("node identity changed")
	}
	f.nodes[1].GUID = "second"
	f.ids = append(f.ids, 3)
	if c.VerifySince(ctx, cl, after, proof, cutoff, nil) == nil {
		t.Fatal("assignment changed")
	}
}

func TestMasterExclusionAndRestore(t *testing.T) {
	ctx := t.Context()
	c, f, cl := masterClient(t)
	f.nodes[1].Status = "offline"
	f.client["enable"], cl.Enabled = false, false
	proof, err := c.EmergencyPreflight(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	proof = age(t, proof)
	if !c.CanExcludeSet(proof, []string{"2"}) || c.CanExcludeSet(nil, []string{"2"}) {
		t.Fatal("invalid exclusion proof")
	}
	for _, excluded := range [][]string{nil, {"02"}, {"3"}, {"1", "2"}, {"1", "1"}} {
		if c.CanExcludeSet(proof, excluded) {
			t.Fatal("invalid exclusion scope", excluded)
		}
	}
	n := time.Now().Unix()
	f.nodes[0].LastHeartbeat = n - 1
	cutoff := time.Unix(n-3, 0)
	for _, ex := range [][]string{nil, {"1"}, {"3"}, {"1", "2"}} {
		if c.VerifySince(ctx, cl, cl, proof, cutoff, ex) == nil {
			t.Fatal("verified before synchronization", ex)
		}
	}
	f.ids = []int{1}
	f.inputs = f.inputs[:1]
	f.nodes = f.nodes[:1]
	if c.VerifySince(ctx, cl, cl, proof, cutoff, nil) == nil {
		t.Fatal("lost node silently excluded")
	}
	if err = c.VerifySince(ctx, cl, cl, proof, cutoff, []string{"2"}); err != nil {
		t.Fatal(err)
	}
	enabled := cl
	enabled.Enabled, f.client["enable"] = true, true
	if err = c.VerifySince(ctx, cl, enabled, proof, cutoff, []string{"2"}); err != nil {
		t.Fatal(err)
	}
}
