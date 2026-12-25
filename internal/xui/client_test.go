package xui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

func testClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("Cookie") != "" || !strings.HasPrefix(r.URL.Path, "/prefix/panel/api/clients/") {
			t.Error("wrong credentials or URL")
			w.WriteHeader(403)
			return
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/prefix/panel/api/clients/")
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/prefix/", "fixture", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func success(w http.ResponseWriter, obj any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": obj})
}
func TestListComplete(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("wrong method")
		}
		if r.URL.Path == "list/paged" {
			p := r.URL.Query().Get("page")
			rows := []summary{}
			for i := 1; i <= 201; i++ {
				if (p == "1") == (i <= 200) {
					rows = append(rows, summary{Email: fmt.Sprintf("u%d@example.test", i), SubID: "key" + fmt.Sprint(i), CreatedAt: 123})
				}
			}
			_, _ = fmt.Fprintf(w, `{"success":true,"obj":{"page":%s,"total":201,"filtered":201,"pageSize":200,"items":`, p)
			_ = json.NewEncoder(w).Encode(rows)
			_, _ = fmt.Fprint(w, "}}")
			return
		}
		var id int
		if _, err := fmt.Sscanf(r.URL.Path, "get/u%d@example.test", &id); err != nil {
			t.Error(err)
		}
		_, _ = fmt.Fprintf(w, `{"success":true,"obj":{"usedTraffic":507,"client":{"email":"u%[1]d@example.test","id":%[1]d,"enable":true,"limitHwid":3,"expiryTime":123456,"totalGB":512,"subId":"key%[1]d","createdAt":123}}}`, id)
	})
	list, err := c.List(t.Context())
	if err != nil || len(list) != 201 || list[200].ID != 201 || list[0].LimitHWID != 3 || list[0].Download != 507 || list[0].Total != 512 {
		t.Fatalf("list: %v, %d", err, len(list))
	}
}
func TestIncompleteSearchNeverMissing(t *testing.T) {
	for _, obj := range []string{
		"null", "{}",
		`{"page":1,"pageSize":200,"total":1,"filtered":1,"items":[]}`,
		`{"page":1,"pageSize":200,"total":2,"filtered":2,"items":[{"email":"a","subId":"test"},{"email":"b","subId":"test"}]}`,
		`{"page":1,"pageSize":200,"total":1,"filtered":1,"items":[{"email":"..","subId":"test"}]}`,
	} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) { success(w, json.RawMessage(obj)) })
		if err := c.VerifyLink(t.Context(), "test"); err == nil {
			t.Errorf("accepted %s", obj)
		}
		if rows, err := c.List(t.Context()); err == nil || rows != nil {
			t.Fatalf("accepted partial %s", obj)
		}
	}
}
func TestNoRedirectOrErrorDisclosure(t *testing.T) {
	for _, base := range []string{"ftp://panel", "https://name:pass@panel", "https://panel?token=x", "https://panel/%2E%2E"} {
		if _, err := New(base, "fixture", nil); err == nil {
			t.Fatal("invalid base accepted")
		}
	}
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "get/user" {
			t.Error("unexpected request")
		}
		w.Header().Set("Location", "/other")
		w.WriteHeader(307)
		_, _ = fmt.Fprint(w, "secret")
	})
	if _, err := c.Get(t.Context(), "user"); err != ErrUnavailable {
		t.Fatal("unsafe error")
	}
	for _, s := range []string{"../other", "a/b", "a%2fb", "..", "a\\b", "\n"} {
		if _, err := c.Get(t.Context(), s); err != ErrInvalid {
			t.Fatal("invalid path accepted")
		}
	}
}
func TestDevicesOnlyUnblockedSingleDelete(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST hwids/a@test":
			_, _ = fmt.Fprint(w, `{"success":true,"obj":[{"id":1,"blocked":true},{"id":2,"blocked":false,"deviceOs":"Phone","userAgent":"Happ/1 private","fingerprint":"device","firstSeen":12}]}`)
		case "DELETE hwids/a@test/2":
			success(w, nil)
		default:
			t.Error("unexpected request")
			w.WriteHeader(403)
		}
	})
	ds, err := c.Devices(t.Context(), "a@test")
	if err != nil || len(ds) != 2 || !ds[0].Blocked || ds[1].App != "Happ" || ds[1].FirstSeen != 12 {
		t.Fatal(err)
	}
	for _, id := range []int64{0, 1, 3} {
		if c.Unlink(t.Context(), "a@test", id) == nil {
			t.Fatal("invalid unlink")
		}
	}
	if err := c.Unlink(t.Context(), "a@test", 2); err != nil {
		t.Fatal(err)
	}
}
func TestReplaceLinkAndKeys(t *testing.T) {
	const uuid = "00000000-0000-4000-8000-000000000001"
	newKey := strings.Repeat("0123456789abcdef", 2)
	type raw = map[string]json.RawMessage
	var row raw
	if err := json.Unmarshal([]byte(`{"email":"name","id":2,"uuid":"old","auth":"old-auth","subId":"user@one","enable":true,"allowedIPs":"","forwardedPorts":"","createdAt":9,"tgId":9007199254740993,"limitHwid":2}`), &row); err != nil {
		t.Fatal(err)
	}
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET list/paged":
			items := []summary{}
			key := r.URL.Query().Get("search")
			if string(row["subId"]) == fmt.Sprintf("%q", key) {
				items = append(items, summary{"name", key, 9})
			}
			success(w, map[string]any{"items": items, "total": 1, "filtered": len(items), "pageSize": 200, "page": 1})
		case "GET get/name":
			success(w, map[string]any{"client": row, "inboundIds": []int{12}})
		case "POST update/name":
			var dto raw
			if err := json.NewDecoder(r.Body).Decode(&dto); err != nil {
				t.Error(err)
				return
			}
			if dto["uuid"] != nil || dto["allowedIPs"] != nil || dto["forwardedPorts"] != nil || dto["createdAt"] != nil || string(dto["tgId"]) != "9007199254740993" {
				t.Error("lossy update")
			}
			if string(dto["id"]) == fmt.Sprintf("%q", uuid) && len(dto["auth"]) != 66 {
				t.Error("auth not rotated")
			}
			for k, v := range dto {
				if k == "id" {
					k = "uuid"
				}
				row[k] = v
			}
			success(w, nil)
		default:
			t.Error("unexpected request")
			w.WriteHeader(403)
		}
	})
	ctx := t.Context()
	v, err := c.Resolve(ctx, "user@one")
	if err != nil || v.ID != 2 {
		t.Fatal(err)
	}
	if err = c.SetEnabled(ctx, v, false); err != nil {
		t.Fatal(err)
	}
	if err = c.ReplaceLink(ctx, v, newKey); err != ErrConflict {
		t.Fatal("stale enabled flag accepted")
	}
	v.Enabled = false
	if err = c.ReplaceLink(ctx, v, newKey); err != nil {
		t.Fatal(err)
	}
	if err = c.ReplaceKeys(ctx, v, uuid); err != ErrConflict {
		t.Fatal("stale update allowed")
	}
	if err = c.VerifyLink(ctx, v.SubID); err != nil {
		t.Fatal(err)
	}
	v.SubID = newKey
	if err = c.ReplaceKeys(ctx, v, uuid); err != nil {
		t.Fatal(err)
	}
	disabled, e := c.Resolve(ctx, newKey)
	if e != nil || disabled.Enabled || disabled.UUID != uuid {
		t.Fatal("disabled client reactivated", e)
	}
	if err = c.SetEnabled(ctx, disabled, true); err != nil {
		t.Fatal(err)
	}
	if err = c.VerifyLink(ctx, newKey); err != ErrConflict {
		t.Fatal("new link absent")
	}
}

var _ interface {
	ReplaceLink(context.Context, model.Client, string) error
	ReplaceKeys(context.Context, model.Client, string) error
	VerifyLink(context.Context, string) error
} = (*Client)(nil)

func TestSetDeviceBlockedChecksRegistration(t *testing.T) {
	var blocked bool
	writes := 0
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "get/fixture":
			success(w, map[string]any{"client": map[string]any{"id": 7, "email": "fixture", "createdAt": 13, "enable": true, "subId": "fixture", "uuid": "synthetic"}})
		case "hwids/fixture":
			success(w, []map[string]any{{"id": 3, "firstSeen": 42, "blocked": blocked, "fingerprint": "device"}})
		case "hwids/fixture/3/block":
			var in struct{ Blocked *bool }
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&in) != nil || in.Blocked == nil {
				t.Error("wrong block request")
				w.WriteHeader(400)
				return
			}
			blocked = *in.Blocked
			writes++
			success(w, nil)
		default:
			t.Error("unexpected route")
			w.WriteHeader(404)
		}
	})
	owner := model.Client{ID: 7, Email: "fixture", CreatedAt: 13, SubID: "fixture", UUID: "synthetic"}
	d := model.Device{ID: 3, FirstSeen: 42, Fingerprint: "other"}
	if err := c.SetDeviceBlocked(context.Background(), owner, d, true); err != ErrConflict || writes != 0 {
		t.Fatal("stale registration", err)
	}
	d.Fingerprint = "device"
	for _, v := range []bool{true, false} {
		if err := c.SetDeviceBlocked(context.Background(), owner, d, v); err != nil || blocked != v {
			t.Fatal(err)
		}
		d.Blocked = v
	}
	if writes != 2 {
		t.Fatal(writes)
	}
}
