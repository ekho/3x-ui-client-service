package devices

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type adminPanel struct{ *testPanel }

func (p adminPanel) SetDeviceBlocked(_ context.Context, _ model.Client, d model.Device, v bool) error {
	for i, user := range p.devices {
		if user == d {
			p.devices[i].Blocked = v
			return nil
		}
	}
	return context.Canceled
}
func TestAdminDevices(t *testing.T) {
	f := setup(t, false)
	s := f.handler.(*service)
	c, _ := s.live(t.Context(), "owner")
	call := func(action, ref, name string, want int) any {
		t.Helper()
		data, code := Admin(t.Context(), f.handler, c, "owner", action, ref, name, "", 50)
		if code != want {
			t.Fatalf("%s %d", action, code)
		}
		raw, _ := json.Marshal(data)
		if strings.Contains(string(raw), "raw-secret") || strings.Contains(string(raw), f.sub) {
			t.Fatal("private identifiers exposed")
		}
		return data
	}
	before := call("list", "", "", 200).(map[string]any)["items"].([]map[string]any)
	if len(before) != 2 {
		t.Fatal("blocked registration missing")
	}
	ref := before[0]["ref"].(string)
	call("rename", ref, "My laptop", 200)
	call("rename", ref, "x\ny", 422)
	call("block", ref, "", 501)
	s.panel = adminPanel{f.panel}
	call("block", ref, "", 200)
	call("unlink", ref, "", 404)
	after := call("list", "", "", 200).(map[string]any)["items"].([]map[string]any)
	if after[0]["name"] != "My laptop" || after[0]["blocked"] != true {
		t.Fatal("wrong state")
	}
	blocked := after[0]["ref"].(string)
	call("unlink", blocked, "", 409)
	call("unblock", blocked, "", 200)
	call("unlink", ref, "", 200)
}
