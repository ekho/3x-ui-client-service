package admin

import (
	"fmt"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

func TestCheckRoutingUsesPublishedSnapshot(t *testing.T) {
	cfg := profiles.Config{Rules: profiles.Rules{ForceProxy: []string{"domain:override.ru"}}, DirectDNSURL: "https://192.0.2.1/secret", ProxyDNSURL: "https://192.0.2.2/secret"}
	r, err := NewRouting(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.revision = 7
	r.comments = map[string]string{"forceProxy:domain:override.ru": "manual"}
	store := Store{Routing: r}
	q := NewRequest("routing/check")
	q.Target = "Sub.Override.RU."
	res := store.CheckRouting(q)
	if res.HTTPStatus() != 200 {
		t.Fatal(res)
	}
	data := res.Data.(map[string]any)
	item := data["items"].([]profiles.CheckItem)[0]
	if data["revision"] != int64(7) || item.Target != "sub.override.ru" || item.Forward.Route != "proxy" || item.Reverse.Route != "proxy" || item.Forward.DNS != "foreign" || item.Reverse.DNS != "ru" || item.Forward.Comment != "manual" || item.Forward.Priority != 5 {
		t.Fatal(data)
	}
	q.Target = ""
	for i := range 100 {
		q.Targets = append(q.Targets, fmt.Sprintf("site%d.ru", i))
	}
	if got := store.CheckRouting(q); got.HTTPStatus() != 200 || len(got.Data.(map[string]any)["items"].([]profiles.CheckItem)) != 100 {
		t.Fatal(got)
	}
	q.Targets = append(q.Targets, "extra.ru")
	if got := store.CheckRouting(q); got.HTTPStatus() != 422 {
		t.Fatal(got)
	}
	q.Targets = []string{"ok.ru", "https://invalid.ru"}
	if got := store.CheckRouting(q); got.HTTPStatus() != 422 {
		t.Fatal(got)
	}
	if got := (Store{}).CheckRouting(q); got.HTTPStatus() != 403 {
		t.Fatal(got)
	}
}
