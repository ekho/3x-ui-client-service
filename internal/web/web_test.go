package web

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

func testSite(t *testing.T) *Service {
	t.Helper()
	site, err := New(Config{Title: "<brand>", RawPath: "/sub", Auth: true, Devices: true, Passkeys: true, Subscriptions: true, Support: true})
	if err != nil {
		t.Fatal(err)
	}
	return site
}

func TestPublicSummary(t *testing.T) {
	site := testSite(t)
	client := model.Client{ID: 876433, Email: "private@example.invalid", SubID: "private", UUID: "vpn-secret", Upload: 123456780, Download: 1234567890, Total: 10 << 30, LimitHWID: 3, Enabled: true}
	for _, method := range []string{"GET", "HEAD"} {
		r := httptest.NewRequest(method, "/sub/private", nil)
		w := httptest.NewRecorder()
		site.Subscription(w, r, client, 2)
		if w.Code != 200 || w.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal(w.Code, w.Header())
		}
		body := w.Body.String()
		if method == "HEAD" {
			if body != "" {
				t.Error("body on HEAD")
			}
			continue
		}
		for _, value := range []string{"1,3 из 10,0 ГБ", "2 из 3", "&lt;brand&gt;", "Активна"} {
			if !strings.Contains(body, value) {
				t.Errorf("missing %s", value)
			}
		}
		for _, value := range []string{fmt.Sprint(client.ID), client.Email, "/sub/private", client.UUID, fmt.Sprint(client.Upload), fmt.Sprint(client.Download), "<brand>"} {
			if strings.Contains(body, value) {
				t.Errorf("leaked %s", value)
			}
		}
	}
	client.Total = 0
	if summarize(client, time.Now(), nil).Traffic != "Безлимитный" {
		t.Error("unlimited traffic disclosure")
	}
	client.Expiry = time.Now().Add(-time.Hour).UnixMilli()
	if summarize(client, time.Now(), nil).Active {
		t.Error("expired subscription active")
	}
}

func TestRoutes(t *testing.T) {
	site := testSite(t)
	for path, want := range map[string]int{"/": 200, "/account/XXXX-XXXX-XXXX": 200, "/account/123": 404, "/support": 200, "/admin": 404, "/assets/app.js": 200, "/assets/": 404, "/assets/../index.html": 404} {
		w := httptest.NewRecorder()
		site.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s got %d", path, w.Code)
		}
	}
}
