package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

// Run with BROWSER_TEST=1 after installing Playwright and its Chromium build.
func TestBrowser(t *testing.T) {
	if os.Getenv("BROWSER_TEST") != "1" {
		t.Skip("requires Playwright")
	}
	site := testSite(t)
	mux := http.NewServeMux()
	mux.Handle("/", site)
	mux.HandleFunc("/sub/example", func(w http.ResponseWriter, r *http.Request) {
		site.Subscription(w, r, model.Client{SubID: "example", Enabled: true, Total: 10 << 30, LimitHWID: 3}, 2)
	})
	api := map[string]string{
		"/api/auth/confirm":  `{"ok":true}`,
		"/api/auth/login":    `{"ok":true,"account":"XXXX-XXXX-XXXX"}`,
		"/api/account":       `{"id":"XXXX-XXXX-XXXX","subId":"example","upload":300,"download":800,"total":90000,"enabled":true,"limitHWID":3,"rotation_enabled":true}`,
		"/api/auth/sessions": `{"account":"XXXX-XXXX-XXXX","sessions":[{"current":true,"lastSeen":1700000000,"expires":1700001000}]}`,
		"/api/auth/touch":    `{"ok":true}`,
		"/api/support/chat":  `{"mode":"temporary","context":"test","output":"Тестовый ответ"}`,
		"/api/devices":       `{"devices":[{"model":"Test Device","app":"INCY","os":"Android","ref":"sample"}],"limit":3}`,
		"/api/passkeys/list": "[]",
	}
	for path, body := range api {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	// WebAuthn requires a domain for its relying party. Use a loopback name.
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	output, err := exec.CommandContext(ctx, "node", "browser.cjs", base).CombinedOutput()
	if err != nil {
		t.Fatalf("browser test %v, output: %s", err, output)
	}
}
