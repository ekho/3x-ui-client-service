package main

import (
	"encoding/json"
	"github.com/ekho/3x-ui-client-service/internal/config"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRoutes(t *testing.T) {
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel/api/clients/list/paged":
			_, _ = w.Write([]byte(`{"success":true,"obj":{"page":1,"total":1,"filtered":1,"pageSize":200,"items":[{"email":"fixture","subId":"key12345","createdAt":123}]}}`))
		case "/panel/api/clients/get/fixture":
			_, _ = w.Write([]byte(`{"success":true,"obj":{"client":{"id":7,"email":"fixture","subId":"key12345","enable":true,"uuid":"synthetic","createdAt":123}}}`))
		case "/sub/key12345":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("sample"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()
	c, e := config.Load()
	if e != nil {
		t.Fatal(e)
	}
	c.Cabinet = true
	c.PanelURL = panel.URL
	c.Upstream = panel.URL
	c.Admin = true
	c.Activation = true
	c.Groups = []string{"ungrouped"}
	c.SQLitePath = t.TempDir() + "/db"
	for _, k := range []string{"SESSION_KEY", "PIN_PEPPER", "ADMIN_API_TOKEN", "OTP_KEY", "XUI_API_TOKEN"} {
		c.Secrets[k] = strings.Repeat(k, 6)
	}
	a, e := newApp(c)
	if e != nil {
		t.Fatal(e)
	}
	private, e := a.open(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer private.db.Close()
	a.private.Store(private)
	if e = private.accounts.Sync(t.Context()); e != nil {
		t.Fatal(e)
	}
	acct, e := private.accounts.ByClient(t.Context(), 7)
	if e != nil {
		t.Fatal(e)
	}
	call := func(method, path, body string, admin, valid bool, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Chrome/128.0 (Android) private-marker")
		if valid {
			r.Header.Set("Origin", c.Public)
			if admin {
				r.Header.Set("Authorization", "Bearer "+c.Secrets["ADMIN_API_TOKEN"])
			}
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		if admin {
			a.admin(w, r)
		} else {
			a.ServeHTTP(w, r)
		}
		return w
	}
	data := `{"account":"` + acct.ID + `","purpose":"activate"}`
	if call("POST", "/admin/issue", data, true, false, nil).Code != 401 || call("POST", "/admin/issue", data, false, true, nil).Code != 404 {
		t.Fatal("admin exposed")
	}
	resp := call("POST", "/admin/issue", data, true, true, nil)
	var code struct{ Code string }
	if json.Unmarshal(resp.Body.Bytes(), &code) != nil || len(code.Code) != 8 {
		t.Fatalf("issue %d", resp.Code)
	}
	pin := `{"account":"` + acct.ID + `","pin":"493712"`
	if call("POST", "/api/auth/activate", pin+`,"code":"`+code.Code+`"}`, false, true, nil).Code != 200 {
		t.Fatal("activate")
	}
	if call("POST", "/api/auth/login", pin+"}", false, false, nil).Code != 403 {
		t.Fatal("csrf")
	}
	login := call("POST", "/api/auth/login", pin+"}", false, true, nil)
	if login.Code != 200 || len(login.Result().Cookies()) != 1 {
		t.Fatalf("login %d", login.Code)
	}
	if r := call("GET", "/api/account", "", false, true, login.Result().Cookies()[0]); r.Code != 200 || !strings.Contains(r.Body.String(), "key12345") {
		t.Fatalf("account %d", r.Code)
	}
	if call("GET", "/api/account", "", false, true, nil).Code != 401 {
		t.Fatal("login required")
	}
	if call("GET", "/sub/key12345?format=info", "", false, true, nil).Code != 404 {
		t.Fatal("info")
	}
	rows := call("GET", "/api/auth/sessions", "", false, true, login.Result().Cookies()[0])
	if !strings.Contains(rows.Body.String(), "Chrome · Android") || strings.Contains(rows.Body.String(), "private-marker") {
		t.Fatal("session browser redaction failed")
	}
	var n int
	if err := private.db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event='/admin/issue' AND outcome=200").Scan(&n); err != nil || n != 1 {
		t.Fatalf("admin event count %d err %v", n, err)
	}
	a.private.Store(nil)
	if call("GET", "/sub/key12345", "", false, true, nil).Code != 200 || call("GET", "/api/account", "", false, true, nil).Code != 503 {
		t.Fatal("degraded operation")
	}
}
