package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testGateway(t *testing.T, cfg Config, upstream http.HandlerFunc) http.Handler {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)
	cfg.Upstream = srv.URL
	cfg.PublicURL = "https://public.test"
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func call(h http.Handler, method, path, ua string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("User-Agent", ua)
	r.Header.Set("Authorization", "Bearer sensitive")
	r.Header.Set("Cookie", "secret=1")
	r.Header.Set("X-Hwid", "synthetic")
	r.Header.Set("X-Device-Model", "unit")
	r.Header.Set("X-Forwarded-Host", "spoof.test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestLocalOnly(t *testing.T) {
	h := testGateway(t, Config{}, func(w http.ResponseWriter, r *http.Request) { t.Error("unauthorized upstream fetch") })
	for _, path := range []string{"/", "/panel/api/clients", "/sub/abc", "/sub/user@example.org", "/sub/a%2Fbcd", "/sub/key1?format=info", "/json/key1?FORMAT=info", "/clash/key1?%66ormat=%69nfo", "/sub/key1?format=json&format=info", "/sub/key1?format=original&html=1", "/sub/key1?html=1", "/sub/key1?view=html", "/sub/key1?format=json;format=info", "/json/key1?foo=bar"} {
		if got := call(h, "GET", path, "Happ").Code; got != 404 {
			t.Errorf("%s returned %d", path, got)
		}
	}
	if got := call(h, "POST", "/json/key1", "Happ").Code; got != 405 {
		t.Errorf("POST response %d", got)
	}
	r := httptest.NewRequest("GET", "/sub/leg%40cy/?html=1&chat=1", nil)
	if key, html := Match(r, Config{}); !html || key != "leg@cy" {
		t.Fatal("missing portal request")
	}
	r = httptest.NewRequest("GET", "/clash/legacy", nil)
	r.Header.Set("Accept", "text/html")
	if _, ok := Match(r, Config{}); !ok {
		t.Fatal("missed browser")
	}
	r.URL.RawQuery = "format=yaml"
	if _, ok := Match(r, Config{}); ok {
		t.Fatal("explicit format not respected")
	}
}

func TestProfileBoundary(t *testing.T) {
	var n atomic.Int32
	cfg := Config{Title: "Sample", ReverseTitle: "Reverse", Message: "Connecting", RenewURL: "https://example.test/renew",
		Transform: func(ctx context.Context, key, app string, body []byte) (Result, error) {
			if key != "leg@cy" || string(body) != "[]" {
				t.Fatal("unexpected input")
			}
			return Result{Body: []byte("[{}]"), Routing: "happ://routing/config", Reverse: app == "incy"}, nil
		}}
	h := testGateway(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.URL.Path != "/json/leg@cy" || r.Host != "public.test" || r.Method != "GET" || r.Header.Get("X-Hwid") != "synthetic" || r.Header.Get("X-Device-Model") != "unit" {
			t.Error("incorrect request")
		}
		for _, k := range []string{"Authorization", "Cookie", "X-Forwarded-Host"} {
			if r.Header.Get(k) != "" {
				t.Errorf("forwarded %s", k)
			}
		}
		for _, k := range []string{"X-Hwid", "X-Client-Email", "Profile-Title", "Set-Cookie", "Routing", "Location", "Content-Disposition", "Announce", "Support-Email", "New-Url", "Fallback-Url"} {
			w.Header().Set(k, "private-marker")
		}
		w.Header().Set("X-Hwid-Active", "true")
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Ping-Type", "proxy")
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=32142;download=351;total=10737418240;expire=%d;email=private-marker", time.Now().Unix()+3600))
		_, _ = io.WriteString(w, "[]")
	})
	for _, ua := range []string{"Happ/4", "INCY/3.2 Windows"} {
		for _, method := range []string{"GET", "HEAD"} {
			w := call(h, method, "/sub/leg%40cy/", ua)
			got := w.Header().Get
			if w.Code != 200 || got("Content-Length") != "4" || got("X-Hwid-Active") != "true" || got("Cache-Control") != "private, no-store" || got("Profile-Update-Interval") != "12" {
				t.Fatal("profile headers")
			}
			if strings.Contains(fmt.Sprint(w.Header()), "private-marker") || strings.Contains(got("Subscription-Userinfo"), "32142") {
				t.Fatal("private data exposed")
			}
			if got("Support-Url") != "https://public.test/sub/leg@cy?html=1&chat=1" {
				t.Fatal("wrong support link")
			}
			if method == "HEAD" && w.Body.Len() != 0 || method == "GET" && w.Body.String() != "[{}]" {
				t.Fatal("body mismatch")
			}
			if strings.HasPrefix(ua, "Happ") {
				if got("Routing") != "happ://routing/config" || got("Sub-Expire") != "1" || got("Ping-Type") != "proxy" || got("Profile-Title") != encoded("Sample") {
					t.Error("Happ metadata")
				}
			} else if got("Routing") != "" || got("Sub-Expire") != "" || got("Ping-Type") != "" || got("Announce-Url") != cfg.RenewURL || got("Profile-Title") != encoded("Reverse") {
				t.Error("INCY metadata")
			}
		}
	}
	if n.Load() != 4 {
		t.Fatal("cached upstream or duplicate request")
	}
}
func TestDenials(t *testing.T) {
	var missing int
	cfg := Config{Missing: func(r *http.Request, key string) { missing++ }, Transform: func(context.Context, string, string, []byte) (Result, error) { return Result{}, errors.New("private") }}
	h := testGateway(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/blocked":
			w.Header().Set("X-Hwid-Blocked", "true")
			w.Header().Set("X-Hwid", "sensitive")
			http.Error(w, "private", 404)
		case "/json/missing":
			http.Error(w, "private", 404)
		case "/json/redir":
			http.Redirect(w, r, "/json/missing", http.StatusFound)
		case "/json/error":
			http.Error(w, "private", 500)
		case "/json/info":
			_, _ = io.WriteString(w, `{"emails":["private"]}`)
		case "/json/html":
			_, _ = io.WriteString(w, "<p>private</p>")
		default:
			_, _ = io.WriteString(w, "[]")
		}
	})
	for key, status := range map[string]int{"blocked": 404, "missing": 404, "redir": 502, "error": 500, "info": 502, "html": 502, "group": 503} {
		w := call(h, "GET", "/sub/"+key, "Happ")
		if w.Code != status || w.Body.Len() > 0 || w.Header().Get("X-Hwid") != "" || w.Header().Get("Location") != "" {
			t.Errorf("denial %s: %d", key, w.Code)
		}
		if key == "blocked" && w.Header().Get("X-Hwid-Blocked") != "true" {
			t.Error("missing block flag")
		}
	}
	if missing != 1 {
		t.Errorf("missing candidate count %d", missing)
	}
}

func TestNative(t *testing.T) {
	h := testGateway(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=412; download=44;total=0; expire=50")
		_, _ = io.WriteString(w, r.URL.RequestURI())
	})
	for _, path := range []string{"/sub/leg@cy", "/clash/leg@cy", "/sub/leg@cy?format=base64", "/json/leg@cy"} {
		for _, ua := range []string{"Happ", "another", "INCY"} {
			w := call(h, "GET", path, ua)
			if w.Code != 200 || w.Body.String() != path || w.Header().Get("Subscription-Userinfo") != "expire=50" {
				t.Errorf("native failed for %s %s", ua, path)
			}
		}
	}
}
func TestUsage(t *testing.T) {
	for in, want := range map[string]string{
		"upload=268435456;download=268435456;total=1073741824": "upload=0; download=536870912; total=1073741824",
		"upload=1;download=1073741822;total=1073741824":        "upload=0; download=966367641; total=1073741824",
		"total=100":                                      "total=100",
		"total=0;download=123":                           "",
		"download=2;total=3;upload=-1":                   "",
		"download=9223372036854775807;total=10;upload=1": "",
	} {
		if got, _ := publicUsage(in); got != want {
			t.Errorf("%s: got %q", in, got)
		}
	}
}

func TestGeneratedFormatsUseOneAuthorizedDocument(t *testing.T) {
	var requests atomic.Int32
	const profile = "[{}]"
	const yaml = "proxies: []\nrules: []\n"
	var renderer string
	h := testGateway(t, Config{Transform: func(_ context.Context, key, app string, b []byte) (Result, error) {
		renderer = app
		if string(b) != profile {
			t.Fatal("wrong input")
		}
		switch key {
		case "empty":
			return Result{}, ErrNoChannels
		case "failed":
			return Result{}, nil
		}
		if app == "clash" {
			return Result{Body: []byte(yaml)}, nil
		}
		return Result{Body: []byte(profile)}, nil
	}}, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if !strings.HasPrefix(r.URL.Path, "/json/") || r.URL.RawQuery != "" || r.Header.Get("X-Hwid") != "synthetic" {
			t.Error("lost authorization or wrong origin")
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/denied") {
			w.Header().Set("X-Hwid-Blocked", "true")
			w.WriteHeader(404)
			return
		}
		_, _ = io.WriteString(w, profile)
	})
	for _, tt := range []struct{ path, ua, want string }{
		{"/sub/test?format=clash", "Happ", "clash"}, {"/sub/test?format=yaml", "INCY", "clash"},
		{"/sub/test", "Mihomo/1.19", "clash"}, {"/clash/test", "Happ", "clash"},
		{"/json/test", "Mihomo", "xray"}, {"/json/test", "Happ", "happ"},
		{"/clash/test?format=json", "curl", "xray"}, {"/sub/test?format=json", "INCY", "incy"},
	} {
		for _, method := range []string{"GET", "HEAD"} {
			renderer = ""
			before := requests.Load()
			w := call(h, method, tt.path, tt.ua)
			body, ext := profile, "json"
			if tt.want == "clash" {
				body, ext = yaml, "yaml"
			}
			if method == "HEAD" {
				body = ""
			}
			if w.Code != 200 || w.Body.String() != body || renderer != tt.want || !strings.HasSuffix(w.Header().Get("Content-Disposition"), "."+ext+`"`) || requests.Load() != before+1 {
				t.Errorf("%s %s: %d renderer=%q", method, tt.path, w.Code, renderer)
			}
		}
	}
	for path, code := range map[string]int{"/clash/denied": 404, "/sub/empty?format=yaml": 404, "/json/failed": 503} {
		renderer = ""
		before := requests.Load()
		w := call(h, "GET", path, "client")
		if w.Code != code || w.Body.Len() != 0 || requests.Load() != before+1 || path == "/clash/denied" && (renderer != "" || w.Header().Get("X-Hwid-Blocked") != "true") {
			t.Errorf("unexpected fallback: %s %d", path, w.Code)
		}
	}
}
