package auxiliary

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/gateway"
)

func serve(h http.Handler, method, host, route string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, route, nil)
	r.Host = host
	r.Header.Set("Authorization", "Bearer private")
	r.Header.Set("Cookie", "private")
	r.Header.Set("X-Hwid", "private")
	r.Header.Set("User-Agent", "Happ")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func handler(t *testing.T, server, raw http.HandlerFunc) http.Handler {
	t.Helper()
	trusted := httptest.NewServer(server)
	panel := httptest.NewServer(raw)
	t.Cleanup(trusted.Close)
	t.Cleanup(panel.Close)
	g, err := gateway.New(gateway.Config{PublicURL: "https://cabinet.test", Upstream: panel.URL})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{RulesHost: "rules.test", RulesOrigin: trusted.URL,
		ConverterHost: "convert.test", ConverterOrigin: trusted.URL,
		SubscriptionBase: "https://cabinet.test/sub", Template: "/app/templates/network.json"}, g)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestConverter(t *testing.T) {
	const document = `{"outbounds":[{"type":"direct"}]}`
	var probes, conversions atomic.Int32
	h := handler(t, func(w http.ResponseWriter, r *http.Request) {
		conversions.Add(1)
		data, err := base64.StdEncoding.DecodeString(r.URL.Query().Get("data"))
		var got struct {
			Subscription []string
			Template     string
		}
		if err != nil || json.Unmarshal(data, &got) != nil || len(got.Subscription) != 1 || got.Subscription[0] != "https://cabinet.test/sub/user-01" || got.Template != "/app/templates/network.json" || r.URL.Path != "/convert" || len(r.URL.Query()) != 1 {
			t.Error("wrong target")
		}
		if r.Header.Get("Authorization")+r.Header.Get("Cookie")+r.Header.Get("X-Hwid") != "" || r.Host == "convert.test" {
			t.Error("private input forwarded")
		}
		w.Header().Set("Set-Cookie", "private")
		w.Header().Set("X-User", "private")
		_, _ = io.WriteString(w, document)
	}, func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		if r.Header.Get("X-Hwid") != "" || r.UserAgent() == "Happ" {
			t.Error("probe trusted device input")
		}
		switch r.URL.Path {
		case "/sub/user-01":
			_, _ = io.WriteString(w, "authorized")
		case "/sub/limited":
			w.WriteHeader(429)
		case "/sub/outage":
			w.WriteHeader(502)
		default:
			w.WriteHeader(404)
		}
	})
	for _, method := range []string{"GET", "HEAD"} {
		w := serve(h, method, "CONVERT.TEST:443", "/sb/user-01/")
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "private, no-store" || w.Header().Get("Content-Length") == "" || w.Header().Get("Set-Cookie")+w.Header().Get("X-User") != "" {
			t.Fatal("converter headers")
		}
		if method == "HEAD" && w.Body.Len() != 0 || method == "GET" && w.Body.String() != document {
			t.Fatal("converter body")
		}
	}
	for key, code := range map[string]int{"gone": 404, "limited": 429, "outage": 503} {
		w := serve(h, "GET", "convert.test", "/sb/"+key)
		if w.Code != code || w.Body.Len() > 0 {
			t.Errorf("%s returned %d", key, w.Code)
		}
	}
	if probes.Load() != 5 || conversions.Load() != 2 {
		t.Error("gate skipped, cached or bypassed")
	}
}

func TestRoutes(t *testing.T) {
	h := handler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ru-app-list.yaml" && r.URL.Path != "/category-ads-all.mrs" {
			t.Error("unexpected upstream path")
		}
		_, _ = io.WriteString(w, "rules")
	}, func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected probe") })
	for _, p := range []string{"/sb/a@bc", "/sb/abc", "/sb/valid/another", "/sb/%76alid", "/sb/valid?format=info", "/convert?data=anything", "/sub/user", "/ru-app-list.yaml"} {
		if serve(h, "GET", "convert.test", p).Code != 404 {
			t.Errorf("accepted %s", p)
		}
	}
	if serve(h, "GET", "rules.test", "/sub/user").Code != 404 || serve(h, "GET", "rules.test", "/ru-app-list.yaml?source=other").Code != 404 || serve(h, "POST", "convert.test", "/sb/valid").Code != 405 {
		t.Error("incorrect route restrictions")
	}
	for p, mime := range map[string]string{"/ru-app-list.yaml": "application/yaml", "/category-ads-all.mrs": "application/octet-stream"} {
		w := serve(h, "GET", "rules.test", p)
		if w.Code != 200 || w.Body.String() != "rules" || w.Header().Get("Content-Type") != mime {
			t.Errorf("missing rule %s", p)
		}
	}
	if serve(h, "GET", "cabinet.test", "/sb/valid").Code != 404 {
		t.Error("converter exposed on other host")
	}
}
func TestRejectUpstreamErrors(t *testing.T) {
	h := handler(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/convert":
			_, _ = io.WriteString(w, `{"error":"private"}`)
		case "/ru-app-list.yaml":
			http.Redirect(w, r, "/private", http.StatusFound)
		case "/category-ads-all.mrs":
			http.Error(w, "private", http.StatusForbidden)
		default:
			t.Error("followed redirect")
		}
	}, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "authorized") })
	for _, item := range []struct {
		host, route string
		status      int
	}{{"convert.test", "/sb/user", 502}, {"rules.test", "/ru-app-list.yaml", 502}, {"rules.test", "/category-ads-all.mrs", 403}} {
		w := serve(h, "GET", item.host, item.route)
		if w.Code != item.status || strings.Contains(w.Body.String(), "private") || w.Header().Get("Location") != "" {
			t.Error("unsafe failure")
		}
	}
}
func TestOptIn(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	for _, cfg := range []Config{{RulesHost: "rules.test"}, {RulesHost: "rules.test", RulesOrigin: "http://user:token@private"}, {ConverterHost: "convert.test"}, {ConverterHost: "same.test", ConverterOrigin: "http://internal", SubscriptionBase: "https://same.test/sub", Template: "/path/file.json"}, {ConverterHost: "convert.test", ConverterOrigin: "http://internal", SubscriptionBase: "https://public.test/sub", Template: "/path/../file.json"}} {
		if _, err := New(cfg, next); err == nil {
			t.Error("accepted invalid configuration")
		}
	}
	h, err := New(Config{}, next)
	if err != nil || serve(h, "GET", "convert.test", "/sb/user").Code != 204 {
		t.Fatal("disabled route intercepted")
	}
}
