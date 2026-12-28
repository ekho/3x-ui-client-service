package auxiliary

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
func testFiles(t *testing.T) (string, string, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	der := srv.Certificate().Raw
	dir := t.TempDir()
	template, bundle := filepath.Join(dir, "profile.json"), filepath.Join(dir, "trusted.pem")
	if err := os.WriteFile(template, []byte(`{"outbounds":[{"type":"selector","tag":"default","outbounds":["auto","<all-proxy-tags>"]},{"type":"urltest","tag":"auto","outbounds":["<all-proxy-tags>"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return template, bundle, fmt.Sprintf("hysteria2://pass@127.0.0.1:443/?security=tls&sni=127.0.0.1&alpn=h3&obfs=salamander&obfs-password=test&pinSHA256=%x#test", sha256.Sum256(der))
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
	template, bundle, _ := testFiles(t)
	h, err := New(Config{RulesHost: "rules.test", RulesOrigin: trusted.URL,
		ConverterHost: "convert.test", Certificates: bundle,
		SubscriptionBase: "https://cabinet.test/sub", Template: template}, g)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestConverter(t *testing.T) {
	_, _, link := testFiles(t)
	var probes atomic.Int32
	h := handler(t, func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected external conversion") }, func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		if r.Header.Get("X-Hwid") != "" || r.UserAgent() == "Happ" {
			t.Error("probe trusted device input")
		}
		switch r.URL.Path {
		case "/sub/user-01":
			_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString([]byte("vless://a@example.test:443?type=xhttp#unsupported\n"+link)))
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
		if method == "HEAD" && w.Body.Len() != 0 || method == "GET" && (!json.Valid(w.Body.Bytes()) || !strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") || strings.Contains(w.Body.String(), "unsupported")) {
			t.Fatal("converter body")
		}
	}
	for key, code := range map[string]int{"gone": 404, "limited": 429, "outage": 503} {
		w := serve(h, "GET", "convert.test", "/sb/"+key)
		if w.Code != code || w.Body.Len() > 0 {
			t.Errorf("%s returned %d", key, w.Code)
		}
	}
	if probes.Load() != 5 {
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
	for _, cfg := range []Config{{RulesHost: "rules.test"}, {RulesHost: "rules.test", RulesOrigin: "http://user:token@private"}, {ConverterHost: "convert.test"}, {ConverterHost: "same.test", Certificates: "/tmp/bundle.pem", SubscriptionBase: "https://same.test/sub", Template: "/path/file.json"}, {ConverterHost: "convert.test", Certificates: "/tmp/bundle.pem", SubscriptionBase: "https://public.test/sub", Template: "/path/../file.json"}} {
		if _, err := New(cfg, next); err == nil {
			t.Error("accepted invalid configuration")
		}
	}
	h, err := New(Config{}, next)
	if err != nil || serve(h, "GET", "convert.test", "/sb/user").Code != 204 {
		t.Fatal("disabled route intercepted")
	}
}

func TestNoUsableChannel(t *testing.T) {
	template, certs, link := testFiles(t)
	g, err := loadGenerator(template, certs)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"vless://user@a.test:443?type=xhttp#node", strings.Replace(link, "pinSHA256=", "pinSHA256=00", 1), strings.Replace(link, "sni=127.0.0.1", "sni=wrong.invalid", 1), strings.Replace(link, "security=tls", "insecure=1", 1)} {
		if b, status := g.convert([]byte(bad)); status != 404 || len(b) != 0 {
			t.Fatal("incompatible channel accepted")
		}
	}
	if b, status := g.convert([]byte(link)); status != 200 || !strings.Contains(string(b), `"outbounds":["auto","test"]`) || !strings.Contains(string(b), `"outbounds":["test"]`) {
		t.Fatal("invalid selector or urltest")
	}
}

func TestLocalFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"index.html", "ru-app-list.yaml", "category-ads-all.mrs"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h, err := New(Config{RulesHost: "rules.test", HelloHost: "hello.test", RulesDir: dir}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		host, path string
		code       int
	}{{"hello.test", "/", 200}, {"rules.test", "/index.html", 404}, {"rules.test", "/ru-app-list.yaml", 200}, {"rules.test", "/category-ads-all.mrs", 200}, {"hello.test", "/ru-app-list.yaml", 404}, {"hello.test", "/admin/", 404}} {
		if serve(h, "GET", v.host, v.path).Code != v.code {
			t.Fatal(v)
		}
	}
}
