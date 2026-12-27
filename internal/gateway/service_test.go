package gateway

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceExclusion(t *testing.T) {
	encode := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	for _, sample := range []string{
		"proxies:\n  - {name: XX_svc_bridge_ss}",
		"[{\"remarks\":\"XX\\u005fsvc\\u005fnode_ss\"}]",
		"{\"outbounds\":[{\"tag\":\"XX_SVC_node_ss\"}]}",
		"ss://a#XX%5F%73vc%5Fnode | 0%",
		encode("vless://a#XX_svc_node_vx"),
		encode("vmess://" + encode("{\"ps\":\"XX_svc_node_vx\"}")),
	} {
		if !containsService([]byte(sample)) {
			t.Errorf("missed %s", sample)
		}
	}
	for _, s := range []string{"ss://a#XX_public", "[{\"remarks\":\"FR_fwd_node_vx\"}]", encode("vless://a#safe")} {
		if containsService([]byte(s)) {
			t.Error("rejected public")
		}
	}
}

func TestGatewayPlatformAndFallback(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/json/") {
			_, _ = w.Write([]byte("[{}]"))
			return
		}
		_, _ = w.Write([]byte("ss://a#XX_svc_node_ss"))
	}))
	defer up.Close()
	var got string
	h, err := New(Config{Upstream: up.URL, PublicURL: "https://sub.test", Transform: func(_ context.Context, _, agent string, _ []byte) (Result, error) {
		got = agent
		return Result{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ ua, os, model, want string }{
		{"Happ/4 iPhone", "", "", "happ/iphone"},
		{"INCY/3", "iOS", "iPhone15,1", "incy/iphone"},
		{"Happ", "iOS", "", "happ"},
		{"Happ iPhone", "iOS", "iPad", "happ"},
		{"INCY", "Android", "iPhone", "incy"},
		{"Happ", "Windows", "", "happ"},
	} {
		for _, method := range []string{"GET", "HEAD"} {
			got = ""
			r := httptest.NewRequest(method, "/sub/key1", nil)
			r.Header.Set("User-Agent", tt.ua)
			r.Header.Set("X-Device-OS", tt.os)
			r.Header.Set("X-Device-Model", tt.model)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if got != tt.want || w.Code != 503 || w.Body.Len() != 0 || !strings.Contains(w.Header().Get("Vary"), "X-Device-Model") || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("platform=%s status=%d", got, w.Code)
			}
		}
	}
}
