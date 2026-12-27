package gateway

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	manual     = "🇳🇱NL_fwd_fx-ru-01_vx"
	first      = "🇳🇱 Нидерланды 2"
	last       = "🇳🇱 Нидерланды 10"
	experiment = "🇫🇷 Франция 🧪 1"
)

var display = map[string]string{manual: first, "legacy": last, "trial": experiment}

func TestNativeLabels(t *testing.T) {
	raw := "vless://key@host?tag=legacy#trial\nvless://two#legacy\nhysteria2://one#" + url.PathEscape(manual+"|lab@example.org") + "\n"
	want := "hysteria2://one#" + url.PathEscape(first) + "\nvless://two#" + url.PathEscape(last) + "\nvless://key@host?tag=legacy#" + url.PathEscape(experiment) + "\n"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, sample := range []struct{ path, ua, in, want string }{
		{"/sub/test?format=raw", "client", raw, want},
		{"/sub/test?format=base64", "client", b64(raw), b64(want)},
		{"/sub/test?format=singbox", "client", b64(raw), b64(want)},
		{"/sub/test", "Happ", raw, want},
		{"/json/test", "client", `[{"remarks":"trial"},{"remarks":"legacy|📊8GB|⏳7D"},{"remarks":"` + manual + `","id":9007199254740993}]`, `[{"id":9007199254740993,"remarks":"` + first + `"},{"remarks":"` + last + `|📊8GB|⏳7D"},{"remarks":"` + experiment + `"}]`},
		{"/json/test", "client", `{"remarks":"legacy","password":"legacy"}`, `{"password":"legacy","remarks":"` + last + `"}`},
		{"/sub/test?format=sing-box", "client", `{"outbounds":[{"type":"selector","tag":"auto","outbounds":["legacy","direct"],"default":"legacy"},{"type":"vless","tag":"legacy","server":"legacy"}],"route":{"final":"legacy","rules":[{"outbound":"legacy"}]}}`, `{"outbounds":[{"default":"` + last + `","outbounds":["` + last + `","direct"],"tag":"auto","type":"selector"},{"server":"legacy","tag":"` + last + `","type":"vless"}],"route":{"final":"` + last + `","rules":[{"outbound":"` + last + `"}]}}`},
	} {
		h := testGateway(t, Config{DisplayNames: display, Transform: func(context.Context, string, string, []byte) (Result, error) { return Result{}, nil }}, func(w http.ResponseWriter, r *http.Request) {
			if sample.ua == "Happ" && r.URL.Path == "/json/test" {
				fmt.Fprint(w, "[]")
				return
			}
			fmt.Fprint(w, sample.in)
		})
		for _, method := range []string{"GET", "HEAD"} {
			w := call(h, method, sample.path, sample.ua)
			if w.Code != 200 || w.Header().Get("Content-Length") != strconv.Itoa(len(sample.want)) || method == "GET" && w.Body.String() != sample.want || method == "HEAD" && w.Body.Len() != 0 {
				t.Errorf("%s %s status=%d body=%s", method, sample.path, w.Code, w.Body.String())
			}
		}
	}
}

func TestClashLabels(t *testing.T) {
	raw := `proxies:
- {name: legacy, type: vless, password: "000012", server: legacy}
- name: ` + manual + `
  type: vless
proxy-groups:
- name: PROXY
  proxies: [legacy, ` + manual + `, DIRECT]
  type: select
rules:
- MATCH,PROXY
`
	b, err := nativeLabels([]byte(raw), display)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Proxies []map[string]string
		Groups  []struct {
			Proxies []string
			Type    string
		} `yaml:"proxy-groups"`
		Rules []string
	}
	if err := yaml.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Proxies) != 2 || got.Proxies[0]["name"] != first || got.Proxies[1]["name"] != last || got.Proxies[1]["password"] != "000012" || got.Proxies[1]["server"] != "legacy" || len(got.Groups) != 1 || got.Groups[0].Type != "select" || strings.Join(got.Groups[0].Proxies, ",") != last+","+first+",DIRECT" || strings.Join(got.Rules, ",") != "MATCH,PROXY" {
		t.Fatalf("invalid Clash output: %s", b)
	}
}

func TestNativeRejectsAmbiguousReferences(t *testing.T) {
	for _, body := range []string{
		`{"outbounds":[{"type":"vless","tag":"old"},{"type":"vless","tag":"new"}]}`,
		`proxies: [{name: old}, {name: new}]`,
	} {
		if _, err := nativeLabels([]byte(body), map[string]string{"old": first, "new": first}); err == nil {
			t.Error("allowed ambiguous reference")
		}
	}
}
