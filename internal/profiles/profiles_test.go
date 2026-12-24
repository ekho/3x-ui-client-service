package profiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func fixture() Config {
	return Config{
		GroupProfiles: map[string]string{"paired": forward, "inverse": reverse},
		DirectSites:   []string{"domain:direct.test", "domain:safe.test", "domain:direct.test"},
		SafeSites:     []string{"domain:safe.test"},
		DirectIPs:     []string{"geoip:private", "192.0.2.0/24"},
		ControlIPs:    []string{"198.51.100.1/32"},
		HappView:      "compact", IncyView: "compact",
		Bridges:      map[string]string{"a.test": "a.test", "b.test": "c.test"},
		ForwardNames: [2]string{"One", "Two"},
		ForwardPorts: []PortPair{{"vless", 1001, 0, 2001}, {"vless", 1001, 0, 2002}, {"vless", 1002, 0, 2003}, {"hysteria", 1003, 1001, 2004}},
		ProbeURL:     "https://probe.test/ping",
		SplitSites:   []string{"domain:direct.test"},
		DirectDNSURL: "https://192.0.2.1/dns", ProxyDNSURL: "https://198.51.100.2/dns",
		Entries: [2]string{"entry1.test", "entry2.test"}, ReversePorts: [2]int{3001, 3002},
		ReverseName: "Return", ReverseProbeURL: "https://reverse.test/check",
	}
}

func manual(host string, port int, protocol string, index int) object {
	return object{"remarks": "manual", "inbounds": []any{}, "outbounds": []any{
		object{"protocol": protocol, "tag": "proxy", "settings": object{"id": "test", "address": host, "port": port}, "streamSettings": object{"network": "xhttp", "security": "reality", "variant": index}},
		object{"protocol": "blackhole", "tag": "block"}, object{"protocol": "freedom", "tag": "direct"},
	}, "routing": object{"rules": []any{object{"network": "tcp,udp", "outboundTag": "proxy"}}}}
}

func pairs(c Config) []object {
	var docs []object
	for _, host := range []string{"a.test", "b.test"} {
		for i, p := range c.ForwardPorts {
			docs = append(docs, manual(host, p.First, p.Protocol, i), manual(c.Bridges[host], p.Second, p.Protocol, i))
		}
	}
	return docs
}

func encode(t *testing.T, docs []object) []byte {
	t.Helper()
	b, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parsed(t *testing.T, r Result, n int) []object {
	t.Helper()
	var docs []object
	if !r.Transformed || json.Unmarshal(r.Body, &docs) != nil || len(docs) != n {
		t.Fatalf("expected %d documents, got %d transformed=%v", n, len(docs), r.Transformed)
	}
	return docs
}

func TestPairedProfiles(t *testing.T) {
	c := fixture()
	original := pairs(c)
	body := encode(t, original)
	for _, agent := range []string{"happ", "incy"} {
		r := c.Render("key", agent, "paired", body)
		docs := parsed(t, r, 2)
		if r.Reverse || r.Routing != "" {
			t.Fatal("split policy requires no supplemental link")
		}
		for i, doc := range docs {
			if doc["remarks"] != c.ForwardNames[i] || len(arr(doc["outbounds"])) != 11 || arr(doc["inbounds"]) == nil {
				t.Fatal("incorrect compact profile")
			}
			route := obj(doc["routing"])
			b := obj(arr(route["balancers"])[0])
			if b["fallbackTag"] != "block" || obj(doc["observatory"])["probeInterval"] != "15s" || obj(b["strategy"])["type"] != "leastPing" {
				t.Fatal("unexpected fallback or probe")
			}
			dns := obj(arr(route["rules"])[0])
			if dns["outboundTag"] != "direct" || arr(dns["inboundTag"])[0] != "split-dns" || arr(dns["ip"])[0] != "192.0.2.1/32" {
				t.Fatal("direct resolver exception not scoped to DNS")
			}
		}
		parsed(t, c.Render("key", agent, "paired", encode(t, original[:12])), 2)
	}
	extra := append(original, manual("extra.test", 9001, "vless", 1))
	r := c.Render("key", "happ", "paired", encode(t, extra))
	docs := parsed(t, r, 19)
	if !bytes.Equal(encode(t, docs[2:]), encode(t, extra)) || r.Routing == "" {
		t.Fatal("unrelated endpoint lost")
	}
	ungrouped := c.Render("key", "happ", "ungrouped", body)
	parsed(t, ungrouped, 2)
	if ungrouped.Routing != "" || bytes.Contains(ungrouped.Body, []byte("split-dns")) {
		t.Fatal("ungrouped policy leaked")
	}
}

func TestDiagnosticAndNative(t *testing.T) {
	c := fixture()
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("key")))
	c.HappViews = map[string]string{digest: "diagnostic"}
	c.IncyViews = map[string]string{digest: "native"}
	body := encode(t, pairs(c))
	r := c.Render("key", "happ", "paired", body)
	docs := parsed(t, r, 18)
	if !bytes.Equal(encode(t, docs[2:]), body) {
		t.Fatal("manual routes modified")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Routing, "happ://routing/onadd/"))
	var p policy
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Name != forward || len(p.DirectSites) != 2 || len(p.DirectIp) != 3 || p.ProxySites == nil {
		t.Fatal("invalid routing link")
	}
	for _, input := range [][2]string{{"happ", "unknown"}, {"happ", ""}, {"incy", "paired"}, {"other", "paired"}} {
		r := c.Render("key", input[0], input[1], body)
		if r.Transformed || r.Routing != "" || !bytes.Equal(r.Body, body) {
			t.Fatal("native response changed")
		}
	}
}

func TestUnsafePairsPreserveBytes(t *testing.T) {
	c := fixture()
	for _, mutate := range []func([]object){
		func(d []object) { d[0] = d[2] },
		func(d []object) { delete(d[0], "inbounds") },
		func(d []object) { d[1]["observatory"] = object{} },
		func(d []object) { d[2]["dns"] = object{"unexpected": true} },
		func(d []object) { obj(proxy(d[1])["settings"])["port"] = 2002 },
		func(d []object) { proxy(d[1])["protocol"] = "wrong" },
		func(d []object) { d[0]["outbounds"] = arr(d[0]["outbounds"])[0:1] },
	} {
		docs := pairs(c)
		mutate(docs)
		body := encode(t, docs)
		r := c.Render("key", "incy", "paired", body)
		if r.Transformed || !bytes.Equal(body, r.Body) {
			t.Fatal("unsafe profile rewritten")
		}
	}
}

func TestReverse(t *testing.T) {
	c := fixture()
	var input []object
	for _, host := range c.Entries {
		for _, port := range c.ReversePorts {
			input = append(input, manual(host, port, "vless", 0))
		}
	}
	for _, agent := range []string{"happ", "incy"} {
		r := c.Render("key", agent, "inverse", encode(t, input))
		d := parsed(t, r, 1)[0]
		rules := arr(obj(d["routing"])["rules"])
		if !r.Reverse || r.Routing != "" || d["remarks"] != c.ReverseName || obj(d["observatory"])["probeURL"] != c.ReverseProbeURL {
			t.Fatal("unexpected reverse metadata")
		}
		if !reflect.DeepEqual(obj(rules[2])["domain"], []any{"domain:direct.test"}) || !reflect.DeepEqual(obj(rules[3])["ip"], []any{"192.0.2.0/24"}) || obj(rules[4])["outboundTag"] != "direct" {
			t.Fatal("reverse policy incorrect")
		}
	}
	c.HappView = "diagnostic"
	parsed(t, c.Render("key", "happ", "inverse", encode(t, input)), 5)
	for _, docs := range [][]object{input[:3], append(input[:3:3], input[1])} {
		if c.Render("key", "happ", "inverse", encode(t, docs)).Transformed {
			t.Fatal("invalid reverse set")
		}
	}
	obj(proxy(input[1])["settings"])["id"] = "different"
	if c.Render("key", "happ", "inverse", encode(t, input)).Transformed {
		t.Fatal("mixed identities")
	}
}

func FuzzMalformedInput(f *testing.F) {
	c := fixture()
	for _, s := range []string{"null", "[{}]", "[null]", "[]", "not JSON"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		input := []byte(s)
		for _, group := range []string{"paired", "inverse"} {
			result := c.Render("sample", "happ", group, input)
			if result.Transformed && !json.Valid(result.Body) {
				t.Fatal("invalid transformation")
			}
		}
	})
}
