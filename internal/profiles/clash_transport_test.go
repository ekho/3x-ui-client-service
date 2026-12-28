package profiles

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestClashTransportVLESS(t *testing.T) {
	pub := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	r := object{"serverName": "cdn.example.org", "publicKey": pub, "shortId": "0123456789abcdef", "fingerprint": "firefox", "spiderX": "/", "mldsa65Verify": nil}
	x := object{"path": "/test", "mode": "auto", "host": "cdn.example.org"}
	stream := object{"network": "xhttp", "security": "reality", "realitySettings": r, "xhttpSettings": x}
	settings := object{"address": "entry.example.org", "port": json.Number("15443"), "id": "11111111-2222-4333-8444-555555555555", "encryption": "none"}
	out := object{"protocol": "vless", "settings": settings, "streamSettings": stream}
	p, ok := clashTransport(out, "test")
	reality := obj(p["reality-opts"])
	if !ok || p["type"] != "vless" || p["name"] != "test" ||
		p["server"] != settings["address"] || p["port"] != 15443 || p["uuid"] != settings["id"] ||
		p["network"] != "xhttp" || obj(p["xhttp-opts"])["path"] != "/test" || p["tls"] != true ||
		p["servername"] != r["serverName"] || p["client-fingerprint"] != "firefox" ||
		p["skip-cert-verify"] == true ||
		reality["public-key"] != pub || reality["short-id"] != r["shortId"] || reality["support-x25519mlkem768"] != true {
		t.Fatal("incomplete REALITY + XHTTP profile")
	}
	for _, tc := range []struct {
		m   object
		key string
		val any
	}{
		{settings, "id", "bad"}, {settings, "port", json.Number("65536")}, {settings, "address", "https://example.org"},
		{stream, "network", "ws"}, {stream, "security", "none"}, {x, "downloadSettings", object{}}, {x, "mode", "unsupported"},
		{x, "headers", object{"X-Invalid": []any{"one"}}}, {x, "host", false}, {x, "noGRPCHeader", "false"},
		{r, "publicKey", ""}, {r, "shortId", "invalid"}, {r, "mldsa65Verify", "unsupported"},
	} {
		old := tc.m[tc.key]
		tc.m[tc.key] = tc.val
		if _, ok = clashTransport(out, "test"); ok {
			t.Errorf("accepted incompatible %s", tc.key)
		}
		if old == nil {
			delete(tc.m, tc.key)
		} else {
			tc.m[tc.key] = old
		}
	}
	delete(stream, "realitySettings")
	stream["security"] = "tls"
	pin := strings.Repeat("da", 32)
	stream["tlsSettings"] = object{"serverName": "entry.example.org", "alpn": []any{"h2"}, "fingerprint": "chrome", "pinnedPeerCertSha256": pin}
	p, ok = clashTransport(out, "test")
	if !ok || p["fingerprint"] != pin || p["client-fingerprint"] != "chrome" || p["tls"] != true ||
		p["skip-cert-verify"] == true || p["reality-opts"] != nil {
		t.Fatal("TLS pin lost or mistaken for client fingerprint")
	}
}

func TestClashTransportHY2(t *testing.T) {
	pin := strings.Repeat("ff", 32)
	tls := object{"serverName": "entry.example.org", "alpn": []any{"h3"}, "pinnedPeerCertSha256": pin}
	mask := object{"type": "salamander", "settings": object{"password": "obfs-secret"}}
	stream := object{"network": "hysteria", "security": "tls", "tlsSettings": tls,
		"hysteriaSettings": object{"auth": "password", "version": json.Number("2")},
		"finalmask":        object{"udp": []any{mask}, "quicParams": object{"congestion": "bbr"}}}
	out := object{"protocol": "hysteria", "settings": object{"address": "entry.example.org", "port": json.Number("15446"), "version": json.Number("2")}, "streamSettings": stream}
	p, ok := clashTransport(out, "test")
	if !ok || p["type"] != "hysteria2" || p["password"] != "password" || p["obfs"] != "salamander" ||
		p["obfs-password"] != "obfs-secret" || p["sni"] != tls["serverName"] || p["fingerprint"] != pin ||
		p["skip-cert-verify"] == true {
		t.Fatal("incomplete HY2 transport")
	}
	for _, bad := range []any{nil, "", pin + "," + pin, []any{pin}, strings.Repeat("zz", 32)} {
		tls["pinnedPeerCertSha256"] = bad
		if _, ok := clashTransport(out, "test"); ok {
			t.Error("accepted invalid certificate pin")
		}
	}
	tls["pinnedPeerCertSha256"] = pin
	tls["allowInsecure"] = true
	if _, ok := clashTransport(out, "test"); ok {
		t.Fatal("accepted unchecked TLS")
	}
	delete(tls, "allowInsecure")
	mask["type"] = "unsupported"
	if _, ok := clashTransport(out, "test"); ok {
		t.Fatal("dropped unsupported obfuscation")
	}
}
