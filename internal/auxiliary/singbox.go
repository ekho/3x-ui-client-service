package auxiliary

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type object = map[string]any
type generator struct {
	template []byte
	certs    map[string]*x509.Certificate
}

func loadGenerator(template, bundle string) (*generator, error) {
	b, err := os.ReadFile(template)
	if err != nil {
		return nil, err
	}
	g := &generator{template: b, certs: map[string]*x509.Certificate{}}
	if _, err = g.render([]object{{"tag": "validation"}}); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(bundle)
	if err != nil {
		return nil, err
	}
	for len(bytes.TrimSpace(data)) > 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid public certificate bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		pin := sha256.Sum256(cert.Raw)
		g.certs[hex.EncodeToString(pin[:])] = cert
		data = rest
	}
	if len(g.certs) == 0 {
		return nil, errors.New("empty public certificate bundle")
	}
	return g, nil
}

// XHTTP is not a TCP fallback. Only export the pinned Hysteria2 links
// supported by both the panel and sing-box 1.14.
func (g *generator) channel(line string) object {
	u, err := url.Parse(line)
	if err != nil || (u.Scheme != "hysteria2" && u.Scheme != "hy2") || u.Hostname() == "" || u.User.Username() == "" || u.Fragment == "" || (u.Path != "" && u.Path != "/") {
		return nil
	}
	if _, ok := u.User.Password(); ok {
		return nil
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	for k, v := range q {
		if len(v) != 1 {
			return nil
		}
		switch k {
		case "security", "sni", "alpn", "pinSHA256", "obfs", "obfs-password":
		default:
			return nil
		}
	}
	if (q.Get("security") != "" && q.Get("security") != "tls") || (q.Get("alpn") != "" && q.Get("alpn") != "h3") {
		return nil
	}
	sni := q.Get("sni")
	cert := g.certs[strings.ToLower(strings.ReplaceAll(q.Get("pinSHA256"), ":", ""))]
	now := time.Now()
	if cert == nil || cert.VerifyHostname(sni) != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil
	}
	// 3x-ui pins certificate DER, not SPKI. Supply the verified PEM as trust anchor.
	tls := object{"enabled": true, "server_name": sni, "alpn": []string{"h3"}, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}
	out := object{"type": "hysteria2", "server": u.Hostname(), "server_port": port, "password": u.User.Username(), "tag": u.Fragment, "tls": tls}
	if q.Has("obfs") || q.Has("obfs-password") {
		if q.Get("obfs") != "salamander" || q.Get("obfs-password") == "" {
			return nil
		}
		out["obfs"] = object{"type": "salamander", "password": q.Get("obfs-password")}
	}
	return out
}

func (g *generator) convert(raw []byte) ([]byte, int) {
	raw = bytes.TrimSpace(raw)
	if !bytes.Contains(raw, []byte("://")) {
		enc := base64.RawStdEncoding
		if bytes.ContainsAny(raw, "-_") {
			enc = base64.RawURLEncoding
		}
		decoded, err := enc.DecodeString(string(bytes.TrimRight(raw, "=")))
		if err != nil {
			return nil, 502
		}
		if !bytes.Contains(decoded, []byte("://")) {
			return nil, 502
		}
		raw = decoded
	}
	var channels []object
	for line := range strings.Lines(string(raw)) {
		if ch := g.channel(strings.TrimSpace(line)); ch != nil {
			channels = append(channels, ch)
		}
	}
	if len(channels) == 0 {
		return nil, 404
	}
	data, err := g.render(channels)
	if err != nil {
		return nil, 502
	}
	return data, 200
}

func (g *generator) render(channels []object) ([]byte, error) {
	var config object
	if err := json.Unmarshal(g.template, &config); err != nil {
		return nil, err
	}
	outs, _ := config["outbounds"].([]any)
	seen := map[string]bool{}
	for _, o := range outs {
		ob, _ := o.(object)
		name, _ := ob["tag"].(string)
		if name == "" || seen[name] {
			return nil, errors.New("invalid template tags")
		}
		seen[name] = true
	}
	var names []any
	for _, ch := range channels {
		name := ch["tag"].(string)
		if seen[name] {
			return nil, errors.New("duplicate proxy tag")
		}
		seen[name] = true
		names = append(names, name)
	}
	filled := map[string]bool{}
	for _, o := range outs {
		ob := o.(object)
		kind, _ := ob["type"].(string)
		if kind != "selector" && kind != "urltest" {
			continue
		}
		list, _ := ob["outbounds"].([]any)
		var refs []any
		for _, v := range list {
			if v == "<all-proxy-tags>" {
				refs = append(refs, names...)
				filled[kind] = true
			} else {
				refs = append(refs, v)
			}
		}
		ob["outbounds"] = refs
	}
	if !filled["selector"] || !filled["urltest"] {
		return nil, errors.New("missing proxy placeholders")
	}
	for _, ch := range channels {
		outs = append(outs, ch)
	}
	config["outbounds"] = outs
	return json.Marshal(config)
}
