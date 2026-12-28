package profiles

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
)

var clashUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Translate the flat client outbounds emitted by 3x-ui. Never fall back to
// plaintext, TCP, or unchecked TLS when an option cannot be represented.
func clashTransport(out object, name string) (object, bool) {
	s, stream := obj(out["settings"]), obj(out["streamSettings"])
	host, p := str(s["address"]), port(s)
	ip, err := netip.ParseAddr(host)
	if name == "" || p == 0 || !hostname(strings.ToLower(host)) && (err != nil || !ip.Is4()) {
		return nil, false
	}
	node := object{"name": name, "server": host, "port": p, "udp": true}
	switch out["protocol"] {
	case "vless":
		x := obj(stream["xhttpSettings"])
		if stream["network"] != "xhttp" || stream["finalmask"] != nil || !clashUUID.MatchString(str(s["id"])) ||
			s["flow"] != nil && s["flow"] != "" ||
			s["encryption"] != nil && s["encryption"] != "none" || !strings.HasPrefix(str(x["path"]), "/") {
			return nil, false
		}
		switch x["mode"] {
		case nil, "", "auto", "stream-up", "stream-one", "packet-up":
		default:
			return nil, false
		}
		opts := object{}
		for key, val := range x {
			switch key {
			case "path", "host", "mode":
				if _, ok := val.(string); !ok {
					return nil, false
				}
				opts[key] = val
			case "headers":
				if obj(val) == nil {
					return nil, false
				}
				for _, h := range obj(val) {
					if _, ok := h.(string); !ok {
						return nil, false
					}
				}
				opts[key] = val
			case "noGRPCHeader":
				if _, ok := val.(bool); !ok {
					return nil, false
				}
				opts["no-grpc-header"] = val
			default:
				return nil, false
			}
		}
		node["type"], node["uuid"], node["tls"] = "vless", s["id"], true
		node["network"], node["xhttp-opts"] = "xhttp", opts
		if stream["security"] == "reality" {
			r := obj(stream["realitySettings"])
			pub, err := base64.RawURLEncoding.DecodeString(str(r["publicKey"]))
			if err != nil || len(pub) != 32 || str(r["serverName"]) == "" || str(r["fingerprint"]) == "" ||
				r["mldsa65Verify"] != nil && r["mldsa65Verify"] != "" {
				return nil, false
			}
			sid, ok := r["shortId"].(string)
			if _, err := hex.DecodeString(sid); !ok || err != nil || len(sid) > 16 {
				return nil, false
			}
			node["servername"], node["client-fingerprint"] = r["serverName"], r["fingerprint"]
			// Xray 26.12.22 refused the default Mihomo 1.19.36 handshake without this capability.
			node["reality-opts"] = object{"public-key": r["publicKey"], "short-id": sid, "support-x25519mlkem768": true}
			return node, true
		}
	case "hysteria", "hysteria2":
		hy := obj(stream["hysteriaSettings"])
		if stream["network"] != "hysteria" || s["version"] != json.Number("2") ||
			hy["version"] != json.Number("2") || str(hy["auth"]) == "" {
			return nil, false
		}
		node["type"], node["password"] = "hysteria2", hy["auth"]
		if stream["finalmask"] != nil {
			mask := obj(stream["finalmask"])
			udp := arr(mask["udp"])
			if len(udp) != 1 || obj(udp[0])["type"] != "salamander" {
				return nil, false
			}
			password := str(obj(obj(udp[0])["settings"])["password"])
			if password == "" {
				return nil, false
			}
			node["obfs"], node["obfs-password"] = "salamander", password
		}
	default:
		return nil, false
	}
	tls := obj(stream["tlsSettings"])
	if stream["security"] != "tls" || str(tls["serverName"]) == "" {
		return nil, false
	}
	if node["type"] == "vless" {
		node["servername"] = tls["serverName"]
		if fp := str(tls["fingerprint"]); fp != "" {
			node["client-fingerprint"] = fp
		}
	} else {
		node["sni"] = tls["serverName"]
	}
	for key, val := range tls {
		switch key {
		case "serverName", "fingerprint":
		case "alpn":
			if val != nil {
				a, ok := val.([]any)
				if !ok {
					return nil, false
				}
				for _, proto := range a {
					if str(proto) == "" {
						return nil, false
					}
				}
				if len(a) > 0 {
					node["alpn"] = val
				}
			}
		case "allowInsecure":
			if val != false {
				return nil, false
			}
		case "pinnedPeerCertSha256":
			// Mihomo fingerprint accepts a single SHA-256 pin, not a browser profile.
			pin, err := hex.DecodeString(str(val))
			if err != nil || len(pin) != 32 {
				return nil, false
			}
			node["fingerprint"] = val
		default:
			return nil, false
		}
	}
	return node, true
}
