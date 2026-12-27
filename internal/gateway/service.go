package gateway

import (
	"bytes"
	"encoding/base64"
	"regexp"
)

// Native formats retain the panel remark in JSON, YAML and link fragments.
// Reject a response we cannot safely split rather than leaving any credentials
// in nested proxy groups, rules or embedded VMess links.
// Raw underscores, URI escapes and JSON unicode escapes can occur in
// different parts of the same name. An unrelated percent sign is legal.
var serviceMarker = regexp.MustCompile(`(?i)(_|%5f|\\u005f)(s|%[57]3|\\u00[57]3)(v|%[57]6|\\u00[57]6)(c|%[46]3|\\u00[46]3)(_|%5f|\\u005f)`)

func containsService(body []byte) bool {
	data := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(body), []byte{0xef, 0xbb, 0xbf}))
	if len(data) == 0 {
		return false
	}
	if data[0] != '[' && data[0] != '{' && !bytes.ContainsAny(data, ": #") {
		if decoded, ok := unpack(data); ok {
			data = decoded
		}
	}
	if serviceText(data) {
		return true
	}
	if bytes.Contains(data, []byte("vmess://")) {
		for line := range bytes.Lines(data) {
			if s, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("vmess://")); ok {
				s, _, _ = bytes.Cut(s, []byte("#"))
				raw, ok := unpack(s)
				if !ok || serviceText(raw) {
					return true
				}
			}
		}
	}
	return false
}

func serviceText(raw []byte) bool {
	return bytes.ContainsAny(raw, "_%\\") && serviceMarker.Match(raw)
}

func unpack(data []byte) ([]byte, bool) {
	encoding := base64.RawStdEncoding
	if bytes.ContainsAny(data, "-_") {
		encoding = base64.RawURLEncoding
	}
	data = bytes.TrimRight(data, "=")
	buf := make([]byte, encoding.DecodedLen(len(data)))
	n, err := encoding.Decode(buf, data)
	return buf[:n], err == nil
}
