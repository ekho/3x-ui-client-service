package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
	"go.yaml.in/yaml/v3"
)

// The panel can answer a format query with its default link subscription.
// Decide from the body, even after a native fallback.
func nativeLabels(body []byte, names map[string]string) ([]byte, error) {
	data := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(body), []byte{0xef, 0xbb, 0xbf}))
	switch {
	case len(data) == 0:
		return body, nil
	case data[0] == '[' || data[0] == '{':
		return labelJSON(data, names)
	case bytes.Contains(data, []byte("proxies:")):
		return labelClash(data, names)
	case bytes.Contains(data, []byte("://")):
		return labelLinks(body, names), nil
	}
	if decoded, ok := unpack(data); ok && bytes.Contains(decoded, []byte("://")) {
		links := labelLinks(decoded, names)
		if !bytes.Equal(links, decoded) {
			enc := base64.StdEncoding
			if bytes.ContainsAny(data, "-_") {
				enc = base64.URLEncoding
			}
			if data[len(data)-1] != '=' && len(data)%4 != 0 {
				enc = enc.WithPadding(base64.NoPadding)
			}
			return []byte(enc.EncodeToString(links)), nil
		}
	}
	return body, nil
}

func labelLinks(body []byte, names map[string]string) []byte {
	type link struct{ line, name string }
	var links []link
	changed := false
	for line := range strings.Lines(string(body)) {
		raw := strings.TrimRight(line, "\r\n")
		uri, fragment, ok := strings.Cut(raw, "#")
		name, err := url.PathUnescape(fragment)
		if ok && err == nil && strings.Contains(uri, "://") {
			if label := profiles.DisplayName(names, name); label != name {
				line = uri + "#" + url.PathEscape(label) + line[len(raw):]
				name = label
				changed = true
			}
		}
		links = append(links, link{line, name})
	}
	if !changed {
		return body
	}
	profiles.SortDisplay(links, func(l link) string { return l.name })
	var out strings.Builder
	for i, l := range links {
		out.WriteString(l.line)
		if i+1 < len(links) && !strings.HasSuffix(l.line, "\n") {
			out.WriteByte('\n')
		}
	}
	return []byte(out.String())
}

func labelJSON(body []byte, names map[string]string) ([]byte, error) {
	var root any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if !json.Valid(body) || dec.Decode(&root) != nil {
		return nil, errors.New("invalid subscription JSON")
	}
	docs, arr := root.([]any)
	if !arr {
		docs = []any{root}
	}
	changed := false
	for _, item := range docs {
		doc, _ := item.(map[string]any)
		if name, ok := doc["remarks"].(string); ok {
			if label := profiles.DisplayName(names, name); label != name {
				doc["remarks"] = label
				changed = true
			}
		}
		// A sing-box tag is also a routing identifier. Keep the default
		// outbound and selector order, updating references to actual tags only.
		outs, _ := doc["outbounds"].([]any)
		refs := map[string]string{}
		seen := map[string]bool{}
		for _, out := range outs {
			obj, _ := out.(map[string]any)
			tag, _ := obj["tag"].(string)
			if obj["type"] == nil || tag == "" {
				continue
			}
			label := profiles.DisplayName(names, tag)
			if seen[label] {
				return nil, errors.New("ambiguous outbound tag")
			}
			seen[label] = true
			if label != tag {
				refs[tag] = label
				obj["tag"] = label
			}
		}
		if len(refs) > 0 {
			renameReferences(doc, refs)
			changed = true
		}
	}
	if !changed {
		return body, nil
	}
	profiles.SortDisplay(docs, func(item any) string {
		obj, _ := item.(map[string]any)
		label, _ := obj["remarks"].(string)
		return label
	})
	return json.Marshal(root)
}

func renameReferences(value any, refs map[string]string) {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			switch k {
			case "outbound", "final", "default", "detour", "download_detour", "outbounds":
				if name, ok := x.(string); ok && refs[name] != "" {
					v[k] = refs[name]
				}
				if members, ok := x.([]any); ok {
					for i, member := range members {
						if name, ok := member.(string); ok && refs[name] != "" {
							members[i] = refs[name]
						}
					}
				}
			}
			renameReferences(x, refs)
		}
	case []any:
		for _, x := range v {
			renameReferences(x, refs)
		}
	}
}

// Decode only the panel's label-bearing fields. Keep credentials and other
// YAML scalars as nodes so re-encoding cannot coerce them into numbers.
func labelClash(body []byte, names map[string]string) ([]byte, error) {
	type proxy struct {
		Name   string               `yaml:"name"`
		Fields map[string]yaml.Node `yaml:",inline"`
	}
	var doc struct {
		Proxies []proxy `yaml:"proxies"`
		Groups  []struct {
			Proxies []string             `yaml:"proxies,omitempty"`
			Fields  map[string]yaml.Node `yaml:",inline"`
		} `yaml:"proxy-groups,omitempty"`
		Fields map[string]yaml.Node `yaml:",inline"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	refs := map[string]string{}
	seen := map[string]bool{}
	for i, p := range doc.Proxies {
		label := profiles.DisplayName(names, p.Name)
		if seen[label] {
			return nil, errors.New("ambiguous proxy name")
		}
		seen[label] = true
		if label != p.Name {
			doc.Proxies[i].Name = label
			refs[p.Name] = label
		}
	}
	if len(refs) == 0 {
		return body, nil
	}
	profiles.SortDisplay(doc.Proxies, func(p proxy) string { return p.Name })
	for _, group := range doc.Groups {
		for i, name := range group.Proxies {
			if label := refs[name]; label != "" {
				group.Proxies[i] = label
			}
		}
	}
	return yaml.Marshal(doc)
}
