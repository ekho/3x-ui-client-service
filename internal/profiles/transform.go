package profiles

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
)

type object = map[string]any

func obj(v any) object { m, _ := v.(object); return m }
func arr(v any) []any  { a, _ := v.([]any); return a }
func str(v any) string { s, _ := v.(string); return s }
func proxy(d object) object {
	outs := arr(d["outbounds"])
	if len(outs) == 0 {
		return nil
	}
	return obj(outs[0])
}

func decode(body []byte) ([]object, bool) {
	var rows []any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber() // keep large routing integers exact
	if !json.Valid(body) || d.Decode(&rows) != nil || len(rows) == 0 {
		return nil, false
	}
	// A non-object must not hide valid named neighbours behind a decode
	// failure and trigger a second request for the unfiltered native feed.
	docs := make([]object, len(rows))
	for i, row := range rows {
		docs[i] = obj(row)
	}
	return docs, true
}

func allManual(docs []object, agent string) bool {
	for _, doc := range docs {
		if !manualDoc(doc, agent) {
			return false
		}
	}
	return true
}

func manualDoc(doc object, agent string) bool {
	_, hasInbound := doc["inbounds"].([]any)
	return (agent != "incy" || hasInbound) && doc["observatory"] == nil && doc["burstObservatory"] == nil && obj(doc["routing"])["balancers"] == nil && proxy(doc) != nil
}

func port(settings object) int {
	n, _ := settings["port"].(json.Number)
	p, err := n.Int64()
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return int(p)
}

func sameTemplate(a, b object) bool {
	return reflect.DeepEqual(a["routing"], b["routing"]) && reflect.DeepEqual(a["dns"], b["dns"])
}

// build rewrites only the proxy outbound and rules referring to it. Reject
// ambiguous routes rather than silently dropping a policy or adding a path.
func build(template object, members []object, name, probe string, index int) object {
	u, err := url.Parse(probe)
	if name == "" || len(members) > 1 && (err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil) {
		return nil
	}
	doc := maps.Clone(template)
	doc["remarks"] = name
	prefix := fmt.Sprintf("bal-%d-", index)
	outs := make([]any, 0, len(members)+2)
	for i, member := range members {
		m := maps.Clone(member)
		if len(members) > 1 {
			m["tag"] = prefix + strconv.Itoa(i+1)
		}
		outs = append(outs, m)
	}
	expected := map[string]string{"direct": "freedom", "block": "blackhole"}
	for _, raw := range arr(template["outbounds"])[1:] {
		out := obj(raw)
		tag := str(out["tag"])
		if expected[tag] == "" || expected[tag] != out["protocol"] {
			return nil
		}
		delete(expected, tag)
		outs = append(outs, maps.Clone(out))
	}
	if len(expected) != 0 {
		return nil
	}
	doc["outbounds"] = outs
	routing := maps.Clone(obj(template["routing"]))
	if len(members) == 1 {
		doc["routing"] = routing
		return doc
	}
	var rules []any
	for _, raw := range arr(routing["rules"]) {
		rule := maps.Clone(obj(raw))
		if rule == nil {
			return nil
		}
		if rule["outboundTag"] == "proxy" {
			delete(rule, "outboundTag")
			rule["balancerTag"] = "balancer"
		}
		rules = append(rules, rule)
	}
	if len(rules) == 0 {
		return nil
	}
	last := obj(rules[len(rules)-1])
	if last["network"] != "tcp,udp" || last["balancerTag"] != "balancer" {
		return nil
	}
	routing["rules"] = rules
	routing["balancers"] = []any{object{"tag": "balancer", "selector": []string{prefix}, "strategy": object{"type": "leastPing"}, "fallbackTag": "block"}}
	doc["routing"] = routing
	doc["observatory"] = object{"subjectSelector": []string{prefix}, "probeURL": probe, "probeInterval": "15s", "enableConcurrency": true}
	return doc
}

// A reverse subscription requires the exact two-by-two topology and one
// identity, with no duplicate endpoint or unrelated document.
func (c Config) reverse(docs []object) []object {
	if len(docs) != 4 || c.Entries[0] == c.Entries[1] || c.ReversePorts[0] == c.ReversePorts[1] {
		return nil
	}
	seen := [2][2]bool{}
	members := []object{}
	for _, doc := range docs {
		out := proxy(doc)
		s, stream := obj(out["settings"]), obj(out["streamSettings"])
		host, p := str(s["address"]), port(s)
		i, j := slices.Index(c.Entries[:], host), slices.Index(c.ReversePorts[:], p)
		if host == "" || p == 0 || i < 0 || j < 0 || seen[i][j] || !sameTemplate(docs[0], doc) ||
			out["tag"] != "proxy" || out["protocol"] != "vless" || stream["network"] != "xhttp" || stream["security"] != "reality" ||
			str(s["id"]) == "" || s["id"] != obj(proxy(docs[0])["settings"])["id"] {
			return nil
		}
		seen[i][j] = true
		members = append(members, out)
	}
	sites := c.ReverseSites
	if len(sites) == 0 {
		sites = c.DirectSites
	}
	p := c.policy(reverse, sites)
	if len(p.ProxySites) == 0 || len(p.ProxyIp) == 0 {
		return nil
	}
	country := build(docs[0], members, c.ReverseName, c.ReverseProbeURL, 3)
	if country == nil {
		return nil
	}
	rules := []object{}
	if len(p.DirectSites) > 0 {
		rules = append(rules, object{"type": "field", "domain": p.DirectSites, "outboundTag": "direct"})
	}
	rules = append(rules,
		object{"type": "field", "ip": p.DirectIp, "outboundTag": "direct"},
		object{"type": "field", "domain": p.ProxySites, "balancerTag": "balancer"},
		object{"type": "field", "ip": p.ProxyIp, "balancerTag": "balancer"},
		object{"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
	r := obj(country["routing"])
	r["domainStrategy"], r["rules"] = "AsIs", rules
	return []object{country}
}

type endpoint struct {
	host string
	side int
}
type kind struct {
	protocol string
	first    int
}

type path struct {
	host string
	port int
}
type link struct {
	endpoint
	kind
	max int
}

// Endpoints may share a hostname if the port ranges disambiguate them.
func (c Config) topology() map[path][]link {
	if len(c.Bridges) != 2 || len(c.ForwardPorts) != 4 || c.ForwardNames[0] == c.ForwardNames[1] {
		return nil
	}
	paths := map[path][]link{}
	for host, peer := range c.Bridges {
		if host == "" || peer == "" {
			return nil
		}
		for _, pair := range c.ForwardPorts {
			if (pair.Protocol != "vless" && pair.Protocol != "hysteria") || pair.First <= 0 || pair.Second <= 0 {
				return nil
			}
			second := path{peer, pair.Second}
			if len(paths[second]) != 0 {
				return nil
			}
			k := kind{pair.Protocol, pair.First}
			paths[second] = []link{{endpoint{host, 1}, k, 1}}
			for _, p := range []int{pair.First, pair.FirstAlternate} {
				if p == 0 {
					continue
				}
				first := path{host, p}
				links := paths[first]
				found := false
				for i, existing := range links {
					if existing.side == 1 {
						return nil
					}
					if existing.kind == k {
						links[i].max++
						found = true
					}
				}
				if !found {
					paths[first] = append(links, link{endpoint{host, 0}, k, 1})
				}
			}
		}
	}
	return paths
}

// Distinct paths may share the same first-side port. On the second side
// each path has a unique port. Compare multiplicities per bridge and kind.
func (c Config) paired(docs []object, compact, allowSplit bool) ([]object, bool) {
	hosts := c.topology()
	if len(hosts) == 0 {
		return nil, false
	}
	counts := map[endpoint]map[kind]int{}
	used := map[string]bool{}
	members := [2][]object{}
	var template object
	for _, doc := range docs {
		out := proxy(doc)
		settings := obj(out["settings"])
		addr, p := str(settings["address"]), port(settings)
		links := hosts[path{addr, p}]
		var selected link
		for _, l := range links {
			if l.protocol == out["protocol"] {
				selected = l
				break
			}
		}
		if selected.max == 0 {
			if len(links) > 0 && links[0].side == 1 {
				return nil, false
			}
			continue
		}
		ep, k := selected.endpoint, selected.kind
		if template == nil {
			template = doc
		}
		if out["tag"] != "proxy" || !sameTemplate(template, doc) {
			return nil, false
		}
		raw, err := json.Marshal(out)
		if err != nil || used[string(raw)] {
			return nil, false
		}
		used[string(raw)] = true
		if counts[ep] == nil {
			counts[ep] = map[kind]int{}
		}
		counts[ep][k]++
		if ep.side == 1 {
			marker := fmt.Sprintf("%s:%d", addr, p)
			if used[marker] {
				return nil, false
			}
			used[marker] = true
		} else if counts[ep][k] > selected.max {
			return nil, false
		}
		members[ep.side] = append(members[ep.side], out)
	}
	if len(members[0]) < 6 || len(members[0]) > 8 {
		return nil, false
	}
	for host := range c.Bridges {
		first, second := counts[endpoint{host, 0}], counts[endpoint{host, 1}]
		if len(first) == 0 || !maps.Equal(first, second) {
			return nil, false
		}
	}
	extra := len(docs) != len(members[0])+len(members[1])
	split := allowSplit && compact && !extra && len(c.SplitSites) > 0
	var result []object
	for i, group := range members {
		doc := build(template, group, c.ForwardNames[i], c.ProbeURL, i+1)
		if doc == nil || (split && !c.split(doc)) {
			return nil, false
		}
		result = append(result, doc)
	}
	if compact && extra {
		result = append(result, docs...)
	}
	return result, split
}

func (c Config) split(doc object) bool {
	u, err := url.Parse(c.DirectDNSURL)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.Is4() {
		return false
	}
	proxyURL, err := url.Parse(c.ProxyDNSURL)
	if err != nil || proxyURL.Scheme != "https" || proxyURL.User != nil || proxyURL.Hostname() == "" {
		return false
	}
	ips := unique(nil, c.DirectIPs, c.ControlIPs)
	if len(ips) == 0 {
		return false
	}
	for _, raw := range arr(doc["outbounds"]) {
		out := obj(raw)
		if out["tag"] == "direct" {
			settings := maps.Clone(obj(out["settings"]))
			if settings == nil {
				settings = object{}
			}
			settings["domainStrategy"] = "ForceIPv4"
			out["settings"] = settings
		}
	}
	doc["outbounds"] = append(arr(doc["outbounds"]), object{"tag": "resolve", "protocol": "dns", "settings": object{"nonIPQuery": "drop"}})
	local := []string{"domain:localhost", "domain:local", "domain:lan", "domain:home.arpa"}
	doc["dns"] = object{"tag": "split-dns", "disableFallbackIfMatch": true, "servers": []object{
		{"address": "localhost", "domains": local, "skipFallback": true},
		{"address": c.DirectDNSURL, "domains": c.SplitSites, "skipFallback": true},
		{"address": c.ProxyDNSURL},
	}}
	r := obj(doc["routing"])
	r["domainStrategy"] = "AsIs"
	r["rules"] = []object{
		{"type": "field", "inboundTag": []string{"split-dns"}, "ip": []string{ip.String() + "/32"}, "port": "443", "outboundTag": "direct"},
		{"type": "field", "inboundTag": []string{"split-dns"}, "balancerTag": "balancer"},
		{"type": "field", "port": "53", "network": "tcp,udp", "outboundTag": "resolve"},
		{"type": "field", "domain": local, "outboundTag": "direct"},
		{"type": "field", "domain": c.SplitSites, "outboundTag": "direct"},
		{"type": "field", "ip": ips, "outboundTag": "direct"},
		{"type": "field", "network": "tcp,udp", "balancerTag": "balancer"},
	}
	return true
}
