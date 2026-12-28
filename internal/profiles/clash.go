package profiles

import (
	"encoding/json"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

const clashCountry = "Страна подключения"

// RenderClash uses only the authorized JSON response. A valid feed without
// a supported transport is distinct from malformed input or invalid policy.
func (c Config) RenderClash(key, group string, body []byte) Result {
	denied := Result{Rejected: true}
	docs, ok := decode(body)
	if !ok || key == "" || group == "" {
		return denied
	}
	if len(c.DisplayNames) != 0 && c.canonical == nil {
		var err error
		c.canonical, err = c.displayIndex()
		if err != nil {
			return denied
		}
	}
	entries, counts := c.namedEntries(docs, "clash")
	buckets := map[country][]int{}
	var order []country
	for i, e := range entries {
		if e.key.purpose != "fwd" && e.key.purpose != "rev" || counts[e.name] != 1 || !compatible(proxy(e.doc), e.kind) {
			continue
		}
		if len(buckets[e.key]) == 0 {
			order = append(order, e.key)
		}
		buckets[e.key] = append(buckets[e.key], i)
	}

	var proxies, groups []object
	var countries []string
	sub := map[string][]string{}
	var fwd, rev bool
	for _, k := range order {
		ids := buckets[k]
		c.orderChannels(ids, entries)
		var channels []string
		for i, id := range ids {
			e := entries[id]
			label := c.DisplayNames[e.name]
			if label == "" {
				label = fmt.Sprintf("%s %d", k.title, i+1)
			}
			if p, ok := clashTransport(proxy(e.doc), label); ok {
				proxies = append(proxies, p)
				channels = append(channels, label)
			}
		}
		if len(channels) == 0 {
			continue
		}
		if _, exists := sub[k.title]; exists {
			return denied // same country name for two different directions
		}
		probe := c.ProbeURL
		if k.purpose == "rev" {
			rev, probe = true, c.ReverseProbeURL
		} else {
			fwd = true
		}
		countries = append(countries, k.title)
		proxies = append(proxies, object{"name": k.title, "type": "rematch", "target-sub-rule": k.title})
		target := channels[0]
		if len(channels) > 1 {
			if !strings.HasPrefix(probe, "https://") {
				return denied
			}
			auto := k.title + " ⚡"
			target = k.title + " · Канал"
			groups = append(groups,
				object{"name": auto, "type": "url-test", "url": probe, "interval": 300, "tolerance": 50, "proxies": channels},
				object{"name": target, "type": "select", "proxies": append([]string{auto}, channels...)},
			)
		}
		sub[k.title] = c.clashRules(k.purpose, target)
	}
	if len(countries) == 0 {
		return Result{}
	}
	if fwd && rev && !c.AllowMixed["clash"] {
		return denied
	}
	dns, err := c.clashDNS(fwd, rev)
	if err != nil {
		return denied
	}
	selector := object{"name": clashCountry, "type": "select", "proxies": countries}
	config := object{
		"mode": "rule", "profile": object{"store-selected": true}, "ipv6": false, "dns": dns, "hosts": c.DNSHosts,
		"proxies": proxies, "proxy-groups": append([]object{selector}, groups...),
		// TUN remains client-controlled. Hijack raw DNS before routing
		// and reject any port 53 traffic that escaped interception.
		"tun":       object{"dns-hijack": []string{"any:53", "tcp://any:53"}},
		"rules":     []string{"DST-PORT,53,REJECT", "IP-CIDR6,::/0,REJECT,no-resolve", "MATCH," + clashCountry},
		"sub-rules": sub, "geodata-mode": true,
	}
	if c.GeoIPURL != "" || c.GeositeURL != "" || c.GeoUpdateHours != 0 {
		if !strings.HasPrefix(c.GeoIPURL, "https://") || !strings.HasPrefix(c.GeositeURL, "https://") || c.GeoUpdateHours <= 0 {
			return denied
		}
		config["geo-auto-update"] = true
		config["geo-update-interval"] = c.GeoUpdateHours
		config["geox-url"] = object{"geoip": c.GeoIPURL, "geosite": c.GeositeURL}
	}
	// Encode large per-channel lists as YAML flow collections. DNS policy
	// stays in ordered block form because the first matching selector wins.
	var suffix []byte
	for _, field := range []string{"proxies", "proxy-groups", "sub-rules"} {
		value, err := json.Marshal(config[field])
		if err != nil {
			return denied
		}
		suffix = append(suffix, field+": "...)
		suffix = append(suffix, value...)
		suffix = append(suffix, '\n')
		delete(config, field)
	}
	raw, err := yaml.Marshal(config)
	if err != nil {
		return denied
	}
	return Result{Body: append(raw, suffix...), Transformed: true, Reverse: rev && !fwd}
}
