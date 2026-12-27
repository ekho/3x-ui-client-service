package profiles

import (
	"maps"
	"strings"
)

// Routes and DNS are emitted together so an exception cannot change the path
// for application traffic without changing the resolver path at the same time.
func (c Config) applyRules(doc object, purpose string, balanced bool) bool {
	dns, rules, ok := c.composeRules(purpose, balanced)
	if !ok {
		return false
	}
	outs := arr(doc["outbounds"])
	var hasDirect, hasBlock, hasProxy bool
	for i, raw := range outs {
		out := obj(raw)
		switch out["tag"] {
		case "direct":
			if hasDirect || out["protocol"] != "freedom" {
				return false
			}
			hasDirect = true
			o := maps.Clone(out)
			o["settings"] = object{"domainStrategy": "ForceIPv4"}
			outs[i] = o
		case "block":
			if hasBlock || out["protocol"] != "blackhole" {
				return false
			}
			hasBlock = true
		case "proxy":
			hasProxy = true
		case "resolve", "direct-local":
			return false
		}
	}
	route := maps.Clone(obj(doc["routing"]))
	if !hasDirect || !hasBlock || !balanced && !hasProxy || route == nil || balanced != (len(arr(route["balancers"])) > 0) {
		return false
	}
	// IPOnDemand matches any address. Check the complete answer before dialing a local target.
	local := object{"tag": "direct-local", "protocol": "freedom", "settings": object{
		"domainStrategy": "ForceIPv4",
		"finalRules":     []object{{"action": "allow", "ip": []string{"geoip:private"}}, {"action": "block", "delay": "0"}},
	}}
	doc["outbounds"] = append(outs, local, object{"tag": "resolve", "protocol": "dns", "settings": object{"nonIPQuery": "drop"}})
	delete(doc, "fakedns")
	route["domainStrategy"] = "IPOnDemand"
	doc["dns"] = dns
	route["rules"] = rules
	doc["routing"] = route
	return true
}

func (c Config) composeRules(purpose string, balanced bool) (object, []object, bool) {
	ru, foreign, ok := c.resolvers()
	if !ok || (purpose != "fwd" && purpose != "rev") {
		return nil, nil, false
	}
	direct, vpn := ru, foreign
	ruTarget, otherTarget := "direct", "proxy"
	r := c.Rules
	ex := r.Fwd
	if purpose == "rev" {
		direct, vpn = foreign, ru
		ruTarget, otherTarget = "proxy", "direct"
		ex = r.Rev
	}

	var rules []object
	add := func(rule object, target string) {
		rule["type"] = "field"
		if target == "proxy" && balanced {
			rule["balancerTag"] = "balancer"
		} else {
			rule["outboundTag"] = target
		}
		rules = append(rules, rule)
	}
	for _, tag := range []string{"direct", "proxy"} {
		add(object{"inboundTag": []string{"doh-" + tag}}, tag)
	}
	// A client that preserves only the global DNS tag must not silently send
	// private DNS over the default route.
	add(object{"inboundTag": []string{"split-dns"}}, "block")
	add(object{"network": "tcp,udp", "port": "53"}, "resolve")
	local := []string{"domain:localhost", "domain:local", "domain:lan", "domain:home.arpa"}
	servers := []object{{"address": "localhost", "domains": local, "skipFallback": true, "finalQuery": true}}
	add(object{"ip": []string{"::/0"}}, "block")
	add(object{"ip": []string{"geoip:private"}}, "direct-local")
	add(object{"domain": local}, "direct")
	serverGroup := func(domains []string, target string) {
		endpoints := direct
		if target == "proxy" {
			endpoints = vpn
		}
		for i, raw := range endpoints {
			s := object{"address": raw, "tag": "doh-" + target, "finalQuery": i == len(endpoints)-1}
			if len(domains) > 0 {
				s["domains"] = domains
				s["skipFallback"] = true
			}
			servers = append(servers, s)
		}
	}
	destinations := func(items []string, target string) {
		var domains, ips []string
		for _, v := range items {
			if strings.HasPrefix(v, "domain:") || strings.HasPrefix(v, "full:") || strings.HasPrefix(v, "geosite:") {
				domains = append(domains, v)
			} else {
				ips = append(ips, v)
			}
		}
		if len(domains) > 0 {
			add(object{"domain": domains}, target)
			if target != "block" {
				serverGroup(domains, target)
			}
		}
		if len(ips) > 0 {
			add(object{"ip": ips}, target)
		}
	}
	destinations(c.SafeSites, "direct")
	destinations(c.ControlIPs, "direct")
	destinations(r.Block, "block")
	destinations(ex.ForceDirect, "direct")
	destinations(ex.ForceProxy, "proxy")
	destinations(r.ForceDirect, "direct")
	destinations(r.ForceProxy, "proxy")
	destinations(r.ForeignDomains, otherTarget)
	destinations(unique(c.SafeSites, []string{"domain:ru", "domain:su", "domain:xn--p1ai", "geosite:category-ru"}, c.SplitSites, r.RUDomains), ruTarget)
	destinations(unique([]string{"geoip:private", "geoip:ru"}, c.DirectIPs, r.RUIPs), ruTarget)
	// In reverse mode geoip:ru already selects the VPN for a mixed answer.
	if purpose == "fwd" {
		add(object{"ip": []string{"geoip:!ru"}}, "proxy")
	}
	add(object{"ip": []string{"geoip:ru"}}, ruTarget)
	add(object{"network": "tcp,udp"}, otherTarget)
	serverGroup(nil, otherTarget)
	dns := object{"tag": "split-dns", "queryStrategy": "UseIPv4", "disableFallbackIfMatch": true, "enableParallelQuery": false, "servers": servers}
	if len(c.DNSHosts) > 0 {
		dns["hosts"] = maps.Clone(c.DNSHosts)
	}
	return dns, rules, true
}
