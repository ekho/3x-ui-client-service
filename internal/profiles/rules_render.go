package profiles

import (
	"maps"
	"strings"
)

// Routes and DNS are emitted together so an exception cannot change the path
// for application traffic without changing the resolver path at the same time.
func (c Config) applyRules(doc object, agent, purpose string, balanced bool) bool {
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
			outs[i] = object{"tag": "direct", "protocol": "freedom", "settings": object{"domainStrategy": "ForceIPv4"}}
		case "block":
			if hasBlock || out["protocol"] != "blackhole" {
				return false
			}
			hasBlock = true
			outs[i] = object{"tag": "block", "protocol": "blackhole"}
		case "proxy":
			if balanced || hasProxy || i != 0 || out["protocol"] == "freedom" {
				return false
			}
			hasProxy = true
		default:
			if !balanced || !strings.HasPrefix(str(out["tag"]), "bal-") {
				return false
			}
		}
	}
	source := obj(doc["routing"])
	if !hasDirect || !hasBlock || !balanced && !hasProxy || source == nil || balanced != (len(arr(source["balancers"])) > 0) {
		return false
	}
	// IPOnDemand matches any address. Check the complete answer before dialing a local target.
	localIPs := []string{"geoip:private"}
	if agent == "happ" {
		// Happ 6.7 on macOS cannot load geoip.dat when probing outbounds.
		// Mirror its bundled private IPv4 ranges only in the final guard.
		localIPs = []string{
			"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
			"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
			"192.168.0.0/16", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
			"203.0.113.0/24", "224.0.0.0/3",
		}
	}
	local := object{"tag": "direct-local", "protocol": "freedom", "settings": object{
		"domainStrategy": "ForceIPv4",
		"finalRules":     []object{{"action": "allow", "ip": localIPs}, {"action": "block", "delay": "0"}},
	}}
	doc["outbounds"] = append(outs, local, object{"tag": "resolve", "protocol": "dns", "settings": object{"nonIPQuery": "drop"}})
	delete(doc, "fakedns")
	route := object{"domainStrategy": "IPOnDemand", "rules": rules}
	if balanced {
		route["balancers"] = source["balancers"]
	}
	doc["dns"] = dns
	doc["routing"] = route
	return true
}

func (c Config) composeRules(purpose string, balanced bool) (object, []object, bool) {
	ru, foreign, ok := c.resolvers()
	if !ok || (purpose != "fwd" && purpose != "rev") {
		return nil, nil, false
	}
	direct, vpn := ru, foreign
	if purpose == "rev" {
		direct, vpn = foreign, ru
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
	servers := []object{{"address": "localhost", "domains": localDomains, "skipFallback": true, "finalQuery": true}}
	add(object{"ip": []string{"::/0"}}, "block")
	add(object{"ip": []string{"geoip:private"}}, "direct-local")
	add(object{"domain": localDomains}, "direct")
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
	// IPOnDemand must resolve names for the private/public answer guard.
	// Resolve *all* domain decisions before any ordinary address rule: an
	// unknown name must not inherit the country of one of its DNS answers.
	steps := c.RoutePolicy(purpose)
	for _, step := range steps {
		if step.Source == "local" {
			continue
		}
		var domains []string
		for _, v := range step.Destinations {
			if domainSelector(v) {
				domains = append(domains, v)
			}
		}
		if len(domains) > 0 {
			add(object{"domain": domains}, step.Target)
			if step.Target != "block" {
				serverGroup(domains, step.Target)
			}
		}
	}
	fallback := steps[len(steps)-1].Target
	add(object{"domain": []string{"regexp:.+"}}, fallback)
	for _, step := range steps {
		if step.Source == "local" {
			continue
		}
		var ips []string
		for _, v := range step.Destinations {
			if !domainSelector(v) {
				ips = append(ips, v)
			}
		}
		if len(ips) > 0 {
			add(object{"ip": ips}, step.Target)
		}
	}
	add(object{"network": "tcp,udp"}, fallback)
	serverGroup(nil, fallback)
	dns := object{"tag": "split-dns", "queryStrategy": "UseIPv4", "disableFallbackIfMatch": true, "enableParallelQuery": false, "servers": servers}
	if len(c.DNSHosts) > 0 {
		dns["hosts"] = maps.Clone(c.DNSHosts)
	}
	return dns, rules, true
}

func domainSelector(v string) bool {
	return strings.HasPrefix(v, "domain:") || strings.HasPrefix(v, "full:") || strings.HasPrefix(v, "geosite:")
}
