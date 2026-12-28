package profiles

import (
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Matching the DNS connection itself must not initiate another DNS lookup.
// Bind only Mihomo's internal resolver connections, never unrelated traffic
// addressed to the same IP.
func (c Config) clashRules(direction, channel string) []string {
	ru, foreign, _ := c.resolvers()
	direct, vpn := ru, foreign
	if direction == "rev" {
		direct, vpn = foreign, ru
	}
	var domains, ips []string
	resolvers := func(endpoints []string, target string) {
		for _, raw := range endpoints {
			u, _ := url.Parse(raw)
			host := u.Hostname()
			if ip := c.DNSHosts[host]; ip != "" {
				domains = append(domains, "AND,((IN-TYPE,INNER),(DOMAIN,"+host+")),"+target)
				host = ip
			}
			domains = append(domains, "AND,((IN-TYPE,INNER),(IP-CIDR,"+host+"/32,no-resolve)),"+target)
		}
	}
	resolvers(direct, "DIRECT")
	resolvers(vpn, channel)
	guard := false
	targets := map[string]string{"proxy": channel, "direct": "DIRECT", "block": "REJECT"}
	for _, step := range c.RoutePolicy(direction) {
		if !guard && step.Priority > 2 {
			// Mihomo exposes one resolved destination, not the entire DNS
			// answer. Never direct an external name to that private address.
			domains = append(domains, "AND,((DOMAIN-REGEX,.+),(GEOIP,private)),REJECT")
			guard = true
		}
		target := targets[step.Target]
		for _, item := range step.Destinations {
			kind, val, _ := strings.Cut(item, ":")
			switch kind {
			case "domain":
				domains = append(domains, "DOMAIN-SUFFIX,"+val+","+target)
			case "full":
				domains = append(domains, "DOMAIN,"+val+","+target)
			case "geosite":
				domains = append(domains, "GEOSITE,"+val+","+target)
			case "geoip":
				ips = append(ips, "GEOIP,"+val+","+target+",no-resolve")
			default:
				if ip, err := netip.ParseAddr(item); err == nil {
					item = ip.String() + "/32"
				}
				ips = append(ips, "IP-CIDR,"+item+","+target+",no-resolve")
			}
		}
		if step.Source == "default" {
			// A resolved public IP must never change the domain decision.
			domains = append(domains, "DOMAIN-REGEX,.+,"+target)
			ips = append(ips, "MATCH,"+target)
		}
	}
	return append(domains, ips...)
}

type clashDomainPolicy struct {
	match   string
	servers []string
}

// Keep high-priority broad matches ahead of more specific rules. Mihomo
// would otherwise use longest-suffix matching within its DNS domain trie.
func (c Config) clashDomainPolicies(direction string, ru, foreign []string) ([]clashDomainPolicy, map[string][]string) {
	direct, vpn := ru, foreign
	if direction == "rev" {
		direct, vpn = foreign, ru
	}
	var result []clashDomainPolicy
	seen := map[string][]string{}
	for _, step := range c.RoutePolicy(direction) {
		servers := direct
		switch {
		case step.Source == "local":
			servers = []string{"system"}
		case step.Source == "safeSites":
			servers = slices.Clone(ru)
			for i := range servers {
				servers[i] += "#DIRECT"
			}
		case step.Target == "block":
			servers = []string{"rcode://refused"}
		case step.Target == "proxy":
			servers = vpn
		}
		var hosts, tags []string
		for _, v := range step.Destinations {
			if !domainSelector(v) || seen[v] != nil {
				continue
			}
			kind, name, _ := strings.Cut(v, ":")
			if kind == "geosite" {
				tags = append(tags, name)
			} else {
				shadowed := false
				for parent := name; parent != ""; _, parent, _ = strings.Cut(parent, ".") {
					if seen["domain:"+parent] != nil {
						shadowed = true
						break
					}
				}
				if shadowed {
					continue
				}
				if kind == "domain" {
					// +. also inserts the apex into Mihomo's trie, which
					// overwrites a higher-priority explicit full: rule.
					if seen["full:"+name] != nil {
						name = "." + name
					} else {
						name = "+." + name
					}
				}
				hosts = append(hosts, name)
			}
			seen[v] = servers
		}
		if len(hosts) > 0 {
			result = append(result, clashDomainPolicy{strings.Join(hosts, ","), servers})
		}
		if len(tags) > 0 {
			result = append(result, clashDomainPolicy{"geosite:" + strings.Join(tags, ","), servers})
		}
	}
	return result, seen
}

func (c Config) clashDNS(fwd, rev bool) (object, error) {
	ru, foreign, ok := c.resolvers()
	if !ok {
		return nil, errDNS
	}
	// The bootstrap resolver accepts IP literals only. VPN server names
	// are resolved directly, separately from application names.
	var bootstrap []string
	for _, raw := range slices.Concat(ru, foreign) {
		u, _ := url.Parse(raw)
		if _, err := netip.ParseAddr(u.Hostname()); err == nil {
			bootstrap = append(bootstrap, raw)
		}
	}
	if len(bootstrap) == 0 {
		return nil, errDNS
	}
	direction := "fwd"
	if rev {
		direction = "rev"
	}
	policies, selected := c.clashDomainPolicies(direction, ru, foreign)
	if fwd && rev {
		// nameserver-policy is global. Grouping and ordering may differ,
		// but every unshadowed selector must use the same resolver group.
		_, forward := c.clashDomainPolicies("fwd", ru, foreign)
		for _, pair := range [][2]map[string][]string{{forward, selected}, {selected, forward}} {
			for _, domain := range slices.Sorted(maps.Keys(pair[0])) {
				if !slices.Equal(pair[0][domain], pair[1][domain]) {
					return nil, &ClashDNSConflict{Domain: domain}
				}
			}
		}
	}
	// yaml.Marshal sorts map keys, but DNS categories must follow overrides.
	policy := &yaml.Node{Kind: yaml.MappingNode}
	for _, entry := range policies {
		var values yaml.Node
		if values.Encode(entry.servers) != nil {
			return nil, errDNS
		}
		policy.Content = append(policy.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: entry.match}, &values)
	}
	return object{
		"enable": true, "ipv6": false, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
		"fake-ip-filter": c.FakeIPFilter, "respect-rules": true,
		"default-nameserver": bootstrap, "proxy-server-nameserver": ru,
		"nameserver": foreign, "nameserver-policy": policy,
	}, nil
}

// ClashDNSConflict identifies an incompatible mixed-profile DNS selector.
// Only the authenticated administration API should expose Domain.
type ClashDNSConflict struct{ Domain string }

func (*ClashDNSConflict) Error() string { return "incompatible DNS policies for mixed Clash profiles" }

// ValidateClashDNS refuses a policy which could invalidate existing mixed
// feeds before it reaches the live revision.
func (c Config) ValidateClashDNS() error {
	if c.AllowMixed["clash"] {
		_, err := c.clashDNS(true, true)
		return err
	}
	return nil
}
