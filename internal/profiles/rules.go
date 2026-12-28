package profiles

import (
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Rules contains only operator-editable destinations. Resolver credentials and
// protected destinations stay in Config and never enter the admin API or DB.
type Rules struct {
	Block          []string   `json:"block,omitempty"`
	ForceDirect    []string   `json:"forceDirect,omitempty"`
	ForceProxy     []string   `json:"forceProxy,omitempty"`
	RUDomains      []string   `json:"ruDomains,omitempty"`
	RUIPs          []string   `json:"ruIps,omitempty"`
	ForeignDomains []string   `json:"foreignDomains,omitempty"`
	ForeignIPs     []string   `json:"foreignIps,omitempty"`
	Fwd            Exceptions `json:"fwd,omitzero"`
	Rev            Exceptions `json:"rev,omitzero"`
}

type Exceptions struct {
	ForceDirect []string `json:"forceDirect,omitempty"`
	ForceProxy  []string `json:"forceProxy,omitempty"`
}

var (
	ErrProfileTooLarge = errors.New("estimated routing document exceeds profile budget")
	domainLabel        = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	errRules           = errors.New("invalid or conflicting routing rules")
	errDNS             = errors.New("invalid routing resolver configuration")
)

func hostname(s string) bool {
	if len(s) > 253 || strings.Trim(s, "0123456789.") == "" {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if !domainLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// NormalizeDestination returns the canonical value and whether it is an IPv4 prefix.
// Raw Xray expressions and arbitrary geodata
// selectors are not valid API destinations.
func NormalizeDestination(s string) (string, bool, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
		return ip.String() + "/32", true, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p == p.Masked() {
		return p.String(), true, nil
	}
	s = strings.ToLower(s)
	mode, name, marked := strings.Cut(s, ":")
	if !marked {
		mode, name = "domain", s
	}
	if (mode != "domain" && mode != "full") || !hostname(name) {
		return "", false, errRules
	}
	return mode + ":" + name, false, nil
}

func (r Rules) Validate() error {
	_, err := r.normalized()
	return err
}

func (r Rules) normalized() (Rules, error) {
	total := 0
	for _, list := range []*[]string{&r.Block, &r.ForceDirect, &r.ForceProxy, &r.Fwd.ForceDirect, &r.Fwd.ForceProxy, &r.Rev.ForceDirect, &r.Rev.ForceProxy, &r.RUDomains, &r.RUIPs, &r.ForeignDomains, &r.ForeignIPs} {
		total += len(*list)
		if total > 4096 {
			return Rules{}, errRules
		}
		clean := make([]string, 0, len(*list))
		for _, raw := range *list {
			value, ip, err := NormalizeDestination(raw)
			if err != nil || (ip && (list == &r.RUDomains || list == &r.ForeignDomains)) || (!ip && (list == &r.RUIPs || list == &r.ForeignIPs)) {
				return Rules{}, errRules
			}
			clean = append(clean, value)
		}
		*list = unique(nil, clean)
	}
	for _, pair := range []Exceptions{r.Fwd, r.Rev, {r.ForceDirect, r.ForceProxy}, {r.RUDomains, r.ForeignDomains}, {r.RUIPs, r.ForeignIPs}} {
		if conflict(pair.ForceDirect, pair.ForceProxy) {
			return Rules{}, errRules
		}
	}
	return r, nil
}

// Opposite actions at one priority must not depend on insertion order.
func conflict(a, b []string) bool {
	domains := map[string]bool{}
	subdomains := map[string]bool{}
	var ips []netip.Prefix
	for _, v := range a {
		if p, err := netip.ParsePrefix(v); err == nil {
			ips = append(ips, p)
		} else {
			_, name, _ := strings.Cut(v, ":")
			domains[name] = true
			domains[v] = true
			for name != "" {
				subdomains[name] = true
				_, name, _ = strings.Cut(name, ".")
			}
		}
	}
	for _, v := range b {
		if p, err := netip.ParsePrefix(v); err == nil {
			for _, q := range ips {
				if q.Overlaps(p) {
					return true
				}
			}
			continue
		}
		mode, name, _ := strings.Cut(v, ":")
		if domains[name] || mode == "domain" && subdomains[name] {
			return true
		}
		for name != "" {
			if domains["domain:"+name] {
				return true
			}
			_, name, _ = strings.Cut(name, ".")
		}
	}
	return false
}

// WithRules always starts from the immutable deployment policy. Validate both
// directions before publishing a new revision, even if nobody uses one yet.
func (c Config) WithRules(add Rules) (Config, error) {
	merge := func(a, b Exceptions) Exceptions {
		return Exceptions{slices.Concat(a.ForceDirect, b.ForceDirect), slices.Concat(a.ForceProxy, b.ForceProxy)}
	}
	base := c.Rules
	merged, err := (Rules{
		Block: slices.Concat(base.Block, add.Block), ForceDirect: slices.Concat(base.ForceDirect, add.ForceDirect),
		ForceProxy: slices.Concat(base.ForceProxy, add.ForceProxy), RUDomains: slices.Concat(base.RUDomains, add.RUDomains),
		RUIPs: slices.Concat(base.RUIPs, add.RUIPs), ForeignDomains: slices.Concat(base.ForeignDomains, add.ForeignDomains),
		ForeignIPs: slices.Concat(base.ForeignIPs, add.ForeignIPs),
		Fwd:        merge(base.Fwd, add.Fwd), Rev: merge(base.Rev, add.Rev),
	}).normalized()
	if err != nil {
		return Config{}, err
	}
	if !merged.empty() {
		// Reject even a broader editable prefix that could shadow a protected
		// destination. Do not silently drop it just because protection wins.
		protected := slices.Concat(localDomains, c.SafeSites,
			[]string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"})
		for _, raw := range c.ControlIPs {
			if v, ip, e := NormalizeDestination(raw); e == nil && ip {
				protected = append(protected, v)
			}
		}
		for name, ip := range c.DNSHosts {
			protected = append(protected, "full:"+name, ip+"/32")
		}
		all := slices.Concat(merged.Block, merged.ForceDirect, merged.ForceProxy, merged.Fwd.ForceDirect, merged.Fwd.ForceProxy, merged.Rev.ForceDirect, merged.Rev.ForceProxy, merged.RUDomains, merged.RUIPs, merged.ForeignDomains, merged.ForeignIPs)
		if conflict(protected, all) {
			return Config{}, errRules
		}
	}
	c.Rules = merged
	c.canonical, err = c.displayIndex()
	if err != nil {
		return Config{}, err
	}
	if len(c.RussianDNS)+len(c.ForeignDNS) == 0 && c.DirectDNSURL == "" && c.ProxyDNSURL == "" && merged.empty() {
		return c, nil
	}
	if !c.validBaseLists() {
		return Config{}, errRules
	}
	// Diagnostic JSON repeats DNS and routes in each manual and automatic
	// profile. Count inventory aliases only once and reserve 2 MiB of the
	// gateway's 16 MiB for transports, balancers and panel metadata.
	counts := map[string]int{}
	countries := map[country]bool{}
	for _, name := range c.canonical {
		key, _ := parseName(name)
		counts[key.purpose]++
		countries[key] = true
	}
	for key := range countries {
		counts[key.purpose]++
	}
	budget := 14 << 20
	for _, direction := range []string{"fwd", "rev"} {
		for _, balanced := range []bool{false, true} {
			dns, routes, ok := c.composeRules(direction, balanced)
			if !ok {
				return Config{}, errDNS
			}
			if balanced && counts[direction] > 0 {
				data, err := json.Marshal([]any{dns, routes})
				if err != nil || len(data) > budget/counts[direction] {
					return Config{}, ErrProfileTooLarge
				}
				budget -= len(data) * counts[direction]
			}
		}
	}
	if err := c.ValidateClashDNS(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Deployment lists already use the native Xray prefixes. Keep the approved
// geodata selectors separate from editable domains and IP ranges.
func (c Config) validBaseLists() bool {
	for _, raw := range c.SafeSites {
		if v, ip, err := NormalizeDestination(raw); err != nil || ip || v != raw {
			return false
		}
	}
	for _, raw := range c.SplitSites {
		if tag, ok := strings.CutPrefix(raw, "geosite:"); ok && domainLabel.MatchString(tag) {
			continue
		}
		if v, ip, err := NormalizeDestination(raw); err != nil || ip || v != raw {
			return false
		}
	}
	for _, raw := range c.ControlIPs {
		if _, ip, err := NormalizeDestination(raw); err != nil || !ip {
			return false
		}
	}
	for _, raw := range c.DirectIPs {
		if raw == "geoip:private" || raw == "geoip:ru" {
			continue
		}
		if _, ip, err := NormalizeDestination(raw); err != nil || !ip {
			return false
		}
	}
	return true
}

func (r Rules) empty() bool {
	return len(r.Block)+len(r.ForceDirect)+len(r.ForceProxy)+len(r.RUDomains)+len(r.RUIPs)+len(r.ForeignDomains)+len(r.ForeignIPs)+len(r.Fwd.ForceProxy)+len(r.Fwd.ForceDirect)+len(r.Rev.ForceDirect)+len(r.Rev.ForceProxy) == 0
}

func (c Config) resolvers() (ru, other []string, ok bool) {
	ru, other = c.RussianDNS, c.ForeignDNS
	if len(ru) == 0 && len(other) == 0 {
		ru, other = []string{c.DirectDNSURL}, []string{c.ProxyDNSURL}
	}
	seen := map[string]bool{}
	for _, endpoints := range [][]string{ru, other} {
		if len(endpoints) < 1 || len(endpoints) > 2 {
			return nil, nil, false
		}
		for _, raw := range endpoints {
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || (u.Port() != "" && u.Port() != "443") || u.Path == "" || u.RawQuery != "" || u.Fragment != "" {
				return nil, nil, false
			}
			name := u.Hostname()
			addr, err := netip.ParseAddr(name)
			if err != nil && hostname(name) {
				addr, err = netip.ParseAddr(c.DNSHosts[name])
			}
			if err != nil || !addr.Is4() || seen[name] {
				return nil, nil, false
			}
			seen[name] = true
		}
	}
	for host, ip := range c.DNSHosts {
		addr, err := netip.ParseAddr(ip)
		if !hostname(host) || !seen[host] || err != nil || !addr.Is4() {
			return nil, nil, false
		}
	}
	return ru, other, true
}
