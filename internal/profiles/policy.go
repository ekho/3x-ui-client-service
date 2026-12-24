// Package profiles derives client routing profiles only from a single
// authorized panel response. It never caches or grants subscription access.
package profiles

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Config is immutable after startup. Names, topology, resolvers and probes
// belong to the deployment, not the gateway binary.
type Config struct {
	GroupProfiles map[string]string `json:"group_profiles"`
	SafeSites     []string          `json:"safe_sites"`
	DirectSites   []string          `json:"direct_sites"`
	DirectIPs     []string          `json:"direct_ips"`
	ControlIPs    []string          `json:"control_ips"`

	HappView  string            `json:"happ_view"`
	IncyView  string            `json:"incy_view"`
	HappViews map[string]string `json:"happ_views"`
	IncyViews map[string]string `json:"incy_views"`

	Bridges         map[string]string `json:"bridges"`
	ForwardNames    [2]string         `json:"forward_names"`
	ForwardPorts    []PortPair        `json:"forward_ports"`
	ProbeURL        string            `json:"probe_url"`
	SplitSites      []string          `json:"split_sites"`
	DirectDNSURL    string            `json:"direct_dns_url"`
	ProxyDNSURL     string            `json:"proxy_dns_url"`
	Entries         [2]string         `json:"entries"`
	ReversePorts    [2]int            `json:"reverse_ports"`
	ReverseName     string            `json:"reverse_name"`
	ReverseSites    []string          `json:"reverse_sites"`
	ReverseProbeURL string            `json:"reverse_probe_url"`
}

type PortPair struct {
	Protocol       string `json:"protocol"`
	First          int    `json:"first"`
	FirstAlternate int    `json:"first_alternate,omitempty"`
	Second         int    `json:"second"`
}

// Result retains the original response bytes unless transformation succeeded.
type Result struct {
	Body                 []byte
	Routing              string
	Reverse, Transformed bool
}

type policy struct {
	Name, GlobalProxy                          string
	DirectSites, DirectIp, ProxySites, ProxyIp []string
	DomainStrategy, FakeDNS                    string
}

func unique(excluded []string, groups ...[]string) []string {
	seen := map[string]bool{"": true}
	for _, v := range excluded {
		seen[v] = true
	}
	out := []string{}
	for _, list := range groups {
		for _, v := range list {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

const (
	forward = "device-direct"
	reverse = "vpn-ru-exit"
)

func (c Config) policy(name string, sites []string) policy {
	p := policy{Name: name, GlobalProxy: "true", DirectSites: unique(nil, sites), DirectIp: unique(nil, c.DirectIPs, c.ControlIPs), ProxySites: []string{}, ProxyIp: []string{}, DomainStrategy: "IPIfNonMatch", FakeDNS: "false"}
	if name == reverse {
		p.GlobalProxy = "false"
		p.DirectSites = unique(nil, c.SafeSites)
		p.DirectIp = unique(nil, []string{"geoip:private"}, c.ControlIPs)
		p.ProxySites = unique(p.DirectSites, sites)
		p.ProxyIp = unique(p.DirectIp, c.DirectIPs)
	}
	return p
}

func (p policy) link() string {
	raw, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return "happ://routing/onadd/" + base64.StdEncoding.EncodeToString(raw)
}

func (c Config) view(key, agent string) string {
	h := sha256.Sum256([]byte(key))
	digest := hex.EncodeToString(h[:])
	v, overrides := c.HappView, c.HappViews
	if agent == "incy" {
		v, overrides = c.IncyView, c.IncyViews
	}
	if override, ok := overrides[digest]; ok {
		return override
	}
	return v
}

// Render receives the normalized application and a verified group name.
// An empty group is unverified. Only the reserved "ungrouped" marker permits
// paired profile generation without authorizing any client routing policy.
func (c Config) Render(key, agent, group string, body []byte) Result {
	result := Result{Body: body}
	agent = strings.ToLower(agent)
	if key == "" || group == "" || (agent != "happ" && agent != "incy") {
		return result
	}
	name := c.GroupProfiles[group]
	if group == "ungrouped" {
		name = ""
	} else if name != forward && name != reverse {
		return result
	}
	if agent == "happ" && name != "" {
		result.Routing = c.policy(name, c.DirectSites).link()
	}
	view := c.view(key, agent)
	if view != "compact" && view != "diagnostic" {
		return result
	}
	docs, ok := decode(body, agent == "incy")
	if !ok {
		return result
	}
	compact := view == "compact"
	var generated []object
	var embedded bool
	if name == reverse {
		generated = c.reverse(docs)
		embedded = compact
	} else {
		generated, embedded = c.paired(docs, compact, name == forward)
	}
	if len(generated) == 0 {
		return result
	}
	if !compact {
		generated = append(generated, docs...)
	}
	raw, err := json.Marshal(generated)
	if err != nil {
		return result
	}
	result.Body, result.Transformed, result.Reverse = raw, true, name == reverse
	if embedded {
		result.Routing = ""
	}
	return result
}
