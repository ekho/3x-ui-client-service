package profiles

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestRuleValidation(t *testing.T) {
	for _, r := range []Rules{
		{Block: []string{""}},
		{ForceDirect: []string{"invalid/host"}},
		{ForceProxy: []string{"regexp:.*"}},
		{RUIPs: []string{"domain:ru"}},
		{RUDomains: []string{"192.0.2.1"}},
		{ForceDirect: []string{"192.0.2.1/24"}},
		{Block: []string{"2001:db8::1"}},
		{ForceDirect: []string{"ExAMPLE.com"}, ForceProxy: []string{"domain:example.com"}},
		{Fwd: Exceptions{ForceDirect: []string{"full:a.test"}, ForceProxy: []string{"domain:test"}}},
		{Rev: Exceptions{ForceDirect: []string{"domain:test"}, ForceProxy: []string{"full:a.test"}}},
		{RUDomains: []string{"example.com"}, ForeignDomains: []string{"sub.example.com"}},
		{ForceDirect: []string{"192.0.2.0/24"}, ForceProxy: []string{"192.0.2.1"}},
	} {
		if r.Validate() == nil {
			t.Errorf("accepted invalid rules: %+v", r)
		}
	}
	base := fixture()
	base.Rules = Rules{ForceDirect: []string{"company.test"}}
	if _, err := base.WithRules(Rules{ForceProxy: []string{"company.test"}}); err == nil {
		t.Fatal("merged conflict accepted")
	}
	add := Rules{ForceDirect: []string{"SECOND.test", "second.test"}, Fwd: Exceptions{ForceProxy: []string{"company.test"}}}
	merged, err := base.WithRules(add)
	if err != nil {
		t.Fatal(err)
	}
	add.ForceDirect[0] = "changed"
	if !slices.Equal(merged.Rules.ForceDirect, []string{"domain:company.test", "domain:second.test"}) || base.Rules.ForceDirect[0] != "company.test" {
		t.Fatal("mutation or normalization error")
	}
	if _, err := (Config{}).WithRules(Rules{}); err != nil {
		t.Fatal("native configuration disabled")
	}
	if _, err := (Config{}).WithRules(add); err == nil {
		t.Fatal("published rules without a resolver")
	}
}

func rulesFixture() Config {
	c := fixture()
	c.RussianDNS = []string{"https://ru.example/dns-query", "https://fallback.example/token/dns-query"}
	c.ForeignDNS = []string{"https://192.0.2.2/dns-query", "https://198.51.100.2/dns-query"}
	c.DNSHosts = map[string]string{"ru.example": "192.0.2.1", "fallback.example": "192.0.2.3"}
	return c
}

func TestResolverValidation(t *testing.T) {
	for _, endpoint := range []string{"http://ru.example/dns-query", "https://missing.example/dns-query", "https://user@ru.example/token", "https://192.0.2.2/dns-query", "https://[::1]/dns-query", "https://ru.example:8080/dns-query"} {
		c := rulesFixture()
		c.RussianDNS[0] = endpoint
		if _, err := c.WithRules(Rules{}); err == nil || strings.Contains(err.Error(), "token") {
			t.Error("expected sanitized resolver validation failure")
		}
	}
}

func routedDoc(t *testing.T, direction string, balanced bool) object {
	t.Helper()
	c, err := rulesFixture().WithRules(Rules{
		Block: []string{"denied.test"}, ForceDirect: []string{"priority.test"}, ForceProxy: []string{"protected.test"},
		Fwd: Exceptions{ForceProxy: []string{"priority.test"}}, Rev: Exceptions{ForceProxy: []string{"priority.test"}},
		ForeignDomains: []string{"external.test"}, RUDomains: []string{"ru.test"}, RUIPs: []string{"203.0.113.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	src := manual("192.0.2.10", 443, "vless", 1)
	members := []object{proxy(src)}
	if balanced {
		members = append(members, proxy(manual("192.0.2.11", 443, "vless", 2)))
	}
	for _, o := range members {
		o["settings"].(object)["id"] = "11111111-2222-4333-8444-555555555555"
		o["settings"].(object)["encryption"] = "none"
		o["streamSettings"] = object{"network": "tcp", "security": "tls", "tlsSettings": object{"serverName": "example.test"}}
	}
	doc := build(src, members, "country", "https://probe.test/ping", 1)
	doc["fakedns"] = []any{}
	if !c.applyRules(doc, "xray", direction, balanced) {
		t.Fatal("render failed")
	}
	return doc
}

func TestPerDirectionPolicy(t *testing.T) {
	for _, purpose := range []string{"fwd", "rev"} {
		for _, balanced := range []bool{false, true} {
			doc := routedDoc(t, purpose, balanced)
			dns := obj(doc["dns"])
			route := obj(doc["routing"])
			if doc["fakedns"] != nil || dns["queryStrategy"] != "UseIPv4" || dns["disableFallbackIfMatch"] != true || dns["enableParallelQuery"] != false || route["domainStrategy"] != "IPOnDemand" {
				t.Fatal("unsafe DNS")
			}
			var policy struct {
				Rules []struct {
					Domain, IP, InboundTag                  []string
					Port, Network, OutboundTag, BalancerTag string
				}
			}
			b, err := json.Marshal(route)
			if err != nil || json.Unmarshal(b, &policy) != nil {
				t.Fatal("malformed rules")
			}
			proxy := "proxy"
			if balanced {
				proxy = "balancer"
			}
			ru, other := "direct", proxy
			if purpose == "rev" {
				ru, other = other, ru
			}
			remaining := map[string]string{"doh-direct": "direct", "doh-proxy": proxy, "split-dns": "block", "53": "resolve", "domain:localhost": "direct", "domain:safe.test": "direct", "geoip:private": "direct-local", "::/0": "block", "domain:denied.test": "block", "domain:priority.test": proxy, "domain:protected.test": proxy, "domain:external.test": other, "domain:ru.test": ru, "geosite:category-ru": ru, "domain:ru": ru, "domain:su": ru, "domain:xn--p1ai": ru, "geoip:ru": ru, "203.0.113.1/32": ru, "tcp,udp": other}
			remaining["regexp:.+"] = other
			for _, r := range policy.Rules {
				if slices.Contains(r.IP, "geoip:!ru") {
					t.Fatal("public IP must not override unknown domain")
				}
				if len(r.IP) > 0 && !slices.Contains(r.IP, "geoip:private") && !slices.Contains(r.IP, "::/0") {
					if _, pending := remaining["regexp:.+"]; pending {
						t.Fatal("IP decision before domain default")
					}
				}
				for _, key := range slices.Concat(r.Domain, r.IP, r.InboundTag, []string{r.Port}) {
					if want, ok := remaining[key]; ok {
						if r.OutboundTag+r.BalancerTag != want {
							t.Errorf("%s %s desired %s", purpose, key, want)
						}
						delete(remaining, key)
					}
				}
			}
			last := policy.Rules[len(policy.Rules)-1]
			if last.Network == "tcp,udp" && last.OutboundTag+last.BalancerTag == other {
				delete(remaining, "tcp,udp")
			}
			if len(remaining) != 0 {
				t.Errorf("missing targets: %+v", remaining)
			}
			servers := dns["servers"].([]object)
			if servers[0]["address"] != "localhost" || servers[0]["finalQuery"] != true {
				t.Fatal("local DNS must terminate")
			}
			for i := 1; i < len(servers); i += 2 {
				a, b := servers[i], servers[i+1]
				if a["tag"] != b["tag"] || a["finalQuery"] != false || b["finalQuery"] != true {
					t.Fatal("cross-route DNS fallback")
				}
				russian := a["address"] == rulesFixture().RussianDNS[0]
				if russian != (purpose == "fwd" && a["tag"] == "doh-direct" || purpose == "rev" && a["tag"] == "doh-proxy") {
					t.Fatal("resolver routed through wrong country")
				}
				if i+2 == len(servers) {
					if a["domains"] != nil || russian {
						t.Fatal("unknown domains must use foreign DNS")
					}
				} else if a["skipFallback"] != true || b["skipFallback"] != true {
					t.Fatal("matched list became fallback")
				}
			}
		}
	}
}

func TestDeploymentRules(t *testing.T) {
	c := rulesFixture()
	c.SplitSites = []string{"domain:ru", "geosite:category-gov-ru", "geosite:mailru"}
	c.DirectIPs = []string{"geoip:private", "geoip:ru"}
	if _, err := c.WithRules(Rules{}); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.SplitSites = []string{"ip:bogus"} },
		func(c *Config) { c.SafeSites = []string{"geosite:category-ru"} },
		func(c *Config) { c.ControlIPs = []string{"1.2.3.4/0"} },
		func(c *Config) { c.DirectIPs = []string{"domain:ru"} },
	} {
		bad := c
		mutate(&bad)
		if _, err := bad.WithRules(Rules{}); err == nil {
			t.Fatal("malformed deployment entry was accepted")
		}
	}
}

func TestLocalAddressGuard(t *testing.T) {
	for _, direction := range []string{"fwd", "rev"} {
		for _, balanced := range []bool{false, true} {
			doc := routedDoc(t, direction, balanced)
			found := false
			for _, out := range arr(doc["outbounds"]) {
				if obj(out)["tag"] != "direct-local" {
					continue
				}
				settings := obj(obj(out)["settings"])
				firewall := settings["finalRules"].([]object)
				if found || obj(out)["protocol"] != "freedom" || settings["domainStrategy"] != "ForceIPv4" ||
					len(firewall) != 2 || firewall[0]["action"] != "allow" || !slices.Equal(firewall[0]["ip"].([]string), []string{"geoip:private"}) ||
					firewall[1]["action"] != "block" || firewall[1]["ip"] != nil {
					t.Fatal("unsafe local outbound")
				}
				found = true
			}
			if !found {
				t.Fatal("missing local outbound")
			}
		}
	}
}

func TestEditableRulesProtectInfrastructure(t *testing.T) {
	c := rulesFixture()
	for _, r := range []Rules{
		{ForeignIPs: []string{"example.com"}},
		{ForeignIPs: []string{"8.8.8.0/24"}, RUIPs: []string{"8.8.8.8"}},
		{ForceDirect: []string{"home.arpa"}},
		{Block: []string{"full:d.safe.test"}},
		{Rev: Exceptions{ForceProxy: []string{"test"}}},
		{ForeignIPs: []string{"198.51.100.0/24"}},
		{ForceProxy: []string{"10.0.0.1"}},
		{RUDomains: []string{"ru.example"}},
	} {
		if _, err := c.WithRules(r); err == nil {
			t.Fatalf("accepted conflicting override: %+v", r)
		}
	}
	c, err := c.WithRules(Rules{ForeignIPs: []string{"8.8.8.8"}, RUIPs: []string{"77.88.8.8"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []string{"fwd", "rev"} {
		want := map[string]string{"foreignIps": "proxy", "ruIps": "direct"}
		if purpose == "rev" {
			want["foreignIps"], want["ruIps"] = "direct", "proxy"
		}
		priority := 0
		for _, step := range c.RoutePolicy(purpose) {
			if step.Priority < priority {
				t.Fatal("out of order")
			}
			priority = step.Priority
			if target, ok := want[step.Source]; ok {
				if step.Target != target || priority != 6 {
					t.Fatalf("bad step %+v", step)
				}
				delete(want, step.Source)
			}
		}
		if len(want) != 0 || priority != 10 {
			t.Fatal("incomplete policy")
		}
	}
}

func TestInventoryRoutingSizeBudget(t *testing.T) {
	c := rulesFixture()
	c.DisplayNames = map[string]string{}
	var rules Rules
	for i := range 4096 {
		rules.RUDomains = append(rules.RUDomains, fmt.Sprintf("%d.%s.%s.test", i, strings.Repeat("a", 60), strings.Repeat("b", 60)))
	}
	for i := range 20 {
		c.DisplayNames[fmt.Sprintf("🇳🇱NL_fwd_node%d_vx", i)] = fmt.Sprintf("🇳🇱 Нидерланды %d", i+1)
		if i == 0 {
			if _, err := c.WithRules(rules); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := c.WithRules(rules); err != ErrProfileTooLarge {
		t.Fatalf("expected size rejection, got %v", err)
	}
	if _, err := c.WithRules(Rules{}); err != nil {
		t.Fatal(err)
	}
}

func TestHappPingLocalGuard(t *testing.T) {
	c := fixture()
	c.HappView = "diagnostic"
	for _, purpose := range []string{"fwd", "rev"} {
		docs := []object{namedManual("🇳🇱NL_"+purpose+"_one_vx", 1), namedManual("🇳🇱NL_"+purpose+"_two_vx", 2)}
		for _, agent := range []string{"happ", "happ/iphone", "incy", "xray"} {
			result := c.Render("key", agent, "paired", encode(t, docs))
			count := 3
			if agent == "incy" {
				count = 1
			}
			profiles := parsed(t, result, count)
			for _, doc := range profiles {
				outs := arr(doc["outbounds"])
				local := obj(outs[len(outs)-2])
				rules := arr(obj(local["settings"])["finalRules"])
				want := "geoip:private"
				if strings.HasPrefix(agent, "happ") {
					want = "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3"
				}
				if local["tag"] != "direct-local" || len(rules) != 2 || fmt.Sprint(obj(rules[0])["ip"]) != "["+want+"]" || obj(rules[1])["action"] != "block" || !strings.Contains(fmt.Sprint(doc["routing"]), "geoip:private") {
					t.Fatalf("%s %s: local guard or routing changed", agent, purpose)
				}
			}
		}
	}
}
