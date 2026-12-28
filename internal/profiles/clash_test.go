package profiles

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func clashManual(name string) object {
	d := namedManual(name, 1)
	out := proxy(d)
	obj(out["settings"])["id"] = "11111111-2222-4333-8444-555555555555"
	out["streamSettings"] = object{
		"network": "xhttp", "security": "tls",
		"tlsSettings":   object{"serverName": "vpn.example.org"},
		"xhttpSettings": object{"path": "/x", "mode": "auto"},
	}
	d["remarks"] = name + "|private@example.org"
	return d
}

func TestClashCountrySelector(t *testing.T) {
	c := fixture()
	c.AllowMixed = map[string]bool{"clash": true}
	c.GeoIPURL, c.GeositeURL, c.GeoUpdateHours = "https://files.test/geoip.dat", "https://files.test/geosite.dat", 168
	c.FakeIPFilter = []string{"+.local", "+.lan"}
	c.Rules.ForeignDomains = []string{"full:foreign.ru"}
	c.Rules.Block = []string{"domain:blocked.ru"}
	fwd := clashManual("🇳🇱NL_fwd_a_vx")
	rev := clashManual("🇷🇺RU_rev_c_vx")
	docs := []object{fwd, fwd, clashManual("🇳🇱NL_fwd_b_vxcf"), rev, clashManual("🇷🇺RU_svc_c_vx"), clashManual("🇷🇺RU_exp_c_vx"), clashManual("unknown")}
	out := c.RenderClash("key", "regular", encode(t, docs))
	if out.Rejected || !out.Transformed || out.Reverse || strings.Contains(string(out.Body), "private@example.org") {
		t.Fatal("mixed feed is not safely transformed")
	}
	var cfg struct {
		Profile map[string]bool
		Rules   []string
		Tun     map[string][]string
		DNS     struct {
			Mode     string              `yaml:"enhanced-mode"`
			Respect  bool                `yaml:"respect-rules"`
			Policies map[string][]string `yaml:"nameserver-policy"`
			Filter   []string            `yaml:"fake-ip-filter"`
		}
		Interval int `yaml:"geo-update-interval"`
		Proxies  []object
		Groups   []struct {
			Name, Type string
			Proxies    []string
		} `yaml:"proxy-groups"`
		Sub map[string][]string `yaml:"sub-rules"`
	}
	if err := yaml.Unmarshal(out.Body, &cfg); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Tun["dns-hijack"], []string{"any:53", "tcp://any:53"}) || len(cfg.Tun) != 1 || cfg.Rules[0] != "DST-PORT,53,REJECT" {
		t.Fatal("missing port 53 protection or forced TUN")
	}
	if !cfg.Profile["store-selected"] || !cfg.DNS.Respect || cfg.DNS.Mode != "fake-ip" || !slices.Equal(cfg.DNS.Filter, c.FakeIPFilter) || cfg.Interval != 168 || !slices.Equal(cfg.DNS.Policies["+.blocked.ru"], []string{"rcode://refused"}) {
		t.Fatal("invalid DNS, geo update or persistence")
	}
	nl, ru := "🇳🇱 Нидерланды", "🇷🇺 Россия"
	if len(cfg.Proxies) != 5 || len(cfg.Groups) != 3 || cfg.Groups[0].Name != clashCountry || !slices.Equal(cfg.Groups[0].Proxies, []string{nl, ru}) || cfg.Groups[1].Type != "url-test" || !slices.Equal(cfg.Groups[2].Proxies, []string{nl + " ⚡", nl + " 1", nl + " 2"}) {
		t.Fatal("unexpected country or auto/manual selection")
	}
	for _, k := range []string{nl, ru} {
		rules := cfg.Sub[k]
		foreign, domestic := nl+" · Канал", "DIRECT"
		if k == ru {
			foreign, domestic = "DIRECT", ru+" 1"
		}
		positions := []string{"DOMAIN-SUFFIX,safe.test,DIRECT", "AND,((DOMAIN-REGEX,.+),(GEOIP,private)),REJECT", "DOMAIN-SUFFIX,blocked.ru,REJECT", "DOMAIN,foreign.ru," + foreign, "DOMAIN-SUFFIX,ru," + domestic, "GEOSITE,category-ru," + domestic, "DOMAIN-REGEX,.+," + foreign, "GEOIP,ru," + domestic + ",no-resolve", "MATCH," + foreign}
		last := -1
		for _, rule := range positions {
			i := slices.Index(rules, rule)
			if i <= last {
				t.Fatalf("missing or misplaced rule: %q", rule)
			}
			last = i
		}
	}
	c.AllowMixed = nil
	if r := c.RenderClash("key", "regular", encode(t, docs)); !r.Rejected {
		t.Fatal("mixed view not permitted")
	}
	if r := c.RenderClash("key", "regular", encode(t, []object{rev})); !r.Reverse || !r.Transformed {
		t.Fatal("single reverse")
	}
}

func TestClashRejectsInvalidInput(t *testing.T) {
	c := fixture()
	for _, raw := range []string{"", "{}", "bad"} {
		if r := c.RenderClash("key", "regular", []byte(raw)); !r.Rejected || r.Body != nil {
			t.Fatal("invalid document")
		}
	}
	doc := clashManual("🇳🇱NL_fwd_node_vx")
	if r := c.RenderClash("key", "", encode(t, []object{doc})); !r.Rejected {
		t.Fatal("unverified client")
	}
	obj(obj(proxy(doc)["streamSettings"])["tlsSettings"])["allowInsecure"] = true
	if r := c.RenderClash("key", "regular", encode(t, []object{doc})); r.Rejected || r.Body != nil {
		t.Fatal("unsafe channel should be unavailable")
	}
	c.AllowMixed = map[string]bool{"clash": true}
	c.Rules.ForceProxy = []string{"domain:forced.test"}
	if c.ValidateClashDNS() == nil {
		t.Fatal("mixed resolver conflict")
	}
	c.AllowMixed = nil
	if c.ValidateClashDNS() != nil {
		t.Fatal("single-direction policy should work")
	}
}

func TestClashDNSBeforeActivation(t *testing.T) {
	c := fixture()
	c.AllowMixed = map[string]bool{"clash": true}
	for domain, r := range map[string]Rules{
		"domain:forced.test": {ForceProxy: []string{"forced.test"}},
		"full:direct.test":   {Rev: Exceptions{ForceDirect: []string{"full:direct.test"}}},
	} {
		_, err := c.WithRules(r)
		conflict, ok := err.(*ClashDNSConflict)
		if !ok || conflict.Domain != domain || strings.Contains(err.Error(), domain) {
			t.Fatalf("wrong conflict for %s: %v", domain, err)
		}
	}
	// Inverse routes using the same two resolver groups are compatible
	// even when YAML groups the selectors differently.
	_, err := c.WithRules(Rules{
		Fwd:        Exceptions{ForceDirect: []string{"ru.test"}, ForceProxy: []string{"other.test"}},
		Rev:        Exceptions{ForceProxy: []string{"ru.test"}, ForceDirect: []string{"other.test"}},
		ForceProxy: []string{"192.0.2.98"},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestClashResolverApexPriority(t *testing.T) {
	c := fixture()
	c.Rules.Block = []string{"full:restricted.ru"}
	c.Rules.ForeignDomains = []string{"domain:restricted.ru"}
	b, err := c.clashDNS(true, true)
	if err != nil {
		t.Fatal(err)
	}
	var policies map[string][]string
	if err := b["nameserver-policy"].(*yaml.Node).Decode(&policies); err != nil {
		t.Fatal(err)
	}
	_, foreign, _ := c.resolvers()
	if !slices.Equal(policies["restricted.ru"], []string{"rcode://refused"}) || !slices.Equal(policies[".restricted.ru"], foreign) || policies["+.restricted.ru"] != nil {
		t.Fatal("apex DNS policy was overwritten")
	}
}
