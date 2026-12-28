package profiles

import (
	"fmt"
	"strings"
	"testing"
)

func namedManual(name string, i int) object {
	protocol := "vless"
	if strings.Contains(name, "_hy2") {
		protocol = "hysteria"
	}
	d := manual("route.test", 4400+i, protocol, i)
	d["remarks"] = name + "|usage"
	return d
}

func TestNamedCountryAndPhoneProbes(t *testing.T) {
	c := fixture()
	docs := []object{namedManual("🇨🇭CH_fwd_node_vxcf", 10)}
	// Synthetic NL sample. In this fixture only the sixth VLESS is known
	// to work at startup. No index carries that meaning in production.
	for _, n := range []int{6, 2, 3, 4, 5, 1, 7, 8} {
		kind := "vx"
		if n > 6 {
			kind = "hy2"
		}
		docs = append(docs, namedManual(fmt.Sprintf("🇳🇱NL_fwd_node-%d_%s", n, kind), n))
	}
	docs = append(docs, docs[2], namedManual("XX_svc_node_ss", 9))
	for _, app := range []string{"happ", "incy"} {
		for _, suffix := range []string{"", "/iphone"} {
			result := c.Render("key", app+suffix, "arbitrary", encode(t, docs))
			generated := parsed(t, result, 2)
			if result.Routing != "" || result.Reverse || strings.Contains(string(result.Body), "svc") {
				t.Fatal("unexpected service or common policy")
			}
			ch, nl := generated[0], generated[1]
			if ch["remarks"] != "🇨🇭 Швейцария" || ch["observatory"] != nil || obj(ch["routing"])["balancers"] != nil || proxy(ch)["tag"] != "proxy" {
				t.Fatal("single path")
			}
			if nl["remarks"] != "🇳🇱 Нидерланды" || len(arr(nl["outbounds"])) != 12 {
				t.Fatalf("NL paths %v", nl["remarks"])
			}
			bal := obj(arr(obj(nl["routing"])["balancers"])[0])
			o := obj(nl["observatory"])
			interval := "15s"
			if suffix != "" {
				interval = "2s"
			}
			if o["probeInterval"] != interval || o["enableConcurrency"] != (suffix == "") || arr(o["subjectSelector"])[0] != "bal-2-" || arr(bal["selector"])[0] != "bal-2-" || bal["fallbackTag"] != "block" || obj(bal["strategy"])["type"] != "leastPing" {
				t.Fatal("probe or fallback")
			}
			for i, n := range []int{6, 2, 3, 4, 5, 1, 7, 8} {
				out := obj(arr(nl["outbounds"])[i])
				if out["tag"] != fmt.Sprintf("bal-2-%d", i+1) || obj(out["settings"])["port"] != float64(4400+n) {
					t.Fatal("order, duplicate, or tag")
				}
			}
		}
		legacy := parsed(t, c.Render("key", app+"/iphone", "paired", encode(t, pairs(c))), 2)
		if obj(legacy[0]["observatory"])["probeInterval"] != "2s" {
			t.Fatal("legacy phone")
		}
	}
}

func TestNamedMixedGateAndManual(t *testing.T) {
	c := fixture()
	docs := []object{namedManual("🇫🇷FR_fwd_node_vx", 1), namedManual("🇷🇺RU_rev_node_vx", 2), namedManual("🇷🇺RU_rev_node_vx_2", 3)}
	body := encode(t, docs)
	c.AllowMixed = map[string]bool{"happ": true}
	if r := c.Render("key", "incy", "ungrouped", body); !r.Rejected || r.Body != nil {
		t.Fatal("mixed mode without acceptance")
	}
	c.HappView = "diagnostic"
	r := c.Render("key", "happ/iphone", "ungrouped", body)
	out := parsed(t, r, 5)
	if r.Routing != "" || obj(out[1]["observatory"])["probeURL"] != c.ReverseProbeURL {
		t.Fatal("mixed route")
	}
	for _, d := range out {
		if obj(d["dns"]) == nil || obj(d["routing"])["domainStrategy"] != "IPOnDemand" {
			t.Fatal("missing manual policy")
		}
	}
}

func TestNamedConflictsAndExceptions(t *testing.T) {
	c := fixture()
	docs := []object{
		namedManual("🇫🇷FR_fwd_node_vx", 1),
		namedManual("🇫🇷FR_fwd_node_vx", 2),
		namedManual("🇨🇭CH_fwd_node_vx", 3),
		namedManual("🇨🇭CH_fwd_node_vx_2", 4),
		namedManual("🇳🇱NL_fwd_node_vx", 5),
		namedManual("🇳🇱NL_exp_node_vx", 6),
		namedManual("🇳🇱NL_fwd_node_awg", 7),
		namedManual("🇫🇷NL_fwd_node_vx", 8),
		namedManual("🇫🇷FR_svc_node_vx", 9),
	}
	docs[3]["dns"] = object{"servers": []string{"test"}}
	out := parsed(t, c.Render("key", "happ", "paired", encode(t, docs)), 6)
	if out[0]["remarks"] != "🇳🇱 Нидерланды" {
		t.Fatal("unrelated country")
	}
	for _, d := range out[1:] {
		if d["observatory"] != nil || !strings.Contains(str(d["remarks"]), "|usage") {
			t.Fatal("manual route")
		}
	}
	if !c.Render("key", "happ", "paired", encode(t, docs[8:])).Rejected {
		t.Fatal("service only")
	}
}

// Legacy TEST 7 retains the split DNS/routing shape from TEST 4. Addresses,
// domains and identities are synthetic. Reachability needs a separate device test.
func TestLegacyPhoneEightPaths(t *testing.T) {
	c := fixture()
	c.SplitSites = nil
	for i := range 28 {
		c.SplitSites = append(c.SplitSites, fmt.Sprintf("domain:site-%d.test", i))
	}
	c.DirectIPs = []string{"geoip:private", "geoip:ru"}
	c.ControlIPs = nil
	docs := pairs(c)
	var ordered []object
	for _, i := range []int{0, 2, 4, 6, 8, 10, 12, 14, 13, 3, 5, 9, 11, 1, 7, 15} {
		ordered = append(ordered, docs[i])
	}
	for _, app := range []string{"happ/iphone", "incy/iphone"} {
		out := parsed(t, c.Render("key", app, "paired", encode(t, ordered)), 2)[1]
		if proxy(out)["tag"] != "bal-2-1" || obj(proxy(out)["settings"])["address"] != "c.test" || obj(proxy(out)["settings"])["port"] != float64(2003) {
			t.Fatal("sixth VLESS not first")
		}
		for i, row := range arr(out["outbounds"])[:8] {
			m := obj(row)
			if (i < 6) != (m["protocol"] == "vless") || m["tag"] != fmt.Sprintf("bal-2-%d", i+1) {
				t.Fatal("member order")
			}
		}
		rules := arr(obj(out["routing"])["rules"])
		if len(rules) != 7 || obj(rules[1])["balancerTag"] != "balancer" || obj(rules[6])["balancerTag"] != "balancer" || len(arr(obj(rules[4])["domain"])) != 28 || len(arr(obj(rules[5])["ip"])) != 2 || len(arr(obj(out["dns"])["servers"])) != 3 {
			t.Fatal("legacy split rules")
		}
		if obs := obj(out["observatory"]); obs["probeInterval"] != "2s" || obs["enableConcurrency"] != false || arr(obs["subjectSelector"])[0] != "bal-2-" {
			t.Fatal("phone probes")
		}
	}
}

func TestNamedIsolatesUnsafeEntries(t *testing.T) {
	c := fixture()
	for _, direction := range []string{"fwd", "rev"} {
		broken := namedManual("🇫🇷FR_"+direction+"_node_vx", 1)
		delete(broken, "routing")
		bad := []object{broken, namedManual("🇨🇭NL_"+direction+"_node_vx", 2), namedManual("🇷🇺RU_"+direction+"_node_vx_bad", 3), namedManual("🇨🇭CH_FWD_node_vx", 4)}
		for _, app := range []string{"happ", "incy"} {
			if r := c.Render("key", app, "paired", encode(t, bad)); !r.Rejected || r.Body != nil {
				t.Fatal("unsafe fallback")
			}
			docs := append(bad, namedManual("🇳🇱NL_fwd_route_vx", 5))
			out := parsed(t, c.Render("key", app, "paired", encode(t, docs)), 1)[0]
			if out["remarks"] != "🇳🇱 Нидерланды" || out["dns"] == nil || obj(out["routing"])["domainStrategy"] != "IPOnDemand" {
				t.Fatal("missing authorized country or policy")
			}
		}
	}
}

func TestNamedBrokenRowsNeverFallBack(t *testing.T) {
	c := fixture()
	good := encode(t, []object{namedManual("🇳🇱NL_fwd_route_vx", 1)})
	mixed := append(good[:len(good)-1:len(good)-1], []byte(",42]")...)
	out := parsed(t, c.Render("key", "happ", "paired", mixed), 1)[0]
	if out["dns"] == nil || out["remarks"] != "🇳🇱 Нидерланды" {
		t.Fatal("missing policy")
	}
	for _, bad := range [][]byte{good[1 : len(good)-1], good[:len(good)-1]} {
		if r := c.Render("key", "happ", "paired", bad); !r.Rejected || r.Body != nil {
			t.Fatal("native fallback")
		}
	}
}

func TestXrayMixedProfilesDoNotInheritPanelPolicy(t *testing.T) {
	c := fixture()
	c.AllowMixed = map[string]bool{"xray": true}
	docs := []object{namedManual("🇳🇱NL_fwd_z_vx", 1), namedManual("🇷🇺RU_rev_a_vxcf", 2), namedManual("🇳🇱NL_exp_z_vx", 3), namedManual("🇷🇺RU_svc_a_vx", 4)}
	for _, doc := range docs {
		doc["dns"] = object{"servers": []string{"panel-dns.test"}}
		obj(doc["routing"])["domainMatcher"] = "panel-matcher"
	}
	r := c.Render("sub", "xray", "ungrouped", encode(t, docs))
	out := parsed(t, r, 4)
	if strings.Contains(string(r.Body), "panel-") || strings.Contains(string(r.Body), "_svc_") || strings.Contains(string(r.Body), "_exp_") {
		t.Fatal("unapproved panel settings")
	}
	for i, d := range out {
		last := arr(obj(d["routing"])["rules"])
		want := "proxy"
		if i%2 == 1 {
			want = "direct"
		}
		if obj(last[len(last)-1])["outboundTag"] != want {
			t.Fatal("direction", i)
		}
	}
	for _, bad := range [][]byte{nil, encode(t, docs[2:]), encode(t, pairs(c)), []byte("[]")} {
		if !c.Render("sub", "xray", "paired", bad).Rejected {
			t.Fatal("unclassified source permitted")
		}
	}
}
