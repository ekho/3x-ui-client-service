package profiles

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestMappedChannels(t *testing.T) {
	c := fixture()
	c.DisplayNames = map[string]string{}
	c.ChannelNodes = []string{"z", "a"}
	c.HappView, c.IncyView = "diagnostic", "diagnostic"
	members := []string{"z_vx", "a_vxcf", "z_hy2", "a_vx", "z_vxcf", "a_hy2", "z_vx_2", "a_vx_2"}
	var docs []object
	for i, m := range members {
		name := "🇳🇱NL_fwd_" + m
		old := "old-" + m
		label := fmt.Sprintf("🇳🇱 Нидерланды %d", (8-i)*2)
		c.DisplayNames[name], c.DisplayNames[old] = label, label
		docs = append(docs, namedManual(name, i))
	}
	c, err := c.WithRules(Rules{})
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"happ", "incy"} {
		for _, n := range []int{0, 3, len(docs)} {
			for i, m := range members {
				key := "🇳🇱NL_fwd_" + m
				if i < n {
					key = "old-" + m
				}
				docs[i]["remarks"] = key + "|private@example.org"
			}
			for i := range docs {
				permutation := append(slices.Clone(docs[i:]), docs[:i]...)
				out := parsed(t, c.Render("key", app, "paired", encode(t, permutation)), 9)
				if out[0]["remarks"] != "🇳🇱 Нидерланды ⚡" {
					t.Fatal(out[0]["remarks"])
				}
				for j, member := range arr(out[0]["outbounds"])[:8] {
					if obj(obj(member)["settings"])["port"] != float64(4400+j) || obj(member)["tag"] != fmt.Sprintf("bal-1-%d", j+1) {
						t.Fatalf("%s permutation %d slot %d", app, i, j)
					}
					if out[j+1]["remarks"] != fmt.Sprintf("🇳🇱 Нидерланды %d", 2*(j+1)) {
						t.Fatal(out[j+1]["remarks"])
					}
				}
			}
		}
	}
	c.ChannelTypes = []string{"hy2", "vxcf", "vx"}
	c.ChannelNodes = []string{"a", "z"}
	c.HappView = "compact"
	partial := []object{docs[5], docs[7], docs[3], docs[2]}
	out := parsed(t, c.Render("key", "happ", "paired", encode(t, partial)), 1)[0]
	if obj(proxy(out)["settings"])["port"] != float64(4405) || obj(obj(arr(out["outbounds"])[3])["settings"])["port"] != float64(4407) {
		t.Fatal("overridden priorities or variants")
	}
}

func TestDisplayLabels(t *testing.T) {
	const label = "🇫🇷 Франция 10"
	names := map[string]string{"old": label}
	for _, suffix := range []string{"", "|📊9.31GB|⏳20D", "|📊∞", "|⏳∞"} {
		if DisplayName(names, "old"+suffix) != label+suffix {
			t.Fatal(suffix)
		}
	}
	for _, suffix := range []string{"|📊1GB|⏳2D|email", "|📊1GB\n", "|client@example.org"} {
		if DisplayName(names, "old"+suffix) != label {
			t.Fatal(suffix)
		}
	}
	if DisplayName(names, "other|usage") != "other|usage" {
		t.Fatal("changed unknown name")
	}
	names["🇫🇷FR_fwd_node_vx"] = label
	names["🇫🇷FR_exp_node_awg"] = "🇫🇷 Франция 🧪 2"
	names["🇨🇭CH_fwd_node_vx"] = "🇨🇭 Швейцария 1"
	names["🇫🇷FR_fwd_node_vx_2"] = "🇫🇷 Франция 3"
	docs := []object{namedManual("🇫🇷FR_exp_node_awg", 1), namedManual("old", 2), namedManual("🇨🇭CH_fwd_node_vx", 3), namedManual("🇫🇷FR_fwd_node_vx_2", 4), namedManual("XX_svc_node_vx", 5)}
	c := fixture()
	c.DisplayNames = names
	c.HappView = "diagnostic"
	got := parsed(t, c.Render("key", "happ", "paired", encode(t, docs)), 6)
	for i, want := range []string{"🇫🇷 Франция ⚡", "🇨🇭 Швейцария ⚡", "🇫🇷 Франция 3", label, "🇨🇭 Швейцария 1", "🇫🇷 Франция 🧪 2"} {
		if got[i]["remarks"] != want {
			t.Fatalf("entry %d got %v want %s", i, got[i]["remarks"], want)
		}
	}
	if !c.Render("key", "happ", "paired", encode(t, docs[4:])).Rejected {
		t.Fatal("unmapped service")
	}
	for _, name := range []string{"🇫🇷FR_fwd_other_vx", "XX_svc_node_vx", "🇨🇭CH_fwd_other_vx"} {
		names[name] = label
		if _, err := c.WithRules(Rules{}); err == nil || strings.Contains(err.Error(), name) {
			t.Fatal("unsafe name", name)
		}
		delete(names, name)
	}
}
