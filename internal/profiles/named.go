package profiles

import (
	"encoding/json"
	"regexp"
	"strings"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

var purposeMarker = regexp.MustCompile(`(?i)_(fwd|rev|exp|svc)_`)
var inboundName = regexp.MustCompile(`^([🇦-🇿]{2})([A-Z]{2})_(fwd|rev|exp)_([a-z0-9]+(?:-[a-z0-9]+)*)_([a-z][a-z0-9]*)(?:_([2-9]|[1-9][0-9]+))?$`)
var countries = display.Regions(language.Russian)

type country struct {
	title, purpose string
}

func parseName(name string) (country, string) {
	m := inboundName.FindStringSubmatch(name)
	if m == nil {
		return country{}, ""
	}
	code := m[2]
	flag := string([]rune{'🇦' + rune(code[0]-'A'), '🇦' + rune(code[1]-'A')})
	region, err := language.ParseRegion(code)
	if flag != m[1] || err != nil || !region.IsCountry() || region.String() != code {
		return country{}, ""
	}
	label := countries.Name(region)
	if label == "" {
		return country{}, ""
	}
	return country{flag + " " + label, m[3]}, m[5]
}

// A name describes the intended route, never the right to create a new outbound.
func compatible(out object, kind string) bool {
	s := obj(out["settings"])
	if out["tag"] != "proxy" || str(s["address"]) == "" || port(s) == 0 {
		return false
	}
	switch kind {
	case "vx", "vxcf":
		return out["protocol"] == "vless" && str(s["id"]) != "" && obj(out["streamSettings"])["network"] == "xhttp"
	case "hy2":
		return out["protocol"] == "hysteria" || out["protocol"] == "hysteria2"
	}
	return false
}

func configureProbes(docs []object, platform string) {
	if platform != "iphone" {
		return
	}
	for _, d := range docs {
		if o := obj(d["observatory"]); o != nil {
			o["probeInterval"] = "120s"
			o["enableConcurrency"] = false
		}
	}
}

// Keep the panel's order across both countries and members. Invalid or
// conflicting manual entries must not disable unrelated countries.
func (c Config) named(docs []object, agent, view, platform string) (Result, bool) {
	if !hasNames(docs) {
		return Result{}, false
	}
	type item struct {
		doc        object
		name, kind string
		key        country
	}
	var entries []item
	counts := map[string]int{}
	seen := map[string]bool{}
	hasForward, hasReverse := false, false
	for _, d := range docs {
		name, _, _ := strings.Cut(str(d["remarks"]), "|")
		name = strings.TrimSpace(name)
		key, kind := parseName(name)
		// Once names are active, only an unambiguous purpose can authorize
		// the choice of routing policy. This also excludes service inbounds.
		if key.purpose == "" || !manualDoc(d, agent) || str(proxy(d)["protocol"]) == "" || obj(proxy(d)["settings"]) == nil {
			continue
		}
		raw, _ := json.Marshal(d)
		if seen[string(raw)] {
			continue
		}
		seen[string(raw)] = true
		counts[name]++
		entries = append(entries, item{d, name, kind, key})
	}
	buckets := map[country][]int{}
	var order []country
	for i, e := range entries {
		if view != "compact" && view != "diagnostic" || e.key.purpose != "fwd" && e.key.purpose != "rev" || counts[e.name] > 1 || !compatible(proxy(e.doc), e.kind) {
			continue
		}
		if len(buckets[e.key]) == 0 {
			order = append(order, e.key)
		}
		buckets[e.key] = append(buckets[e.key], i)
	}
	var generated []object
	used := map[int]bool{}
	for _, key := range order {
		ids := buckets[key]
		template := entries[ids[0]].doc
		var members []object
		for _, i := range ids {
			d := entries[i].doc
			if !sameTemplate(template, d) {
				break
			}
			members = append(members, proxy(d))
		}
		if len(members) != len(ids) {
			continue
		}
		probe := c.ProbeURL
		if key.purpose == "rev" {
			probe = c.ReverseProbeURL
		}
		doc := build(template, members, key.title, probe, len(generated)+1)
		if doc == nil || !c.applyRules(doc, key.purpose, len(ids) > 1) {
			continue
		}
		generated = append(generated, doc)
		for _, i := range ids {
			used[i] = true
		}
	}
	configureProbes(generated, platform)
	for i, e := range entries {
		if view != "compact" || !used[i] {
			if (e.key.purpose == "fwd" || e.key.purpose == "rev") && !c.applyRules(e.doc, e.key.purpose, false) {
				continue
			}
			generated = append(generated, e.doc)
		}
		hasForward = hasForward || e.key.purpose == "fwd"
		hasReverse = hasReverse || e.key.purpose == "rev"
	}
	if len(generated) == 0 || hasForward && hasReverse && !c.AllowMixed[agent] {
		return Result{Rejected: true}, true
	}
	raw, err := json.Marshal(generated)
	if err != nil {
		return Result{Rejected: true}, true
	}
	return Result{Body: raw, Transformed: true, Reverse: hasReverse && !hasForward}, true
}

func hasNames(docs []object) bool {
	for _, d := range docs {
		name, _, _ := strings.Cut(str(d["remarks"]), "|")
		if purposeMarker.MatchString(name) {
			return true
		}
	}
	return false
}
