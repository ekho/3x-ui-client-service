package profiles

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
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

type channel struct {
	node, kind string
	sequence   int
}

func parseName(name string) (country, channel) {
	m := inboundName.FindStringSubmatch(name)
	if m == nil {
		return country{}, channel{}
	}
	code := m[2]
	flag := string([]rune{'🇦' + rune(code[0]-'A'), '🇦' + rune(code[1]-'A')})
	region, err := language.ParseRegion(code)
	if flag != m[1] || err != nil || !region.IsCountry() || region.String() != code {
		return country{}, channel{}
	}
	label := countries.Name(region)
	if label == "" {
		return country{}, channel{}
	}
	sequence := 1
	if m[6] != "" {
		sequence, err = strconv.Atoi(m[6])
		if err != nil {
			return country{}, channel{}
		}
	}
	return country{flag + " " + label, m[3]}, channel{m[4], m[5], sequence}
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
			o["probeInterval"] = "2s"
			o["enableConcurrency"] = false
		}
	}
}

type entry struct {
	doc  object
	name string
	channel
	key country
}

func priority(list []string, name string) int {
	if i := slices.Index(list, name); i >= 0 {
		return i
	}
	return len(list)
}

// Select one member at a time so that a new transport and a different
// node are tried early. Sequence numbers are a separate, lower priority tier.
func (c Config) orderChannels(ids []int, entries []entry) {
	types := c.ChannelTypes
	if len(types) == 0 {
		types = []string{"vx", "vxcf", "hy2"}
	}
	kinds, nodes := map[string]int{}, map[string]int{}
	last := ""
	for i := range ids {
		best := i
		for j := i + 1; j < len(ids); j++ {
			a, b := entries[ids[j]], entries[ids[best]]
			different := 0
			if a.node != b.node {
				if a.node == last {
					different = 1
				} else if b.node == last {
					different = -1
				}
			}
			if cmp.Or(
				cmp.Compare(a.sequence, b.sequence),
				cmp.Compare(kinds[a.kind], kinds[b.kind]),
				different,
				cmp.Compare(priority(types, a.kind), priority(types, b.kind)),
				cmp.Compare(nodes[a.node], nodes[b.node]),
				cmp.Compare(priority(c.ChannelNodes, a.node), priority(c.ChannelNodes, b.node)),
				cmp.Compare(a.name, b.name),
			) < 0 {
				best = j
			}
		}
		ids[i], ids[best] = ids[best], ids[i]
		e := entries[ids[i]]
		kinds[e.kind]++
		nodes[e.node]++
		last = e.node
	}
}

func (c Config) named(docs []object, agent, view, platform string) (Result, bool) {
	mapped := len(c.DisplayNames) > 0
	if !mapped && !hasNames(docs) {
		return Result{}, false
	}
	if mapped && c.canonical == nil {
		var err error
		c.canonical, err = c.displayIndex()
		if err != nil {
			return Result{Rejected: true}, true
		}
	}
	entries, counts := c.namedEntries(docs, agent)
	hasForward, hasReverse := false, false
	buckets := map[country][]int{}
	var order []country
	for i, e := range entries {
		if view != "compact" && view != "diagnostic" || counts[e.name] > 1 || !compatible(proxy(e.doc), e.kind) {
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
		title := key.title
		if mapped {
			title += " ⚡"
		}
		if mapped || len(c.ChannelTypes)+len(c.ChannelNodes) > 0 {
			c.orderChannels(ids, entries)
		}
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
		doc := build(template, members, title, probe, len(generated)+1)
		if doc == nil || !c.applyRules(doc, agent, key.purpose, len(ids) > 1) {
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
			if !c.applyRules(e.doc, agent, e.key.purpose, false) {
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
	if mapped {
		SortDisplay(generated, func(d object) string { return str(d["remarks"]) })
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

func (c Config) namedEntries(docs []object, agent string) ([]entry, map[string]int) {
	var entries []entry
	counts := map[string]int{}
	seen := map[string]bool{}
	mapped := len(c.DisplayNames) > 0
	for _, d := range docs {
		name, _, _ := strings.Cut(str(d["remarks"]), "|")
		name = strings.TrimSpace(name)
		if mapped {
			name = c.canonical[c.DisplayNames[name]]
			if name == "" {
				continue
			}
			d["remarks"] = DisplayName(c.DisplayNames, str(d["remarks"]))
		}
		key, ch := parseName(name)
		// Once names are active, only an unambiguous purpose can authorize
		// the choice of routing policy. This also excludes service inbounds.
		if (key.purpose != "fwd" && key.purpose != "rev") || !manualDoc(d, agent) || str(proxy(d)["protocol"]) == "" || obj(proxy(d)["settings"]) == nil {
			continue
		}
		raw, _ := json.Marshal(d)
		if seen[string(raw)] {
			continue
		}
		seen[string(raw)] = true
		counts[name]++
		entries = append(entries, entry{d, name, ch, key})
	}
	return entries, counts
}
