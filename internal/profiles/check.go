package profiles

import (
	"net/netip"
	"strings"

	"github.com/ekho/3x-ui-client-service/internal/geodata"
)

type Decision struct {
	Classification string `json:"classification"`
	MatchedRule    string `json:"matchedRule"`
	Source         string `json:"source"`
	Priority       int    `json:"priority"`
	Route          string `json:"route"`
	DNS            string `json:"dns"`
	Comment        string `json:"comment,omitempty"`
}

type CheckItem struct {
	Target  string   `json:"target"`
	Type    string   `json:"type"`
	Forward Decision `json:"forward"`
	Reverse Decision `json:"reverse"`
}

// CheckTarget accepts only a bare host or address. In particular it never
// resolves a host, or classifies it from any observed address.
func CheckTarget(raw string) (CheckItem, bool) {
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" {
		return CheckItem{Target: ip.String(), Type: "ip"}, true
	}
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	return CheckItem{Target: name, Type: "domain"}, hostname(name)
}

func GeoSelectors(steps []RouteStep) []string {
	var tags []string
	for _, s := range steps {
		for _, v := range s.Destinations {
			if strings.HasPrefix(v, "geoip:") || strings.HasPrefix(v, "geosite:") {
				tags = append(tags, v)
			}
		}
	}
	return unique(nil, tags)
}

func (item CheckItem) Explain(steps []RouteStep, reverse bool, bundle *geodata.Bundle, comments map[string]string) Decision {
	ip, _ := netip.ParseAddr(item.Target)
	if ip.Is6() {
		return Decision{Classification: "ipv6", MatchedRule: "::/0", Source: "ipv6", Priority: 1, Route: "block", DNS: "none"}
	}
	for _, step := range steps {
		missing := ""
		matched := ""
		for _, v := range step.Destinations {
			if domainSelector(v) == ip.IsValid() {
				continue
			}
			var ok bool
			switch kind, value, _ := strings.Cut(v, ":"); kind {
			case "domain":
				ok = item.Target == value || strings.HasSuffix(item.Target, "."+value)
			case "full":
				ok = item.Target == value
			case "geoip", "geosite":
				var known bool
				ok, known = bundle.Match(v, item.Target, ip)
				if !known {
					// Link-local, private and loopback addresses are local even when
					// the broader private category is missing.
					if v == "geoip:private" && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
						ok = true
					} else {
						missing = v
					}
				}
			default:
				if p, err := netip.ParsePrefix(v); err == nil {
					ok = p.Contains(ip)
				} else {
					ok = v == item.Target
				}
			}
			if ok {
				matched = v
				break
			}
		}
		if matched == "" && missing != "" {
			d := Decision{Classification: "UNKNOWN", MatchedRule: missing, Source: step.Source, Priority: step.Priority, Route: "UNKNOWN", DNS: "UNKNOWN"}
			if ip.IsValid() {
				d.DNS = "none"
			}
			return d
		}
		if matched == "" && step.Source != "default" {
			continue
		}
		d := Decision{MatchedRule: matched, Source: step.Source, Priority: step.Priority, Route: step.Target, DNS: "none", Comment: comments[step.Source+":"+matched]}
		if !ip.IsValid() && step.Target != "block" {
			d.DNS = "foreign"
			if (step.Target == "proxy") == reverse {
				d.DNS = "ru"
			}
		}
		switch step.Source {
		case "local":
			d.Classification = "local"
			if !ip.IsValid() {
				d.DNS = "local"
			}
		case "safeSites", "controlIPs":
			d.Classification = "infrastructure"
		case "foreignDomains", "foreignIps":
			d.Classification = "foreign"
		case "zones", "geosite", "geoip", "ruDomains", "ruIps", "splitSites", "directIPs":
			d.Classification = "ru"
		case "default":
			d.Classification = "unclassified"
		case "block":
			d.Classification = "blocked"
		default:
			d.Classification = "forced"
		}
		return d
	}
	return Decision{Classification: "UNKNOWN", Route: "UNKNOWN", DNS: "UNKNOWN"}
}
