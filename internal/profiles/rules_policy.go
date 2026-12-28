package profiles

import "strings"

// RouteStep is an ordered, first-match decision. IP selectors, except the
// local address guard, apply only to connections without a domain name.
type RouteStep struct {
	Priority     int
	Source       string
	Target       string
	Destinations []string
}

var localDomains = []string{"domain:localhost", "domain:local", "domain:lan", "domain:home.arpa"}

// RoutePolicy supplies generation and offline diagnostics from the same
// immutable rule set. An empty destination set is only used for default.
func (c Config) RoutePolicy(purpose string) []RouteStep {
	r := c.Rules
	ex := r.Fwd
	ru, foreign := "direct", "proxy"
	switch purpose {
	case "fwd":
	case "rev":
		ex = r.Rev
		ru, foreign = foreign, ru
	default:
		return nil
	}
	var steps []RouteStep
	add := func(priority int, source, target string, dest []string) {
		if len(dest) > 0 || priority == 10 {
			steps = append(steps, RouteStep{priority, source, target, dest})
		}
	}
	add(2, "local", "direct", unique(nil, localDomains, []string{"geoip:private"}))
	add(2, "safeSites", "direct", c.SafeSites)
	add(2, "controlIPs", "direct", c.ControlIPs)
	add(3, "block", "block", r.Block)
	add(4, purpose+".forceDirect", "direct", ex.ForceDirect)
	add(4, purpose+".forceProxy", "proxy", ex.ForceProxy)
	add(5, "forceDirect", "direct", r.ForceDirect)
	add(5, "forceProxy", "proxy", r.ForceProxy)
	add(6, "foreignDomains", foreign, r.ForeignDomains)
	add(6, "foreignIps", foreign, r.ForeignIPs)
	add(6, "ruDomains", ru, r.RUDomains)
	add(6, "ruIps", ru, r.RUIPs)
	zones := []string{"domain:ru", "domain:su", "domain:xn--p1ai"}
	geo := []string{"geosite:category-ru"}
	var sites []string
	for _, item := range c.SplitSites {
		if strings.HasPrefix(item, "geosite:") {
			geo = append(geo, item)
		} else {
			sites = append(sites, item)
		}
	}
	add(6, "splitSites", ru, unique(unique(nil, zones, c.SafeSites, localDomains), sites))
	add(6, "directIPs", ru, unique([]string{"geoip:ru", "geoip:private"}, c.DirectIPs))
	add(7, "zones", ru, zones)
	add(8, "geosite", ru, unique(nil, geo))
	add(9, "geoip", ru, []string{"geoip:ru"})
	add(10, "default", foreign, nil)
	return steps
}
