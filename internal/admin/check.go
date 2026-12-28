package admin

import (
	"github.com/ekho/3x-ui-client-service/internal/geodata"
	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

var routingGeo = geodata.Cache{Dir: "/etc/geodata"}

func (s Store) CheckRouting(q Request) Result {
	r := s.Routing
	if r == nil {
		return Error(403, "FEATURE_DISABLED")
	}
	targets := q.Targets
	if q.Target != "" && targets == nil {
		targets = []string{q.Target}
	} else if q.Target != "" || len(targets) == 0 || len(targets) > 100 {
		return Error(422, "INVALID_PARAMETERS")
	}
	items := make([]profiles.CheckItem, len(targets))
	for i, t := range targets {
		item, ok := profiles.CheckTarget(t)
		if !ok {
			return Error(422, "INVALID_PARAMETERS")
		}
		items[i] = item
	}
	// Published routing snapshots and comment maps are immutable. Never
	// block a policy update on disk reads for diagnostics.
	r.mu.RLock()
	cfg, rev, comments := r.Current(), r.revision, r.comments
	r.mu.RUnlock()
	if cfg == nil {
		return Unavailable()
	}
	fwd, revSteps := cfg.RoutePolicy("fwd"), cfg.RoutePolicy("rev")
	bundle, warnings := routingGeo.Load(profiles.GeoSelectors(fwd))
	for i, item := range items {
		items[i].Forward = item.Explain(fwd, false, bundle, comments)
		items[i].Reverse = item.Explain(revSteps, true, bundle, comments)
	}
	return Result{Data: map[string]any{"revision": rev, "geodataVersion": bundle.Version, "warnings": warnings, "items": items}}
}
