package profiles

import (
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/geodata"
)

func TestCheckWithoutGeodata(t *testing.T) {
	cfg := Config{SafeSites: []string{"domain:service.ru"}, Rules: Rules{Fwd: Exceptions{ForceProxy: []string{"full:override.ru"}}, ForeignDomains: []string{"domain:outside.ru"}, Block: []string{"domain:deny.test"}}}
	for _, tc := range []struct{ name, fwd, rev, source, dns string }{
		{"shop.ru", "direct", "proxy", "zones", "ru"},
		{"service.ru", "direct", "direct", "safeSites", "ru"},
		{"sub.outside.ru", "proxy", "direct", "foreignDomains", "foreign"},
		{"override.ru", "proxy", "proxy", "fwd.forceProxy", "foreign"},
		{"sub.override.ru", "direct", "proxy", "zones", "ru"},
		{"deny.test", "block", "block", "block", "none"},
		{"printer.lan", "direct", "direct", "local", "local"},
		{"10.0.0.7", "direct", "direct", "local", "none"},
		{"::1", "block", "block", "ipv6", "none"},
		{"unknown.test", "UNKNOWN", "UNKNOWN", "geosite", "UNKNOWN"},
	} {
		item, ok := CheckTarget(tc.name)
		if !ok {
			t.Fatal(tc.name)
		}
		b := &geodata.Bundle{}
		fwd, rev := item.Explain(cfg.RoutePolicy("fwd"), false, b, nil), item.Explain(cfg.RoutePolicy("rev"), true, b, nil)
		if fwd.Route != tc.fwd || rev.Route != tc.rev || fwd.Source != tc.source || fwd.DNS != tc.dns {
			t.Error(tc.name, fwd, rev)
		}
	}
	for _, raw := range []string{"", "https://site.test", "1.2.3.4/32", "domain:site.test", "invalid host", "999.1.2.3", "a.test:80", "::1%lo0"} {
		if _, ok := CheckTarget(raw); ok {
			t.Error("accepted", raw)
		}
	}
}
