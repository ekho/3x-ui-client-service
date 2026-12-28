package geodata

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func entry(code string, values ...[]byte) []byte {
	data := protowire.AppendString([]byte{10}, code)
	for _, v := range values {
		data = protowire.AppendBytes(append(data, 18), v)
	}
	return protowire.AppendBytes([]byte{10}, data)
}

func domain(t byte, s string) []byte { return protowire.AppendString([]byte{8, t, 18}, s) }

func install(t *testing.T, dir string, sites []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ips := entry("RU", []byte{10, 4, 91, 0, 0, 0, 16, 8})
	ips = append(ips, entry("PRIVATE", []byte{10, 4, 10, 0, 0, 0, 16, 8})...)
	hash := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	version := hash([]byte(hash(ips) + hash(sites)))
	manifest, _ := json.Marshal(map[string]string{"version": version, "geoip": hash(ips), "geosite": hash(sites)})
	for name, data := range map[string][]byte{"geoip.dat": ips, "geosite.dat": sites, "manifest.json": manifest} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return version
}

func TestVerifiedHotSwap(t *testing.T) {
	c := &Cache{Dir: t.TempDir()}
	selectors := []string{"geoip:ru", "geoip:private", "geosite:category-ru"}
	if b, w := c.Load(selectors); b.Version != "" || len(w) != 1 {
		t.Fatalf("unavailable %v %v", b, w)
	}
	current, previous := filepath.Join(c.Dir, "current"), filepath.Join(c.Dir, "previous")
	first := install(t, previous, entry("CATEGORY-RU", domain(2, "old.test")))
	if b, w := c.Load(selectors); b.Version != first || w[0] != "GEODATA_FALLBACK" {
		t.Fatalf("cold fallback %v %v", b, w)
	}
	sites := append(entry("IGNORED", domain(3, "ignore.me")), entry("CATEGORY-RU", domain(0, "keyword"), domain(1, "^re[0-9]+[.]test$"), domain(2, "domain.test"), domain(3, "full.test"))...)
	second := install(t, current, sites)
	b, w := c.Load(selectors)
	if b.Version != second || len(w) != 0 || len(b.categories) != 3 {
		t.Fatalf("replacement %v %v", b, w)
	}
	for name, want := range map[string]bool{"a.keyword.tld": true, "re1.test": true, "reA.test": false, "domain.test": true, "foo.domain.test": true, "notdomain.test": false, "full.test": true, "foo.full.test": false, "old.test": false} {
		if got, known := b.Match("geosite:category-ru", name, netip.Addr{}); !known || got != want {
			t.Errorf("%s matched %v known %v", name, got, known)
		}
	}
	if got, known := b.Match("geoip:ru", "", netip.MustParseAddr("91.2.3.4")); !known || !got {
		t.Fatal("RU not matched")
	}
	if again, _ := c.Load(selectors); again != b {
		t.Fatal("unnecessary reload")
	}
	install(t, current, entry("CATEGORY-RU", domain(2, "third.test")))
	if err := os.WriteFile(filepath.Join(current, "geosite.dat"), sites, 0600); err != nil {
		t.Fatal(err)
	}
	if old, w := c.Load(selectors); old != b || w[0] != "GEODATA_FALLBACK" {
		t.Fatalf("bad checksum accepted %v", w)
	}
	if old, w := (&Cache{Dir: c.Dir}).Load(selectors); old.Version != first || w[0] != "GEODATA_FALLBACK" {
		t.Fatal("invalid files used after cold start")
	}
}

func TestMalformedAndPartial(t *testing.T) {
	c := &Cache{Dir: t.TempDir()}
	dir := filepath.Join(c.Dir, "current")
	keys := []string{"geosite:category-ru", "geoip:ru"}
	for _, data := range [][]byte{{10, 255}, {10, 255, 255, 255, 255, 255, 1}, entry("CATEGORY-RU", domain(1, "[")), entry("CATEGORY-RU", domain(4, "unknown")), entry("CATEGORY-RU", []byte{18, 255})} {
		install(t, dir, data)
		if b, w := c.Load(keys); b.Version != "" || w[0] != "GEODATA_UNAVAILABLE" {
			t.Fatalf("malformed file accepted %v", data)
		}
	}
	install(t, dir, entry("OTHER", domain(2, "other.test")))
	b, w := c.Load(keys)
	if len(w) != 1 || w[0] != "GEODATA_INCOMPLETE" {
		t.Fatal(w)
	}
	if _, known := b.Match("geosite:category-ru", "example.test", netip.Addr{}); known {
		t.Fatal("missing category reported known")
	}
	if ok, known := b.Match("geoip:ru", "", netip.MustParseAddr("91.2.3.4")); !ok || !known {
		t.Fatal("healthy IP category lost")
	}
}
