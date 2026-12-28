// Package geodata loads local, read-only Loyalsoldier files for diagnostics.
package geodata

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
)

// Cache holds a single immutable bundle. Only diagnostics acquire this lock.
type Cache struct {
	Dir       string
	mu        sync.Mutex
	selectors []string
	last      *Bundle
}

type Bundle struct {
	Version    string
	incomplete bool
	categories map[string]*category
}

type category struct {
	suffix, exact map[string]bool
	keywords      []string
	patterns      []*regexp.Regexp
	ips           []netip.Prefix
}

func (b *Bundle) Match(selector, domain string, ip netip.Addr) (match, known bool) {
	c := b.categories[selector]
	if c == nil {
		return false, false
	}
	if ip.IsValid() {
		for _, p := range c.ips {
			if p.Contains(ip) {
				return true, true
			}
		}
		return false, true
	}
	if c.exact[domain] {
		return true, true
	}
	for name := domain; name != ""; {
		if c.suffix[name] {
			return true, true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	for _, part := range c.keywords {
		if strings.Contains(domain, part) {
			return true, true
		}
	}
	for _, pattern := range c.patterns {
		if pattern.MatchString(domain) {
			return true, true
		}
	}
	return false, true
}

// Load pins the directory while current is swapped. Reject bad replacements
// without interrupting an older, verified in-memory bundle.
func (c *Cache) Load(selectors []string) (*Bundle, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Equal(c.selectors, selectors) {
		c.last = nil
		c.selectors = slices.Clone(selectors)
	}
	current, err := c.read("current")
	if err == nil && !current.incomplete {
		c.last = current
		return current, []string{}
	}
	if c.last != nil && !c.last.incomplete {
		return c.last, []string{"GEODATA_FALLBACK"}
	}
	previous, _ := c.read("previous")
	if previous != nil && !previous.incomplete {
		c.last = previous
		return previous, []string{"GEODATA_FALLBACK"}
	}
	// A missing category only invalidates decisions that depend on it.
	if current == nil {
		current = previous
	}
	if current != nil {
		c.last = current
		return current, []string{"GEODATA_INCOMPLETE"}
	}
	return &Bundle{}, []string{"GEODATA_UNAVAILABLE"}
}

var errInvalid = errors.New("invalid geodata bundle")

func (c *Cache) read(dir string) (*Bundle, error) {
	root, err := os.OpenRoot(filepath.Join(c.Dir, dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open("manifest.json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	var m struct{ Version, GeoIP, GeoSite string }
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &m) != nil || len(m.GeoIP) != 64 || len(m.GeoSite) != 64 || m.Version != fmt.Sprintf("%x", sha256.Sum256([]byte(m.GeoIP+m.GeoSite))) {
		return nil, errInvalid
	}
	if c.last != nil && m.Version == c.last.Version {
		return c.last, nil
	}
	b := &Bundle{Version: m.Version, categories: map[string]*category{}}
	for _, selector := range c.selectors {
		b.categories[selector] = nil
	}
	for kind, sum := range map[string]string{"geoip": m.GeoIP, "geosite": m.GeoSite} {
		if err := b.readFile(root, kind, sum); err != nil {
			return nil, err
		}
	}
	for _, cat := range b.categories {
		if cat == nil {
			b.incomplete = true
		}
	}
	return b, nil
}

// GeoIPList and GeoSiteList are repeated length-delimited entries. Their
// first field is the country/category code. Hash even the skipped entries.
func (b *Bundle) readFile(root *os.Root, kind, sum string) error {
	f, err := root.Open(kind + ".dat")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() == 0 || stat.Size() > 128<<20 {
		return errInvalid
	}
	hash := sha256.New()
	r := bufio.NewReader(io.TeeReader(f, hash))
	// The gateway has a 42 MiB Go heap budget. Reject an unexpected
	// expansion of the selected categories before allocating their payloads.
	var selected uint64
	for {
		tag, err := r.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil || tag != 10 {
			return errInvalid
		}
		size, err := binary.ReadUvarint(r)
		if err != nil || size < 3 || size > uint64(stat.Size()) {
			return errInvalid
		}
		head, err := r.Peek(int(min(size, 256)))
		if err != nil || head[0] != 10 {
			return errInvalid
		}
		code, n := protowire.ConsumeString(head[1:])
		if n < 1 || code == "" {
			return errInvalid
		}
		key := kind + ":" + strings.ToLower(code)
		if _, ok := b.categories[key]; !ok {
			if _, err = r.Discard(int(size)); err != nil {
				return err
			}
			continue
		}
		selected += size
		if b.categories[key] != nil || selected > 2<<20 {
			return errInvalid
		}
		if _, err = r.Discard(n + 1); err != nil {
			return err
		}
		payload := make([]byte, int(size)-n-1)
		if _, err = io.ReadFull(r, payload); err != nil {
			return err
		}
		cat := &category{exact: map[string]bool{}, suffix: map[string]bool{}}
		if !cat.parse(payload, kind == "geoip") {
			return errInvalid
		}
		b.categories[key] = cat
	}
	if hex.EncodeToString(hash.Sum(nil)) != sum {
		return errInvalid
	}
	return nil
}

// Domain has enum type=1, string value=2. CIDR has bytes ip=1,
// uint32 prefix=2. Unused domain attributes are skipped.
func (c *category) parse(b []byte, ip bool) bool {
	for len(b) > 0 {
		if b[0] != 18 {
			return false
		}
		entry, n := protowire.ConsumeBytes(b[1:])
		if n < 0 {
			return false
		}
		b = b[n+1:]
		var number uint64
		var value []byte
		for len(entry) > 0 {
			tag := entry[0]
			switch {
			case ip && tag == 10 || !ip && tag == 18:
				value, n = protowire.ConsumeBytes(entry[1:])
			case ip && tag == 16 || !ip && tag == 8:
				number, n = protowire.ConsumeVarint(entry[1:])
			case !ip && tag == 26:
				_, n = protowire.ConsumeBytes(entry[1:])
			default:
				return false
			}
			if n < 0 {
				return false
			}
			entry = entry[n+1:]
		}
		if len(value) == 0 || len(value) > 1024 {
			return false
		}
		if ip {
			addr, ok := netip.AddrFromSlice(value)
			if !ok || number > uint64(addr.BitLen()) {
				return false
			}
			if addr.Is4() {
				c.ips = append(c.ips, netip.PrefixFrom(addr, int(number)))
			}
			continue
		}
		switch number {
		case 0:
			c.keywords = append(c.keywords, strings.ToLower(string(value)))
		case 1:
			if len(c.patterns) >= 128 {
				return false
			}
			pattern, err := regexp.Compile(string(value))
			if err != nil {
				return false
			}
			c.patterns = append(c.patterns, pattern)
		case 2:
			c.suffix[strings.ToLower(string(value))] = true
		case 3:
			c.exact[strings.ToLower(string(value))] = true
		default:
			return false
		}
	}
	return len(c.exact)+len(c.suffix)+len(c.keywords)+len(c.patterns)+len(c.ips) > 0
}
