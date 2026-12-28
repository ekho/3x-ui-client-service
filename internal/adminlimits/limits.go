package adminlimits

import (
	"crypto/sha256"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Stats contains only fixed category names and aggregate counts, never request data.
type Stats struct {
	Enforcing     bool              `json:"enforcing"`
	Requests      uint64            `json:"requests"`
	GlobalHits    uint64            `json:"globalHits"`
	InvalidTokens uint64            `json:"invalidTokens"`
	IPHits        uint64            `json:"ipHits"`
	Bans          uint64            `json:"bans"`
	CategoryHits  map[string]uint64 `json:"categoryHits"`
}

type source struct {
	start, bannedUntil time.Time
	attempts           int
}
type window []time.Time

// take is a rolling window. Keep only the newest limit samples even in observation mode.
func (w *window) take(now time.Time, interval time.Duration, limit int, enforce bool) int {
	events := *w
	cutoff := now.Add(-interval)
	for len(events) > 0 && !events[0].After(cutoff) {
		events = events[1:]
	}
	wait := 0
	if len(events) >= limit {
		wait = seconds(events[0].Add(interval).Sub(now))
		if enforce {
			return wait
		}
		events = events[1:]
	}
	*w = append(events, now)
	return wait
}
func seconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

type quota struct{ minute, hour window }
type Limiter struct {
	mu         sync.Mutex
	config     Config
	now        func() time.Time
	stats      Stats
	active     int
	global     window
	sources    map[netip.Addr]*source
	categories map[string]*quota
	cooldown   map[[32]byte]time.Time
	sweep      time.Time
}

func New(c Config) *Limiter {
	return &Limiter{
		config: c, now: time.Now,
		stats:      Stats{Enforcing: c.Enforce, CategoryHits: make(map[string]uint64)},
		sources:    make(map[netip.Addr]*source),
		categories: make(map[string]*quota),
		cooldown:   make(map[[32]byte]time.Time),
	}
}

func (l *Limiter) Snapshot() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.stats
	s.CategoryHits = maps.Clone(s.CategoryHits)
	return s
}

// Enter must receive the trusted peer from the admin listener. Invalid tokens
// cannot spend the single shared quota for current and previous valid tokens.
func (l *Limiter) Enter(ip string, valid bool) (release func(), retrySeconds int) {
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	addr, _ := netip.ParseAddr(ip)
	addr = addr.Unmap().WithZone("")
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !now.Before(l.sweep) {
		l.sweep = now.Add(time.Minute)
		for key, v := range l.sources {
			if !v.bannedUntil.After(now) && !v.start.Add(time.Minute).After(now) {
				delete(l.sources, key)
			}
		}
		for key, until := range l.cooldown {
			if !until.After(now) {
				delete(l.cooldown, key)
			}
		}
	}
	l.stats.Requests++
	s := l.sources[addr]
	if !valid {
		l.stats.InvalidTokens++
	}
	if s != nil && s.bannedUntil.After(now) {
		l.stats.IPHits++
		return nil, seconds(s.bannedUntil.Sub(now))
	}
	if !valid {
		if s == nil {
			if len(l.sources) >= 16384 {
				l.stats.IPHits++
				return nil, seconds(l.sweep.Sub(now))
			}
			s = &source{start: now}
			l.sources[addr] = s
		}
		if !s.start.Add(time.Minute).After(now) {
			*s = source{start: now}
		}
		s.attempts++
		maxAttempts := l.config.get("invalidPerMinute")
		if s.attempts > maxAttempts {
			l.stats.IPHits++
			if s.attempts > maxAttempts+1 {
				l.stats.Bans++
				ban := l.config.get("banSeconds")
				s.bannedUntil = now.Add(time.Duration(ban) * time.Second)
				return nil, ban
			}
			return nil, seconds(s.start.Add(time.Minute).Sub(now))
		}
		return func() {}, 0
	}
	if l.active >= l.config.get("concurrent") {
		l.stats.GlobalHits++
		return nil, 1
	}
	if wait := l.global.take(now, time.Second, l.config.get("perSecond"), true); wait > 0 {
		l.stats.GlobalHits++
		return nil, wait
	}
	l.active++
	return func() { l.mu.Lock(); l.active--; l.mu.Unlock() }, 0
}

func category(route string) string {
	switch route {
	case "subscriptions/link":
		return "link"
	case "devices/rename", "devices/block", "devices/unblock", "devices/unlink":
		return "devices"
	case "routing/apply", "routing/rollback", "routing/add", "routing/update", "routing/remove", "routing/import", "accounts/block", "accounts/unblock", "accounts/sync", "cache/invalidate":
		return "accounts"
	case "subscriptions/rotate", "subscriptions/emergency":
		return "rotation"
	case "subscriptions/protect", "subscriptions/restore", "subscriptions/exclude":
		return "protection"
	case "issue", "revoke", "auth/issue", "auth/revoke", "auth/unlock", "passkeys/revoke", "passkeys/revoke-all", "sessions/revoke", "sessions/revoke-all":
		return "auth"
	case "operations/get", "operations/list", "subscriptions/status", "sync/status":
		return "status"
	case "metrics", "health", "routing/check", "routing/preview":
		return "diagnostics"
	case "sync/run":
		return "sync"
	default:
		return "read"
	}
}

// Allow runs after the idempotency lookup. A replay only pays the global quota.
// A protective block is always independent of the rotation cooldown.
func (l *Limiter) Allow(route, account string) int {
	name := category(strings.TrimPrefix(route, "/admin/v1/"))
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	enforce := l.config.Enforce
	if name == "rotation" {
		if until := l.cooldown[sha256.Sum256([]byte(account))]; until.After(now) {
			wait := seconds(until.Sub(now))
			l.stats.CategoryHits["rotationCooldown"]++
			if enforce {
				return wait
			}
		}
	}
	q := l.categories[name]
	if q == nil {
		q = &quota{}
		l.categories[name] = q
	}
	// Commit neither window if either quota refused this action.
	next := *q
	wait := max(next.minute.take(now, time.Minute, l.config.get(name+"PerMinute"), enforce), next.hour.take(now, time.Hour, l.config.get(name+"PerHour"), enforce))
	if wait > 0 {
		l.stats.CategoryHits[name]++
		if enforce {
			return wait
		}
	}
	*q = next
	return 0
}

// Completed starts the cooldown only after the actual rotation, never on 202.
func (l *Limiter) Completed(account string) {
	if account == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cooldown[sha256.Sum256([]byte(account))] = l.now().Add(time.Duration(l.config.get("rotationCooldownSeconds")) * time.Second)
}
