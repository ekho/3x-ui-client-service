// Package security applies process-local subscription and support quotas.
// RemoteAddr must be set by the trusted proxy middleware. Never parse caller
// supplied forwarding headers here.
package security

import (
	"crypto/sha256"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Stats contains aggregate counters only. A hit includes requests that would
// have been refused in observation mode. Counters reset on process restart.
type Stats struct {
	Enforcing                                                        bool
	Requests, IPHits, GlobalHits, PanelHits, MissingBans, BanHits    uint64
	Chats, ChatIPHits, ChatGlobalHits, ChatAccountHits, CapacityHits uint64
}

const (
	maxEntries = 16384 // each table; refuse unknown sources at capacity
	day        = 24 * time.Hour
)

type digest [sha256.Size]byte

type Limiter struct {
	mu         sync.Mutex
	now        func() time.Time
	stats      Stats
	sweep      time.Time
	global     bucket
	panel      int
	ips        map[netip.Addr]*source
	known      map[digest]time.Time
	chatIPs    map[netip.Addr]window
	chats      map[digest]*dialog
	chatGlobal window
	chatActive int
	sending    map[digest]bool
}

func New(enforce bool) *Limiter {
	return &Limiter{
		sending: make(map[digest]bool), now: time.Now, stats: Stats{Enforcing: enforce},
		ips: make(map[netip.Addr]*source), known: make(map[digest]time.Time),
		chatIPs: make(map[netip.Addr]window), chats: make(map[digest]*dialog),
	}
}

func (l *Limiter) Snapshot() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

func addr(r *http.Request) netip.Addr {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, _ := netip.ParseAddr(host)
	// Unknown addresses share a bucket, never form attacker-selected keys.
	return a.Unmap().WithZone("")
}

type bucket struct {
	last   time.Time
	tokens float64
}

func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
	}
	b.tokens = min(burst, b.tokens+max(0, now.Sub(b.last).Seconds())*rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type source struct {
	lastMiss time.Time
	bucket
	misses            map[digest]time.Time
	banUntil, lastBan time.Time
}

func (l *Limiter) cleanup(now time.Time) {
	if now.Before(l.sweep) {
		return
	}
	l.sweep = now.Add(time.Minute)
	for k, s := range l.ips {
		if !s.lastBan.IsZero() && now.Sub(s.lastBan) < day {
			continue
		}
		if now.Sub(s.last) >= time.Minute && now.Sub(s.lastMiss) >= time.Hour {
			delete(l.ips, k)
		}
	}
	for k, t := range l.known {
		if !now.Before(t) {
			delete(l.known, k)
		}
	}
	for k, w := range l.chatIPs {
		if w.idle(now, time.Minute) {
			delete(l.chatIPs, k)
		}
	}
	for k, d := range l.chats {
		if d.history.idle(now, time.Minute) && d.messages.idle(now, day) {
			delete(l.chats, k)
		}
	}
}

// Confirm records that a digest may bypass only the per-IP enumeration ban.
// The gateway must still check live subscription rights on every request.
func (l *Limiter) Confirm(_ *http.Request, key string) {
	if key == "" {
		return
	}
	h := sha256.Sum256([]byte(key))
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.cleanup(now)
	if _, ok := l.known[h]; ok || len(l.known) < maxEntries {
		l.known[h] = now.Add(time.Hour)
	}
}

// Missing must only be called after a confirmed nonexistent subscription.
// A generic 404, device rejection or upstream outage isn't such a signal.
func (l *Limiter) Missing(r *http.Request, key string) {
	if key == "" {
		return
	}
	ip := addr(r)
	h := sha256.Sum256([]byte(key))
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.cleanup(now)
	delete(l.known, h)
	s := l.ips[ip]
	if s == nil {
		if len(l.ips) >= maxEntries {
			l.stats.CapacityHits++
			return
		}
		s = &source{}
		l.ips[ip] = s
	}
	if now.Before(s.banUntil) {
		return
	}
	if s.misses == nil {
		s.misses = make(map[digest]time.Time)
	}
	minute := 0
	for k, t := range s.misses {
		if now.Sub(t) >= time.Hour {
			delete(s.misses, k)
			continue
		}
		if k != h && now.Sub(t) < time.Minute {
			minute++
		}
	}
	_, seen := s.misses[h]
	if !seen && len(s.misses) >= 30 {
		// Preserve the rolling hour across a 15 minute ban, with bounded memory.
		var oldest digest
		var ts time.Time
		for k, t := range s.misses {
			if ts.IsZero() || t.Before(ts) {
				ts = t
				oldest = k
			}
		}
		delete(s.misses, oldest)
	}
	s.lastMiss = now
	s.misses[h] = now
	if minute+1 < 10 && (seen || len(s.misses) < 30) {
		return
	}
	duration := 15 * time.Minute
	if !s.lastBan.IsZero() && now.Sub(s.lastBan) < day {
		duration = time.Hour
	}
	s.lastBan = now
	s.banUntil = now.Add(duration)
	l.stats.MissingBans++
}

func (l *Limiter) gateway(r *http.Request, key string) (int, int) {
	ip := addr(r)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.cleanup(now)
	l.stats.Requests++
	s := l.ips[ip]
	if s == nil {
		if len(l.ips) >= maxEntries {
			l.stats.CapacityHits++
			return 503, 30
		}
		s = &source{}
		l.ips[ip] = s
	}
	if now.Before(s.banUntil) && !now.Before(l.known[sha256.Sum256([]byte(key))]) {
		l.stats.BanHits++
		return 429, seconds(s.banUntil.Sub(now))
	}
	if !s.take(now, 10, 30) {
		l.stats.IPHits++
		return 429, 10
	}
	if !l.global.take(now, 100, 200) {
		l.stats.GlobalHits++
		return 503, 30
	}
	return 0, 0
}

func (l *Limiter) Middleware(next http.Handler) http.Handler { return l.Subscription(nil, next) }

func (l *Limiter) Subscription(keyFunc func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := ""
		if keyFunc != nil {
			key = keyFunc(r)
		}
		if code, retry := l.gateway(r, key); code != 0 && l.stats.Enforcing {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, http.StatusText(code), code)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func seconds(d time.Duration) int { return max(1, int((d+time.Second-1)/time.Second)) }
