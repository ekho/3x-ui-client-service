package security

import (
	"crypto/sha256"
	"net/http"
	"sync"
	"time"
)

// Each window is bounded by the largest associated approved quota.
type window []time.Time

func (w window) idle(now time.Time, period time.Duration) bool {
	return len(w) == 0 || now.Sub(w[len(w)-1]) >= period
}
func (w *window) prune(now time.Time, period time.Duration) {
	for len(*w) > 0 && now.Sub((*w)[0]) >= period {
		*w = (*w)[1:]
	}
}
func (w window) retry(now time.Time, period time.Duration, limit int) time.Duration {
	if len(w) < limit {
		return 0
	}
	return max(0, period-now.Sub(w[len(w)-limit]))
}

type dialog struct {
	messages, history window
}

func (d *dialog) retry(now time.Time, guest, send bool) time.Duration {
	minute, hour, daily := 10, 60, 200
	if guest {
		minute, hour, daily = 5, 20, 50
	}
	if !send {
		d.history.prune(now, time.Minute)
		return d.history.retry(now, time.Minute, minute)
	}
	d.messages.prune(now, day)
	wait := max(d.messages.retry(now, time.Minute, minute), d.messages.retry(now, time.Hour, hour), d.messages.retry(now, day, daily))
	return wait
}

// Chat takes an account ID verified by the gateway (empty for guests).
// Pass send=false for history loads. Always defer done on status 0.
func (l *Limiter) Chat(r *http.Request, account string, send bool) (done func(), status, retrySeconds int) {
	return l.ChatDialog(r, account, "", send)
}

// ChatDialog limits guests by IP, but holds a send lock for the verified
// dialog only. Subscriber requests share a lock across the entire account.
func (l *Limiter) ChatDialog(r *http.Request, account, dialogID string, send bool) (done func(), status, retrySeconds int) {
	ip := addr(r)
	guest := account == ""
	var id digest
	if guest {
		id = sha256.Sum256([]byte("guest:" + ip.String()))
	} else {
		id = sha256.Sum256([]byte("account:" + account))
	}
	lockID := id
	if guest && dialogID != "" {
		lockID = sha256.Sum256([]byte("conversation:" + dialogID))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.cleanup(now)
	l.stats.Chats++
	deny := func(code, sec int) (func(), int, int) {
		if l.stats.Enforcing {
			return nil, code, sec
		}
		return func() {}, 0, 0
	}
	requests, found := l.chatIPs[ip]
	if !found && len(l.chatIPs) >= maxEntries {
		l.stats.CapacityHits++
		return deny(503, 30)
	}
	requests.prune(now, time.Minute)
	if wait := requests.retry(now, time.Minute, 60); wait > 0 {
		l.stats.ChatIPHits++
		return deny(429, seconds(wait))
	}
	l.chatIPs[ip] = append(requests, now)
	d := l.chats[id]
	if d == nil {
		if len(l.chats) >= maxEntries {
			l.stats.CapacityHits++
			return deny(503, 30)
		}
		d = &dialog{}
		l.chats[id] = d
	}
	if wait := d.retry(now, guest, send); wait > 0 {
		l.stats.ChatAccountHits++
		return deny(429, seconds(wait))
	}
	if send && l.sending[lockID] {
		l.stats.ChatAccountHits++
		return deny(429, 1)
	}
	l.chatGlobal.prune(now, time.Second)
	if l.chatActive >= 20 || l.chatGlobal.retry(now, time.Second, 10) > 0 {
		l.stats.ChatGlobalHits++
		return deny(503, 30)
	}
	l.chatGlobal = append(l.chatGlobal, now)
	l.chatActive++
	if send {
		d.messages = append(d.messages, now)
		l.sending[lockID] = true
	} else {
		d.history = append(d.history, now)
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.chatActive--
		if send {
			delete(l.sending, lockID)
		}
	}), 0, 0
}
