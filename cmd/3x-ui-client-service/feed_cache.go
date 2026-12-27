package main

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
	"github.com/ekho/3x-ui-client-service/internal/xui"
)

const (
	feedTTL      = 15 * time.Second
	feedCapacity = 10000
)

// No panel credentials, personal links, HWIDs or rendered feeds are retained.
type feedCard struct {
	id, expiry int64
	group      string
	enabled    bool
}

func cardOf(c model.Client) feedCard {
	return feedCard{c.ID, c.Expiry, c.Group, c.Enabled}
}

func feedDigest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

type feedEntry struct {
	ready    chan struct{}
	card     feedCard
	until    time.Time
	err      error
	node     *list.Element
	timer    *time.Timer
	snapshot *feedCard
}

type feedCache struct {
	mu      sync.Mutex
	entries map[string]*feedEntry
	order   list.List
}

func (c *feedCache) remove(key string) {
	if e := c.entries[key]; e != nil {
		if e.node != nil {
			c.order.Remove(e.node)
			e.timer.Stop()
		}
		delete(c.entries, key)
	}
}

func (c *feedCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.entries {
		c.remove(k)
	}
}

func (c *feedCache) invalidate(hash string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.remove(hash)
}

// A completed panel scan may evict but never authorize or extend a record.
func (c *feedCache) reconcile(clients []model.Client) {
	current := make(map[string]feedCard, len(clients))
	for _, cl := range clients {
		current[feedDigest(cl.SubID)] = cardOf(cl)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		card, ok := current[k]
		if ok && e.node == nil {
			// Let an overlapping lookup complete only if the two reads agree.
			e.snapshot = &card
		} else if !ok || card != e.card {
			c.remove(k)
		}
	}
}

func (c *feedCache) lookup(ctx context.Context, key string, resolve func(context.Context, string) (model.Client, error)) (feedCard, error) {
	hash := feedDigest(key)
	c.mu.Lock()
	if e := c.entries[hash]; e != nil {
		if e.node == nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return feedCard{}, ctx.Err()
			case <-e.ready:
			}
			if e.err != nil {
				return feedCard{}, e.err
			}
			c.mu.Lock()
			if c.entries[hash] != e {
				c.mu.Unlock()
				return feedCard{}, xui.ErrUnavailable
			}
		}
		if time.Now().Before(e.until) {
			c.mu.Unlock()
			return e.card, nil
		}
		c.remove(hash)
	}
	if len(c.entries) >= feedCapacity {
		oldest := c.order.Front()
		if oldest == nil {
			c.mu.Unlock()
			return feedCard{}, xui.ErrUnavailable
		}
		c.remove(oldest.Value.(string))
	}
	e := &feedEntry{ready: make(chan struct{})}
	c.entries[hash] = e
	c.mu.Unlock()

	cl, err := resolve(ctx, key)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(e.ready)
	// Invalidated reads must never repopulate the cache or displace a newer read.
	if c.entries[hash] != e {
		e.err = xui.ErrUnavailable
		return feedCard{}, e.err
	}
	if err == nil && e.snapshot != nil && *e.snapshot != cardOf(cl) {
		err = xui.ErrUnavailable
	}
	e.snapshot = nil
	if err == nil && (cl.SubID != key || !cl.Enabled || (cl.Expiry > 0 && cl.Expiry <= now.UnixMilli())) {
		err = xui.ErrMissing
	}
	if err != nil {
		c.remove(hash)
		e.err = err
		return feedCard{}, err
	}
	e.card = cardOf(cl)
	e.until = now.Add(feedTTL)
	if cl.Expiry > 0 && cl.Expiry <= e.until.UnixMilli() {
		e.until = time.UnixMilli(cl.Expiry)
	}
	e.node = c.order.PushBack(hash)
	e.timer = time.AfterFunc(time.Until(e.until), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.entries[hash] == e {
			c.remove(hash)
		}
	})
	return e.card, nil
}

func (a *app) resolveFeed(ctx context.Context, key string) (model.Client, error) {
	if a.feeds == nil {
		return a.resolvePublic(ctx, key)
	}
	card, err := a.feeds.lookup(ctx, key, a.panel.Resolve)
	if err != nil {
		return model.Client{}, err
	}
	if a.restricted(ctx, card.id) {
		a.feeds.invalidate(feedDigest(key))
		return model.Client{}, xui.ErrMissing
	}
	return model.Client{ID: card.id, Group: card.group, Enabled: card.enabled, Expiry: card.expiry}, nil
}
