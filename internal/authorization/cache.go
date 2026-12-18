package authorization

import (
	"container/list"
	"sync"
	"time"
)

// decisionCache is a bounded LRU of decisions (AUTHZ §13). An entry is valid
// only while both the authorization and policy generations it was computed
// under are still current, and never past the earliest expiry of the grant
// chain that authorized it. Sensitive and protected permissions are never
// cached (the engine does not call put for them).
type decisionCache struct {
	mu  sync.Mutex
	max int
	ll  *list.List
	m   map[string]*list.Element
}

type cacheEntry struct {
	key              string
	authzGen, polGen int64
	validUntil       time.Time
	decision         Decision
}

func newCache(max int) *decisionCache {
	return &decisionCache{max: max, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *decisionCache) get(key string, authzGen, polGen int64, now time.Time) (Decision, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[key]
	if !ok {
		return Decision{}, false
	}
	e := el.Value.(*cacheEntry)
	if e.authzGen != authzGen || e.polGen != polGen || (!e.validUntil.IsZero() && !now.Before(e.validUntil)) {
		c.ll.Remove(el)
		delete(c.m, key)
		return Decision{}, false
	}
	c.ll.MoveToFront(el)
	return e.decision, true
}

func (c *decisionCache) put(key string, authzGen, polGen int64, d Decision) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.m[key]; ok {
		c.ll.Remove(el)
		delete(c.m, key)
	}
	c.m[key] = c.ll.PushFront(&cacheEntry{key: key, authzGen: authzGen, polGen: polGen, validUntil: d.validUntil, decision: d})
	for c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*cacheEntry).key)
	}
}

// Purge drops every cached decision.
func (c *decisionCache) purge() {
	c.mu.Lock()
	c.ll.Init()
	c.m = map[string]*list.Element{}
	c.mu.Unlock()
}
