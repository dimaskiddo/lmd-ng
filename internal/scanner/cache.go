package scanner

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"
)

// FileKey identifies one version of a file. ctime is part of it because, unlike
// mtime, a process cannot set it back to hide a change.
type FileKey struct {
	Dev, Ino         uint64
	Size             int64
	MtimeNs, CtimeNs int64
}

// CacheSettle is how long a file must have been unchanged for a clean verdict
// to be remembered. Timestamps tick coarsely, so a rewrite right after the key
// was taken can leave the key as it was, and the cached verdict would then
// vouch for content nobody scanned.
//
// A variable only so tests in other packages, which write a file and scan it
// at once, can shorten it.
var CacheSettle = 2 * time.Second

// Settled reports whether the file last changed long enough before now to be
// cached.
func (k FileKey) Settled(now time.Time) bool {
	return now.UnixNano()-k.CtimeNs > int64(CacheSettle)
}

// ResultCache remembers files that scanned clean, so an unchanged file is not
// hashed again. Verdicts are tied to a generation (the signature set), and a
// new generation makes every older verdict a miss. Only clean results belong
// here: a detection must always be reported again.
type ResultCache struct {
	max int

	mu    sync.Mutex
	order *list.List // front = most recently used
	items map[FileKey]*list.Element

	hits, misses atomic.Int64
}

type cacheEntry struct {
	key FileKey
	gen uint64
}

// NewResultCache returns a cache holding up to max entries, or nil when max is
// not positive. A nil cache is valid and never hits.
func NewResultCache(max int) *ResultCache {
	if max <= 0 {
		return nil
	}

	return &ResultCache{max: max, order: list.New(), items: make(map[FileKey]*list.Element)}
}

// Clean reports whether key was recorded as clean under generation gen.
func (c *ResultCache) Clean(key FileKey, gen uint64) bool {
	if c == nil {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok && el.Value.(*cacheEntry).gen == gen {
		c.order.MoveToFront(el)
		c.hits.Add(1)

		return true
	}

	c.misses.Add(1)

	return false
}

// MarkClean records key as clean under generation gen.
func (c *ResultCache) MarkClean(key FileKey, gen uint64) {
	if c == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		el.Value.(*cacheEntry).gen = gen
		c.order.MoveToFront(el)

		return
	}

	c.items[key] = c.order.PushFront(&cacheEntry{key: key, gen: gen})

	if c.order.Len() > c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).key)
	}
}

// Stats returns lookups that hit and missed since the cache was created.
func (c *ResultCache) Stats() (hits, misses int64) {
	if c == nil {
		return 0, 0
	}

	return c.hits.Load(), c.misses.Load()
}
