package monitor

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

type pathState uint8

const (
	stateWaiting pathState = iota // timer running, more events may still arrive
	stateQueued                   // waiting for a worker
	stateRunning                  // a worker is scanning it
)

type pendingPath struct {
	state pathState
	first time.Time // when the current wait began, for the max-wait cap
	timer *time.Timer
	dirty bool // changed again while being scanned
}

// coalescer turns bursts of events for one path into a single scan after the
// path has been quiet for settle. A path that changes while being scanned is
// scanned once more afterwards, so the final content is always checked.
type coalescer struct {
	settle     time.Duration
	maxWait    time.Duration
	maxPending int
	ready      chan string

	mu      sync.Mutex
	pending map[string]*pendingPath
	closed  bool

	events  atomic.Int64
	dropped atomic.Int64
	scanned atomic.Int64
	lastLog atomic.Int64
}

func newCoalescer(settle, maxWait time.Duration, maxPending int) *coalescer {
	return &coalescer{
		settle:     settle,
		maxWait:    maxWait,
		maxPending: maxPending,
		// Each pending path is in the channel at most once, so sends never block.
		ready:   make(chan string, maxPending),
		pending: make(map[string]*pendingPath),
	}
}

// touch records an event for path. It returns false when the event was not
// kept because the coalescer is full or closed.
func (c *coalescer) touch(path string) bool {
	c.events.Add(1)

	c.mu.Lock()

	if c.closed {
		c.mu.Unlock()
		return false
	}

	p, ok := c.pending[path]
	if !ok {
		if len(c.pending) >= c.maxPending {
			c.mu.Unlock()
			c.noteDropped()
			return false
		}

		p = &pendingPath{first: time.Now()}
		p.timer = time.AfterFunc(c.settle, func() { c.fire(path, p) })
		c.pending[path] = p
		c.mu.Unlock()

		return true
	}

	switch p.state {
	case stateRunning:
		p.dirty = true

	case stateWaiting:
		p.timer.Reset(max(min(c.settle, c.maxWait-time.Since(p.first)), 0))
	}

	c.mu.Unlock()

	return true
}

func (c *coalescer) noteDropped() {
	n := c.dropped.Add(1)

	now := time.Now().UnixNano()
	last := c.lastLog.Load()

	if now-last > int64(30*time.Second) && c.lastLog.CompareAndSwap(last, now) {
		log.Warn("Too many files waiting for a scan, dropping events",
			"max_pending", c.maxPending, "dropped_total", n)
	}
}

// fire queues path when its timer ran out. p is the entry the timer belongs
// to: a timer left over from an earlier entry for the same path must not queue
// the new one before its own quiet period.
func (c *coalescer) fire(path string, p *pendingPath) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed || c.pending[path] != p || p.state != stateWaiting {
		return
	}

	p.state = stateQueued
	c.ready <- path
}

// run feeds ready paths to scan until the coalescer is closed.
func (c *coalescer) run(scan func(path string)) {
	for path := range c.ready {
		c.begin(path)
		scan(path)
		c.scanned.Add(1)
		c.done(path)
	}
}

func (c *coalescer) begin(path string) {
	c.mu.Lock()
	if p := c.pending[path]; p != nil {
		p.state = stateRunning
		p.dirty = false
	}
	c.mu.Unlock()
}

func (c *coalescer) done(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	p := c.pending[path]
	if p == nil {
		return
	}

	if p.dirty && !c.closed {
		p.dirty = false
		p.state = stateWaiting
		p.first = time.Now()
		p.timer.Reset(c.settle)

		return
	}

	delete(c.pending, path)
}

// close stops the timers and ends run once the queued paths are drained.
func (c *coalescer) close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return
	}

	c.closed = true

	for _, p := range c.pending {
		p.timer.Stop()
	}

	close(c.ready)
}

// depth returns how many paths are waiting for or in a scan.
func (c *coalescer) depth() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.pending)
}
