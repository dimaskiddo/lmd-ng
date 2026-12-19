package monitor

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type scanLog struct {
	mu    sync.Mutex
	times []time.Time
}

func (l *scanLog) add() {
	l.mu.Lock()
	l.times = append(l.times, time.Now())
	l.mu.Unlock()
}

func (l *scanLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.times)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(5 * time.Millisecond)
	}
}

func TestCoalescerBurstScansOnceAfterQuietPeriod(t *testing.T) {
	c := newCoalescer(50*time.Millisecond, 5*time.Second, 100)
	var l scanLog
	go c.run(func(string) { l.add() })
	defer c.close()

	start := time.Now()
	for i := 0; i < 1000; i++ {
		c.touch("/up/file.bin")
	}

	waitFor(t, "first scan", func() bool { return l.count() >= 1 })
	time.Sleep(150 * time.Millisecond)

	if n := l.count(); n != 1 {
		t.Fatalf("1000 events produced %d scans, want 1", n)
	}
	if l.times[0].Sub(start) < 50*time.Millisecond {
		t.Errorf("scan ran %v after the first event, before the settle time", l.times[0].Sub(start))
	}
}

func TestCoalescerChangeDuringScanRescansOnce(t *testing.T) {
	c := newCoalescer(20*time.Millisecond, 5*time.Second, 100)

	var runs atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})

	go c.run(func(string) {
		if runs.Add(1) == 1 {
			close(started)
			<-release
		}
	})
	defer c.close()

	c.touch("/f")
	<-started

	for i := 0; i < 50; i++ {
		c.touch("/f")
	}
	close(release)

	waitFor(t, "rescan", func() bool { return runs.Load() >= 2 })
	time.Sleep(100 * time.Millisecond)

	if n := runs.Load(); n != 2 {
		t.Fatalf("scans = %d, want 2 (one during the burst, one for the final state)", n)
	}
	waitFor(t, "state cleanup", func() bool { return c.depth() == 0 })
}

func TestCoalescerMaxWaitScansAFileThatNeverSettles(t *testing.T) {
	c := newCoalescer(100*time.Millisecond, 200*time.Millisecond, 100)
	var l scanLog
	go c.run(func(string) { l.add() })
	defer c.close()

	start := time.Now()
	stop := time.After(450 * time.Millisecond)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()

loop:
	for {
		select {
		case <-tick.C:
			c.touch("/log")
		case <-stop:
			break loop
		}
	}

	if l.count() < 1 {
		t.Fatal("a file written continuously was never scanned")
	}
	if first := l.times[0].Sub(start); first > 350*time.Millisecond {
		t.Errorf("first scan after %v, want near max_wait (200ms)", first)
	}
}

func TestCoalescerBoundsPendingAndCountsDrops(t *testing.T) {
	c := newCoalescer(time.Hour, time.Hour, 3)
	defer c.close()

	accepted := 0
	for _, p := range []string{"/a", "/b", "/c", "/d", "/e"} {
		if c.touch(p) {
			accepted++
		}
	}

	if accepted != 3 || c.dropped.Load() != 2 {
		t.Fatalf("accepted %d dropped %d, want 3 and 2", accepted, c.dropped.Load())
	}
	if !c.touch("/a") {
		t.Error("an event for an already pending path must still be accepted when full")
	}
}

func TestCoalescerCloseEndsRunAndRejectsEvents(t *testing.T) {
	c := newCoalescer(time.Hour, time.Hour, 10)
	c.touch("/a")

	done := make(chan struct{})
	go func() { c.run(func(string) {}); close(done) }()

	c.close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not return after close")
	}

	if c.touch("/b") {
		t.Error("touch after close must be rejected")
	}
}
