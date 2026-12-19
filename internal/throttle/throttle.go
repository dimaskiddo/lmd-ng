// Package throttle slows background scanning while the machine is busy.
package throttle

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxDelay bounds how long one scan is held back, so protection never
	// stops completely under sustained load.
	maxDelay = 10 * time.Second

	pollInterval    = 500 * time.Millisecond
	refreshInterval = 5 * time.Second // how long a load reading is reused
)

// Gate delays scans while the 1-minute load average per core is above a limit.
// It is a no-op where the load average is not available (everything but Linux).
type Gate struct {
	maxPerCore float64
	cores      int
	readLoad   func() (float64, error)
	refresh    time.Duration

	mu      sync.Mutex
	cached  bool
	busy    bool
	checked time.Time
}

// New returns a Gate for the given limit (load per core); 0 or less disables it.
func New(maxPerCore float64) *Gate {
	return &Gate{maxPerCore: maxPerCore, cores: runtime.NumCPU(), readLoad: readLoadAvg, refresh: refreshInterval}
}

// Wait blocks while the machine is over the limit, for at most maxDelay or
// until ctx ends. It reports how long it waited.
func (g *Gate) Wait(ctx context.Context) time.Duration { return g.WaitUpTo(ctx, maxDelay) }

// WaitUpTo is Wait with a shorter cap, for work that must not fall behind.
func (g *Gate) WaitUpTo(ctx context.Context, limit time.Duration) time.Duration {
	if g == nil || g.maxPerCore <= 0 {
		return 0
	}

	start := time.Now()

	for g.isBusy() && time.Since(start) < min(limit, maxDelay) {
		select {
		case <-ctx.Done():
			return time.Since(start)
		case <-time.After(pollInterval):
		}
	}

	return time.Since(start)
}

func (g *Gate) isBusy() bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.cached && time.Since(g.checked) < g.refresh {
		return g.busy
	}

	load, err := g.readLoad()
	g.busy = err == nil && load/float64(g.cores) > g.maxPerCore
	g.cached = true
	g.checked = time.Now()

	return g.busy
}

func readLoadAvg() (float64, error) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}

	return parseLoadAvg(string(data))
}

func parseLoadAvg(data string) (float64, error) {
	fields := strings.Fields(data)
	if len(fields) == 0 {
		return 0, errors.New("empty load average")
	}

	return strconv.ParseFloat(fields[0], 64)
}
