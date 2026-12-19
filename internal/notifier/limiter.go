package notifier

import (
	"context"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

const (
	// repeatTTL is how long a finding that stays on disk is reported only once.
	// Without it every rescan of the same file would send the same message.
	repeatTTL = 24 * time.Hour

	// burstLimit messages may go out per burstWindow. The rest are held and
	// sent as one summary, so a bulk upload cannot flood a channel.
	burstLimit  = 5
	burstWindow = time.Minute

	maxRemembered = 10000
	maxSamples    = 5
)

// Limiter keeps notifications calm: it drops repeats of findings that remain on
// disk and groups bursts into one summary.
type Limiter struct {
	inner Notifier
	now   func() time.Time

	mu      sync.Mutex
	seen    map[string]time.Time
	sent    []time.Time
	held    int
	samples []string
	timer   *time.Timer

	// heldKeys are the repeat keys of what is waiting for the summary, so a
	// failed summary does not leave those findings muted for repeatTTL.
	heldKeys []string
}

// NewLimiter wraps inner.
func NewLimiter(inner Notifier) *Limiter {
	return &Limiter{inner: inner, now: time.Now, seen: make(map[string]time.Time)}
}

// SendDetection forwards d unless it repeats an earlier finding or exceeds the
// burst limit, in which case it is counted into the next summary. A notice
// about unusual document changes always goes out: the detector that makes it
// has its own cooldown.
func (l *Limiter) SendDetection(ctx context.Context, d Detection) error {
	if d.Burst != "" {
		return l.inner.SendDetection(ctx, d)
	}

	now := l.now()
	key := ""

	l.mu.Lock()

	// A quarantined or cleaned file is no longer infected, so a repeat is a new
	// infection. One that stays is found again on every scan.
	if !d.Quarantined && !d.Cleaned {
		key = d.FilePath + "\x00" + d.Entry + "\x00" + d.Signature
		if at, ok := l.seen[key]; ok && now.Sub(at) < repeatTTL {
			l.mu.Unlock()
			return nil
		}

		l.remember(key, now)
	}

	l.sent = trimWindow(l.sent, now)

	if len(l.sent) < burstLimit {
		l.sent = append(l.sent, now)
		l.mu.Unlock()

		err := l.inner.SendDetection(ctx, d)
		if err != nil && key != "" {
			// Nothing was delivered, so the next scan must try again.
			l.mu.Lock()
			delete(l.seen, key)
			l.mu.Unlock()
		}

		return err
	}

	l.held++
	if len(l.samples) < maxSamples {
		l.samples = append(l.samples, d.FilePath)
	}

	if key != "" && len(l.heldKeys) < maxRemembered {
		l.heldKeys = append(l.heldKeys, key)
	}

	if l.timer == nil {
		l.timer = time.AfterFunc(burstWindow, l.flush)
	}

	l.mu.Unlock()

	return nil
}

func (l *Limiter) remember(key string, now time.Time) {
	if len(l.seen) >= maxRemembered {
		for k, at := range l.seen {
			if now.Sub(at) >= repeatTTL {
				delete(l.seen, k)
			}
		}

		if len(l.seen) >= maxRemembered {
			clear(l.seen)
		}
	}

	l.seen[key] = now
}

func trimWindow(sent []time.Time, now time.Time) []time.Time {
	i := 0
	for i < len(sent) && now.Sub(sent[i]) >= burstWindow {
		i++
	}

	return sent[i:]
}

// flush sends the summary of everything held back; the timer calls it.
func (l *Limiter) flush() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	l.send(ctx)
}

// Flush sends the summary of everything still held back. A short-lived process
// such as a scan must call it before exiting, or the summary is never sent.
func (l *Limiter) Flush(ctx context.Context) {
	l.mu.Lock()
	if l.timer != nil {
		l.timer.Stop()
	}
	l.mu.Unlock()

	l.send(ctx)
}

func (l *Limiter) send(ctx context.Context) {
	l.mu.Lock()
	summary := Detection{Count: l.held, Samples: l.samples}
	keys := l.heldKeys
	l.held, l.samples, l.timer, l.heldKeys = 0, nil, nil, nil
	l.sent = append(trimWindow(l.sent, l.now()), l.now())
	l.mu.Unlock()

	if summary.Count == 0 {
		return
	}

	if err := l.inner.SendDetection(ctx, summary); err != nil {
		log.Error("Failed to send grouped detection notification", "error", err)

		// Nobody was told about these, so the next scan must report them again.
		l.mu.Lock()
		for _, k := range keys {
			delete(l.seen, k)
		}
		l.mu.Unlock()
	}
}
