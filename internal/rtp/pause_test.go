package rtp

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

func askPause(t *testing.T, r *RTP, p Pause) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(PausePath(r.cfg)), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := WritePause(r.cfg, p); err != nil {
		t.Fatal(err)
	}
}

func TestPauseLastsUntilTheRequestIsRemoved(t *testing.T) {
	r := testRTP(t)
	now := time.Now()

	var seen pauseSeen

	r.pollPause(&seen, now)

	if r.paused(now) {
		t.Fatal("paused with no request")
	}

	askPause(t, r, Pause{PID: os.Getpid(), By: "tester"})
	r.pollPause(&seen, now)

	if !r.paused(now.Add(1000 * time.Hour)) {
		t.Fatal("a pause with no end must last until it is resumed")
	}

	select {
	case <-r.poke:
	default:
		t.Error("the state publisher was not woken")
	}

	st := r.snapshot(now)
	if !st.Paused || !st.PausedUntil.IsZero() {
		t.Errorf("state = paused %v until %v, want paused with no end", st.Paused, st.PausedUntil)
	}

	if err := ClearPause(r.cfg); err != nil {
		t.Fatal(err)
	}

	r.pollPause(&seen, now)

	if r.paused(now) || r.snapshot(now).Paused {
		t.Error("removing the request must resume")
	}
}

func TestPauseEndsByItself(t *testing.T) {
	r := testRTP(t)
	now := time.Now()

	var seen pauseSeen

	askPause(t, r, Pause{PID: os.Getpid(), Until: now.Add(time.Hour)})
	r.pollPause(&seen, now)

	if !r.paused(now) || !r.paused(now.Add(59*time.Minute)) {
		t.Fatal("paused for an hour")
	}

	if r.paused(now.Add(61 * time.Minute)) {
		t.Error("scanning must restart the moment the time is up, before the next poll")
	}

	if st := r.snapshot(now); !st.Paused || !st.PausedUntil.Equal(now.Add(time.Hour)) {
		t.Errorf("state until %v, want %v", st.PausedUntil, now.Add(time.Hour))
	}

	r.pollPause(&seen, now.Add(2*time.Hour))

	if r.paused(now) {
		t.Error("the pause must be cleared once its time is up")
	}

	if _, err := os.Stat(PausePath(r.cfg)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a finished pause must remove its request, got %v", err)
	}
}

func TestPauseRequestForAnotherProcessIsIgnored(t *testing.T) {
	r := testRTP(t)

	var seen pauseSeen

	askPause(t, r, Pause{PID: os.Getpid() + 1})
	r.pollPause(&seen, time.Now())

	if r.paused(time.Now()) {
		t.Error("a request meant for another real-time protector must not pause this one")
	}
}

func TestPauseThatIsAlreadyOverIsNotApplied(t *testing.T) {
	r := testRTP(t)
	now := time.Now()

	var seen pauseSeen

	askPause(t, r, Pause{PID: os.Getpid(), Until: now.Add(-time.Minute)})
	r.pollPause(&seen, now)

	if r.paused(now) {
		t.Error("a request that ended already must not pause")
	}

	if _, err := os.Stat(PausePath(r.cfg)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the finished request must be removed, got %v", err)
	}
}

func TestDamagedPauseRequestDoesNotResume(t *testing.T) {
	r := testRTP(t)
	now := time.Now()

	var seen pauseSeen

	askPause(t, r, Pause{PID: os.Getpid()})
	r.pollPause(&seen, now)

	if err := os.WriteFile(PausePath(r.cfg), []byte("{broken, and longer than the request was"), 0o600); err != nil {
		t.Fatal(err)
	}

	r.pollPause(&seen, now)

	if !r.paused(now) {
		t.Error("only a missing request resumes; a refused one leaves the state alone")
	}
}

func TestPauseFarInTheFutureLastsUntilResumed(t *testing.T) {
	r := testRTP(t)
	now := time.Now()

	var seen pauseSeen

	askPause(t, r, Pause{PID: os.Getpid(), Until: now.AddDate(5000, 0, 0)})
	r.pollPause(&seen, now)

	if !r.paused(now) {
		t.Error("an end too far away to count must still pause")
	}

	if st := r.snapshot(now); !st.PausedUntil.IsZero() {
		t.Errorf("until = %v, want none", st.PausedUntil)
	}
}

func TestStartDropsAPauseLeftFromBefore(t *testing.T) {
	r := testRTP(t)

	askPause(t, r, Pause{PID: os.Getpid()})
	r.dropLeftoverPause()

	if _, err := os.Stat(PausePath(r.cfg)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a restart must begin with protection on, got %v", err)
	}
}

func TestWatchPauseAppliesRequestsAndCleansUp(t *testing.T) {
	old := pauseCheck
	pauseCheck = 10 * time.Millisecond

	t.Cleanup(func() { pauseCheck = old })

	r := testRTP(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { r.watchPause(ctx); close(done) }()

	askPause(t, r, Pause{PID: os.Getpid()})

	deadline := time.Now().Add(3 * time.Second)
	for !r.paused(time.Now()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	if !r.paused(time.Now()) {
		t.Fatal("the request was never applied")
	}

	cancel()
	<-done

	if _, err := os.Stat(PausePath(r.cfg)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a stopped RTP must remove its pause request, got %v", err)
	}
}

func TestScanAndActSkipsWhilePaused(t *testing.T) {
	r := testRTP(t)

	file := filepath.Join(t.TempDir(), "sample")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	r.setPause(untilResumed, "tester")

	// An RTP with no walker or DBS client would panic if it went on to scan.
	if res, action := r.scanAndAct(context.Background(), file); res != nil || action != scanner.ActionNone {
		t.Errorf("paused RTP scanned: %v %v", res, action)
	}

	if n := r.snapshot(time.Now()).Scans; n != 0 {
		t.Errorf("a file skipped while paused counted as %d scans", n)
	}
}

func TestRewrittenRequestOfTheSameSizeAndTimeIsApplied(t *testing.T) {
	r := testRTP(t)
	now := time.Now()

	var seen pauseSeen

	askPause(t, r, Pause{PID: os.Getpid() ^ 1})
	r.pollPause(&seen, now)

	first, err := os.Stat(PausePath(r.cfg))
	if err != nil {
		t.Fatal(err)
	}

	askPause(t, r, Pause{PID: os.Getpid()})

	if err := os.Chtimes(PausePath(r.cfg), first.ModTime(), first.ModTime()); err != nil {
		t.Fatal(err)
	}

	r.pollPause(&seen, now)

	if !r.paused(now) {
		t.Error("a request written within the same timestamp tick was never read")
	}
}

func TestChangedFilesAreCheckedWhenAPauseEnds(t *testing.T) {
	old := pauseCheck
	pauseCheck = 10 * time.Millisecond

	t.Cleanup(func() { pauseCheck = old })

	r := testRTP(t)
	since := make(chan time.Time, 1)
	r.recheck = func(_ context.Context, from time.Time) { since <- from }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { r.watchPause(ctx); close(done) }()

	t.Cleanup(func() { cancel(); <-done })

	began := time.Now()

	askPause(t, r, Pause{PID: os.Getpid()})

	deadline := time.Now().Add(3 * time.Second)
	for !r.paused(time.Now()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	if err := ClearPause(r.cfg); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-since:
		if got.After(began) {
			t.Errorf("recheck from %v, want a time before the pause began (%v)", got, began)
		}

	case <-time.After(3 * time.Second):
		t.Fatal("the files changed during the pause were never checked")
	}
}

func TestPauseText(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.Local)

	for _, c := range []struct {
		until time.Time
		want  string
	}{
		{time.Time{}, "until you resume it"},
		{time.Date(2026, 12, 19, 17, 30, 0, 0, time.Local), "until 17:30"},
		{time.Date(2026, 12, 20, 9, 5, 0, 0, time.Local), "until 2026-12-20 09:05"},
	} {
		if got := (&State{Paused: true, PausedUntil: c.until}).PauseText(now); got != c.want {
			t.Errorf("PauseText(%v) = %q, want %q", c.until, got, c.want)
		}
	}
}
