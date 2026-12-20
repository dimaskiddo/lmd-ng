//go:build !windows

package rtp

import (
	"encoding/json"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestPauseRequestThatIsAFIFODoesNotHangThePoll(t *testing.T) {
	r := testRTP(t)

	askPause(t, r, Pause{PID: os.Getpid()})

	path := PausePath(r.cfg)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}

	done := make(chan struct{})

	go func() {
		var seen pauseSeen

		r.pollPause(&seen, time.Now())
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("a FIFO in place of the request blocked the poll")
	}

	if r.paused(time.Now()) {
		t.Error("a FIFO must not pause")
	}
}

func TestPauseRequestWritableByOthersIsIgnoredByRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only a root RTP refuses a request that others can write")
	}

	r := testRTP(t)

	askPause(t, r, Pause{PID: os.Getpid()})

	if err := os.Chmod(PausePath(r.cfg), 0o666); err != nil {
		t.Fatal(err)
	}

	var seen pauseSeen

	r.pollPause(&seen, time.Now())

	if r.paused(time.Now()) {
		t.Error("a request that others can write must not pause")
	}
}

func TestLinkToTheStateFileIsNotAPauseRequest(t *testing.T) {
	r := testRTP(t)

	if err := ensureRunDir(r.cfg); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(r.snapshot(time.Now()))
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(StatePath(r.cfg), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(StatePath(r.cfg), PausePath(r.cfg)); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}

	var seen pauseSeen

	r.pollPause(&seen, time.Now())

	if r.paused(time.Now()) {
		t.Error("the state file holds this process's PID but is not a pause request")
	}
}
