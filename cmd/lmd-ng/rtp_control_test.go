package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

func TestPauseIsConfirmedOnlyByTheEndItAskedFor(t *testing.T) {
	end := time.Now().Add(30 * time.Minute)

	for _, tc := range []struct {
		name  string
		state rtp.State
		ask   rtp.Pause
		want  bool
	}{
		{"until resumed", rtp.State{Paused: true}, rtp.Pause{}, true},
		{"until resumed, state still has an old end", rtp.State{Paused: true, PausedUntil: end}, rtp.Pause{}, false},
		{"far away end counts as until resumed", rtp.State{Paused: true}, rtp.Pause{Until: time.Now().AddDate(5000, 0, 0)}, true},
		{"same end", rtp.State{Paused: true, PausedUntil: end}, rtp.Pause{Until: end}, true},
		{"older pause with another end", rtp.State{Paused: true, PausedUntil: end.Add(time.Hour)}, rtp.Pause{Until: end}, false},
		{"older pause with no end", rtp.State{Paused: true}, rtp.Pause{Until: end}, false},
	} {
		if got := endsAs(&tc.state, tc.ask); got != tc.want {
			t.Errorf("%s: endsAs = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// fakeRTP publishes a state file the way a running protector does and follows
// the pause request file, until the test ends.
func fakeRTP(t *testing.T, env *cliEnv, answers bool) {
	t.Helper()

	cfg := mustConfig(t, env)

	if err := os.MkdirAll(cfg.App.BasePath+"/run", 0o755); err != nil {
		t.Fatal(err)
	}

	publish := func(paused bool, until time.Time) {
		raw, _ := json.Marshal(rtp.State{PID: os.Getpid(), Updated: time.Now(), Backend: "fake", WatchedDirs: 7, Paused: paused, PausedUntil: until})
		if err := util.WriteFileAtomic(rtp.StatePath(cfg), raw, 0o644); err != nil {
			t.Error(err)
		}
	}

	publish(false, time.Time{})

	if !answers {
		return
	}

	stop, done := make(chan struct{}), make(chan struct{})

	var once sync.Once

	t.Cleanup(func() {
		once.Do(func() { close(stop) })
		<-done
	})

	go func() {
		defer close(done)

		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}

			raw, err := os.ReadFile(rtp.PausePath(cfg))
			if err != nil {
				publish(false, time.Time{})
				continue
			}

			var p rtp.Pause
			if json.Unmarshal(raw, &p) == nil {
				publish(true, p.Until)
			}
		}
	}()
}

func TestRTPPauseAndResumeWithNoProtectorRunning(t *testing.T) {
	env := newCLIEnv(t, "")

	for _, sub := range []string{"pause", "resume"} {
		r, err := env.reportOf(t, "rtp", sub)
		if !errors.Is(err, errReported) || find(t, r, "Real-time protection").Value != "not running" {
			t.Errorf("%s: err = %v, items %+v; want it not running", sub, err, r.Items)
		}

		if r.Headline != nothingChanged {
			t.Errorf("%s headline = %q", sub, r.Headline)
		}
	}

	if _, err := os.Stat(rtp.PausePath(mustConfig(t, env))); err == nil {
		t.Error("a pause request was left for a protector that does not run")
	}
}

func TestRTPControlIgnoresAStaleOrUnreadableState(t *testing.T) {
	env := newCLIEnv(t, "")
	cfg := mustConfig(t, env)

	if err := os.MkdirAll(cfg.App.BasePath+"/run", 0o755); err != nil {
		t.Fatal(err)
	}

	stale, _ := json.Marshal(rtp.State{PID: 1, Updated: time.Now().Add(-time.Hour)})
	if err := os.WriteFile(rtp.StatePath(cfg), stale, 0o644); err != nil {
		t.Fatal(err)
	}

	if r, err := env.reportOf(t, "rtp", "pause"); !errors.Is(err, errReported) || find(t, r, "Real-time protection").Value != "not running" {
		t.Errorf("a stale state: %v, %+v", err, r.Items)
	}

	if err := os.WriteFile(rtp.StatePath(cfg), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}

	if r, err := env.reportOf(t, "rtp", "resume"); !errors.Is(err, errReported) || find(t, r, "State").Value != "unreadable" {
		t.Errorf("a broken state: %v, %+v", err, r.Items)
	}
}

func TestRTPPauseAndResumeAreConfirmedByTheProtector(t *testing.T) {
	env := newCLIEnv(t, "")
	fakeRTP(t, env, true)

	cfg := mustConfig(t, env)

	if r, err := env.reportOf(t, "rtp", "resume"); err != nil || find(t, r, "Real-time protection").Value != "was not paused" {
		t.Fatalf("resume of a running one: %v, %+v", err, r.Items)
	}

	r, err := env.reportOf(t, "rtp", "pause")
	if err != nil || find(t, r, "Real-time protection").Value != "paused until you resume it" {
		t.Fatalf("pause: %v, %+v", err, r.Items)
	}

	if r.Verdict != status.Attention {
		t.Errorf("a pause is not a plain success: verdict %q", r.Verdict)
	}

	raw, err := os.ReadFile(rtp.PausePath(cfg))
	if err != nil {
		t.Fatalf("no pause request was left: %v", err)
	}

	var p rtp.Pause
	if err := json.Unmarshal(raw, &p); err != nil || p.PID != os.Getpid() || !p.Until.IsZero() {
		t.Errorf("request = %+v, %v; want one for pid %d with no end", p, err, os.Getpid())
	}

	if r, err := env.reportOf(t, "rtp", "pause"); err != nil || !strings.HasPrefix(find(t, r, "Real-time protection").Value, "already paused") {
		t.Errorf("a second pause: %v, %+v", err, r.Items)
	}

	r, err = env.reportOf(t, "rtp", "resume")
	if err != nil || find(t, r, "Real-time protection").Value != "running again, watching 7 folders" {
		t.Fatalf("resume: %v, %+v", err, r.Items)
	}

	if _, err := os.Stat(rtp.PausePath(cfg)); err == nil {
		t.Error("the pause request is still there after resume")
	}
}

func TestRTPPauseForATimeAsksForThatEnd(t *testing.T) {
	env := newCLIEnv(t, "")
	fakeRTP(t, env, true)

	before := time.Now()

	r, err := env.reportOf(t, "rtp", "pause", "--for", "30m")
	if err != nil || !strings.HasPrefix(find(t, r, "Real-time protection").Value, "paused until ") || strings.Contains(r.Items[0].Value, "you resume") {
		t.Fatalf("pause --for: %v, %+v", err, r.Items)
	}

	raw, _ := os.ReadFile(rtp.PausePath(mustConfig(t, env)))

	var p rtp.Pause
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}

	if p.Until.Before(before.Add(29*time.Minute)) || p.Until.After(time.Now().Add(31*time.Minute)) {
		t.Errorf("the request ends at %v, want about 30 minutes from now", p.Until)
	}
}

func TestRTPPauseThatIsNotAnsweredIsReportedAsNotConfirmed(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the confirmation time")
	}

	env := newCLIEnv(t, "")
	fakeRTP(t, env, false)

	r, err := env.reportOf(t, "rtp", "pause")
	if err != nil {
		t.Fatalf("err = %v, want a warning and not a failure", err)
	}

	if got := find(t, r, "Real-time protection").Value; got != "pause asked, not yet confirmed" {
		t.Errorf("item = %q", got)
	}

	if r.Headline != "Pause requested" {
		t.Errorf("headline = %q", r.Headline)
	}
}
