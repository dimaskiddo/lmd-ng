package main

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

const (
	secRTP        = "Real-time protection"
	rtpConfirm    = 5 * time.Second
	rtpConfirmGap = 200 * time.Millisecond
)

func rtpControlCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rtp",
		Short: "Pause or resume real-time protection",
		Long: `Pause or resume real-time protection of the running real-time protector.

Both commands need administrator rights and, once a configuration password is
set, that password typed at a terminal. A pause also ends when the protector
restarts, for example after a reboot or a settings change.`,
	}

	cmd.AddCommand(rtpPauseCmd(), rtpResumeCmd())

	return cmd
}

func rtpPauseCmd() *cobra.Command {
	var (
		out outputFlags
		d   time.Duration
	)

	const title = "LMD-NG RTP Pause"

	cmd := reportCmd("pause", "Stop checking new and changed files for a while, or until you resume", cobra.NoArgs, &out)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("for") && d <= 0 {
			return failf("--for needs a time longer than zero, such as 30m or 2h.")
		}

		if err := gate(title, &out); err != nil {
			return err
		}

		return runReport(title, &out, func(r *status.Report, sp *status.Spinner) { pauseRTP(r, sp, d) })
	}

	cmd.Flags().DurationVar(&d, "for", 0, "Resume by itself after this long, such as 30m or 2h (default: until 'rtp resume')")

	return cmd
}

func rtpResumeCmd() *cobra.Command {
	var out outputFlags

	const title = "LMD-NG RTP Resume"

	cmd := reportCmd("resume", "Check new and changed files again", cobra.NoArgs, &out)
	cmd.RunE = func(*cobra.Command, []string) error {
		if err := gate(title, &out); err != nil {
			return err
		}

		return runReport(title, &out, resumeRTP)
	}

	return cmd
}

// runningRTP returns the state of the running protector. When there is none it
// adds the reason to r and returns nil.
func runningRTP(r *status.Report, cfg *config.Config) *rtp.State {
	st, err := rtp.ReadState(cfg)

	switch {
	case err == nil && st.Running(time.Now()):
		return st

	case err != nil && !errors.Is(err, fs.ErrNotExist):
		failErr(r, secRTP, "State", "unreadable", err)

	default:
		r.Fail(secRTP, "Real-time protection", "not running", nil,
			"There is no running real-time protector to pause or resume.", "sudo lmd-ng service start rtp (or, without a service: lmd-ng daemon rtp)")
	}

	r.Finish(nothingChanged)

	return nil
}

// invokingUser names who asked, for the log: the user behind sudo when there is one.
func invokingUser() string {
	if name := os.Getenv("SUDO_USER"); name != "" {
		return name
	}

	if u, err := user.Current(); err == nil {
		return u.Username
	}

	return "unknown"
}

// awaitRTP waits for the protector to publish a state, newer than since, that
// satisfies done. It returns nil when none arrives in time.
func awaitRTP(cfg *config.Config, pid int, since time.Time, done func(*rtp.State) bool) *rtp.State {
	deadline := time.Now().Add(rtpConfirm)

	for {
		if st, err := rtp.ReadState(cfg); err == nil && st.PID == pid && st.Updated.After(since) && done(st) {
			return st
		}

		if time.Now().After(deadline) {
			return nil
		}

		time.Sleep(rtpConfirmGap)
	}
}

// endsAs reports whether the state shows the end time the request asked for,
// so an older state that is paused for another time is not taken as the answer.
func endsAs(s *rtp.State, p rtp.Pause) bool {
	if p.Untimed(time.Now()) {
		return s.PausedUntil.IsZero()
	}

	return s.PausedUntil.Equal(p.Until)
}

// notConfirmed reports a request the protector did not answer in time.
func notConfirmed(r *status.Report, what, headline string) {
	it := r.Add(secRTP, "Real-time protection", what+" asked, not yet confirmed", status.Warn)
	it.Why = "The protector picks a request up within a second. If this stays so, it may be busy or stopped."
	it.Fix = "lmd-ng status"
	r.Finish(headline)
}

func pauseRTP(r *status.Report, sp *status.Spinner, d time.Duration) {
	cfg := cfgMgr.GetConfig()

	st := runningRTP(r, cfg)
	if st == nil {
		return
	}

	p := rtp.Pause{PID: st.PID, By: invokingUser()}
	if d > 0 {
		p.Until = time.Now().Add(d)
	}

	// The protector publishes its state every few seconds, so a request that
	// changes nothing would otherwise wait for a confirmation that never comes.
	if st.Paused && endsAs(st, p) {
		it := r.Add(secRTP, "Real-time protection", "already paused "+st.PauseText(time.Now()), status.Warn)
		it.Fix = "sudo lmd-ng rtp resume"
		r.Finish(nothingChanged)

		return
	}

	sent := time.Now()

	if err := rtp.WritePause(cfg, p); err != nil {
		failErr(r, secRTP, "Pause", "not sent", err)
		r.Finish(nothingChanged)

		return
	}

	sp.Set("Waiting for the real-time protector...")

	got := awaitRTP(cfg, st.PID, sent, func(s *rtp.State) bool { return s.Paused && endsAs(s, p) })
	if got == nil {
		notConfirmed(r, "pause", "Pause requested")

		return
	}

	it := r.Add(secRTP, "Real-time protection", "paused "+got.PauseText(time.Now()), status.Warn)
	it.Why = "New and changed files are not being checked until then."
	it.Fix = "sudo lmd-ng rtp resume"

	r.Finish("Real-time protection paused")
}

func resumeRTP(r *status.Report, sp *status.Spinner) {
	cfg := cfgMgr.GetConfig()

	st := runningRTP(r, cfg)
	if st == nil {
		return
	}

	sent := time.Now()

	if err := rtp.ClearPause(cfg); err != nil {
		failErr(r, secRTP, "Resume", "not sent", err)
		r.Finish(nothingChanged)

		return
	}

	if !st.Paused {
		r.Add(secRTP, "Real-time protection", "was not paused", status.Good)
		r.Finish(nothingChanged)

		return
	}

	sp.Set("Waiting for the real-time protector...")

	got := awaitRTP(cfg, st.PID, sent, func(s *rtp.State) bool { return !s.Paused })
	if got == nil {
		notConfirmed(r, "resume", "Resume requested")

		return
	}

	r.Add(secRTP, "Real-time protection", "running again, watching "+countOf(got.WatchedDirs, "folder", "folders"), status.Good)
	r.Finish("Real-time protection resumed")
}
