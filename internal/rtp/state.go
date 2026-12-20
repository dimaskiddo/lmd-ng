package rtp

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// stateInterval is how often the running RTP refreshes its state file.
var stateInterval = 10 * time.Second

// StateMaxAge is how old a state file may be for RTP to count as running.
const StateMaxAge = 30 * time.Second

// State is what a running RTP tells `lmd-ng status`. RTP is a separate
// process with no socket of its own, so it leaves a small file instead.
type State struct {
	PID         int       `json:"pid"`
	Started     time.Time `json:"started"`
	Updated     time.Time `json:"updated"`
	Backend     string    `json:"backend"`
	WatchedDirs int       `json:"watched_dirs"`
	Events      int64     `json:"events"`
	Scans       int64     `json:"scans"`
	Detections  int64     `json:"detections"`
	Dropped     int64     `json:"dropped"`
	Queued      int       `json:"queued"`

	// Paused is set while real-time scanning is on hold; PausedUntil is zero
	// for a pause that lasts until it is resumed.
	Paused      bool      `json:"paused,omitempty"`
	PausedUntil time.Time `json:"paused_until,omitzero"`
}

// Running reports whether the state is fresh enough to trust.
func (s *State) Running(now time.Time) bool {
	return s != nil && now.Sub(s.Updated) <= StateMaxAge
}

// PauseText says when a pause ends, such as "until 15:04" (the date is added
// when it is not today).
func (s *State) PauseText(now time.Time) string {
	if s.PausedUntil.IsZero() {
		return "until you resume it"
	}

	until, today := s.PausedUntil.Local(), now.Local()

	layout := "15:04"
	if until.Year() != today.Year() || until.YearDay() != today.YearDay() {
		layout = "2006-01-02 15:04"
	}

	return "until " + until.Format(layout)
}

// maxStateFile bounds the state file, which holds a dozen short fields.
const maxStateFile = 4096

// runDir holds the state and pause files.
func runDir(cfg *config.Config) string { return filepath.Join(cfg.App.BasePath, "run") }

// ensureRunDir creates the run folder. The pause request in it stops
// protection, so on Windows, where file modes mean nothing, it is made writable
// by administrators only.
func ensureRunDir(cfg *config.Config) error {
	dir := runDir(cfg)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	return util.RestrictDirReadable(dir)
}

// StatePath is where RTP publishes its state.
func StatePath(cfg *config.Config) string { return filepath.Join(runDir(cfg), "rtp.state.json") }

// ReadState loads the published state. A missing file returns fs.ErrNotExist.
func ReadState(cfg *config.Config) (*State, error) {
	var s State

	if err := util.ReadJSONFile(StatePath(cfg), maxStateFile, &s); err != nil {
		return nil, err
	}

	return &s, nil
}

// snapshot builds the current state.
func (r *RTP) snapshot(started time.Time) State {
	st := r.monitor.Stats()
	now := time.Now()
	until := r.pausedUntil.Load()

	s := State{
		PID: os.Getpid(), Started: started, Updated: now,
		Backend: st.Backend, WatchedDirs: st.WatchedDirs, Events: st.Events, Scans: r.scans.Load(),
		Detections: r.detections.Load(), Dropped: st.Dropped, Queued: st.Queued,
		Paused: pausedAt(until, now),
	}

	if s.Paused && until != untilResumed {
		s.PausedUntil = time.Unix(0, until)
	}

	return s
}

// publishState refreshes the state file until ctx ends, then removes it, so a
// stopped RTP is not mistaken for a running one.
func (r *RTP) publishState(ctx context.Context) {
	path := StatePath(r.cfg)
	started := time.Now()

	if err := ensureRunDir(r.cfg); err != nil {
		log.Warn("Cannot publish RTP state; `lmd-ng status` will not see this process", "error", err)
		return
	}

	write := func() {
		raw, err := json.Marshal(r.snapshot(started))
		if err == nil {
			err = util.WriteFileAtomic(path, raw, 0o644)
		}

		if err != nil {
			log.Debug("Failed to write RTP state", "error", err)
		}
	}

	write()

	ticker := time.NewTicker(stateInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			write()

		case <-r.poke:
			write()

		case <-ctx.Done():
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				log.Debug("Failed to remove RTP state", "error", err)
			}

			return
		}
	}
}
