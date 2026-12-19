package rtp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
}

// Running reports whether the state is fresh enough to trust.
func (s *State) Running(now time.Time) bool {
	return s != nil && now.Sub(s.Updated) <= StateMaxAge
}

// StatePath is where RTP publishes its state.
func StatePath(cfg *config.Config) string {
	return filepath.Join(cfg.App.BasePath, "run", "rtp.state.json")
}

// ReadState loads the published state. A missing file returns fs.ErrNotExist.
func ReadState(cfg *config.Config) (*State, error) {
	raw, err := os.ReadFile(StatePath(cfg))
	if err != nil {
		return nil, err
	}

	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("state file %s is damaged: %w", StatePath(cfg), err)
	}

	return &s, nil
}

// snapshot builds the current state.
func (r *RTP) snapshot(started time.Time) State {
	st := r.monitor.Stats()

	return State{
		PID: os.Getpid(), Started: started, Updated: time.Now(),
		Backend: st.Backend, WatchedDirs: st.WatchedDirs, Events: st.Events, Scans: st.Scans,
		Detections: r.detections.Load(), Dropped: st.Dropped, Queued: st.Queued,
	}
}

// publishState refreshes the state file until ctx ends, then removes it, so a
// stopped RTP is not mistaken for a running one.
func (r *RTP) publishState(ctx context.Context) {
	path := StatePath(r.cfg)
	started := time.Now()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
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

		case <-ctx.Done():
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				log.Debug("Failed to remove RTP state", "error", err)
			}

			return
		}
	}
}
