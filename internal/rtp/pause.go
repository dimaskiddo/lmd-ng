package rtp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// pauseCheck is how often a running RTP looks for a pause request.
var pauseCheck = time.Second

const (
	// maxPauseFile bounds the request file, which holds three short fields.
	maxPauseFile = 4096

	// untilResumed is the pause end of a pause that lasts until it is resumed.
	untilResumed = math.MaxInt64
)

// Pause asks one running RTP to stop scanning. Until is zero for a pause that
// lasts until it is resumed. PID names the RTP the request is for, so a request
// left for a process that has gone is never applied to its successor.
type Pause struct {
	PID   int       `json:"pid"`
	Until time.Time `json:"until"`
	By    string    `json:"by"`
}

// Untimed reports whether the request lasts until it is resumed: no end, or one
// too far away to be a real time.
func (p Pause) Untimed(now time.Time) bool {
	return p.Until.IsZero() || p.Until.After(now.AddDate(100, 0, 0))
}

// PausePath is where a pause request is left for RTP. Removing the file resumes.
func PausePath(cfg *config.Config) string { return filepath.Join(runDir(cfg), "rtp.pause.json") }

// WritePause leaves a pause request for the RTP it names.
func WritePause(cfg *config.Config, p Pause) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}

	return util.WriteFileAtomic(PausePath(cfg), raw, 0o644)
}

// ClearPause removes a pause request, which resumes a paused RTP.
func ClearPause(cfg *config.Config) error {
	if err := os.Remove(PausePath(cfg)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	return nil
}

// pauseLookback is how far before a pause a recheck reaches: a file written just
// before it may still have been waiting to be scanned when it began.
const pauseLookback = time.Minute

// readPause reads a request. The state file sits in the same folder, root-owned
// and holding this process's PID, so a link to it must not pass as a request:
// a field a request does not have refuses the file.
func readPause(path string) (Pause, error) {
	var (
		raw json.RawMessage
		p   Pause
	)

	if err := util.ReadTrustedJSON(path, maxPauseFile, &raw); err != nil {
		return p, fmt.Errorf("the pause request cannot be used: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("the pause request is not one: %w", err)
	}

	return p, nil
}

// paused reports whether real-time scanning is on hold at now.
func (r *RTP) paused(now time.Time) bool { return pausedAt(r.pausedUntil.Load(), now) }

// pausedAt is paused for a pause end already read from pausedUntil.
func pausedAt(until int64, now time.Time) bool { return until != 0 && now.UnixNano() < until }

// setPause changes the pause end (0 resumes) and wakes the state publisher.
func (r *RTP) setPause(until int64, by string) {
	if r.pausedUntil.Swap(until) == until {
		return
	}

	switch until {
	case 0:
		log.Info("Real-time protection resumed")
	case untilResumed:
		log.Warn("Real-time protection paused until it is resumed", "by", by)
	default:
		log.Warn("Real-time protection paused", "until", time.Unix(0, until).Format(time.RFC3339), "by", by)
	}

	select {
	case r.poke <- struct{}{}:
	default:
	}
}

// pauseSeen is the file the last poll acted on, so an unchanged request is not
// read again every second. A rewrite is a new file, which tells two requests of
// the same size apart on a file system with coarse timestamps.
type pauseSeen struct {
	mod, size int64
	file      os.FileInfo
}

func (s pauseSeen) same(o pauseSeen) bool {
	return s.mod == o.mod && s.size == o.size && s.file != nil && o.file != nil && os.SameFile(s.file, o.file)
}

// pollPause applies the pause request file, or its absence, and ends a pause
// whose time is up.
func (r *RTP) pollPause(seen *pauseSeen, now time.Time) {
	path := PausePath(r.cfg)

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			*seen = pauseSeen{}
			r.setPause(0, "")
		} else {
			log.Debug("Failed to look for a pause request", "error", err)
		}

		return
	}

	if cur := (pauseSeen{info.ModTime().UnixNano(), info.Size(), info}); !cur.same(*seen) {
		*seen = cur
		r.loadPause(path, now)
	}

	if u := r.pausedUntil.Load(); u != 0 && u != untilResumed && now.UnixNano() >= u {
		r.endPause()
	}
}

// endPause removes a request whose time is up and turns scanning back on.
func (r *RTP) endPause() {
	if err := ClearPause(r.cfg); err != nil {
		log.Warn("Failed to remove the finished pause request", "error", err)
	}

	r.setPause(0, "")
}

// loadPause applies one request. A request that is refused leaves the current
// state alone: only a missing file resumes.
func (r *RTP) loadPause(path string, now time.Time) {
	p, err := readPause(path)
	if err != nil {
		log.Warn("Ignoring a pause request", "error", err)
		return
	}

	if p.PID != os.Getpid() {
		log.Warn("Ignoring a pause request meant for another real-time protector", "pid", p.PID)
		return
	}

	switch {
	case p.Untimed(now):
		r.setPause(untilResumed, p.By)

	case !p.Until.After(now):
		r.endPause()

	default:
		r.setPause(p.Until.UnixNano(), p.By)
	}
}

// watchPause applies pause requests until ctx ends, then removes the request
// file: a pause never outlives the RTP it was made for. When a pause ends, the
// files that changed during it are checked.
func (r *RTP) watchPause(ctx context.Context) {
	var (
		seen  pauseSeen
		since time.Time
	)

	ticker := time.NewTicker(pauseCheck)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			now := time.Now()
			r.pollPause(&seen, now)

			switch on := r.paused(time.Now()); {
			case on && since.IsZero():
				since = now

			case !on && !since.IsZero():
				r.recheck(ctx, since.Add(-pauseLookback))
				since = time.Time{}
			}

		case <-ctx.Done():
			if err := ClearPause(r.cfg); err != nil {
				log.Debug("Failed to remove the pause request", "error", err)
			}

			return
		}
	}
}

// dropLeftoverPause removes a request that was left before this RTP started: a
// restart always begins with protection on.
func (r *RTP) dropLeftoverPause() {
	err := os.Remove(PausePath(r.cfg))

	switch {
	case err == nil:
		log.Info("A pause request from before the restart was dropped; real-time protection is on")

	case !errors.Is(err, fs.ErrNotExist):
		log.Warn("Failed to remove a pause request left from before the start", "error", err)
	}
}
