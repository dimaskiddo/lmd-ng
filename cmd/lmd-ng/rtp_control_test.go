package main

import (
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/rtp"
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
