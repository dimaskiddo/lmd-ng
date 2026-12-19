package throttle

import (
	"context"
	"errors"
	"testing"
	"time"
)

func gateWithLoad(max float64, cores int, load func() (float64, error)) *Gate {
	return &Gate{maxPerCore: max, cores: cores, readLoad: load}
}

func TestWaitReturnsImmediatelyWhenQuietOrDisabled(t *testing.T) {
	quiet := gateWithLoad(1.5, 4, func() (float64, error) { return 1.0, nil })
	if d := quiet.Wait(context.Background()); d > 100*time.Millisecond {
		t.Errorf("quiet machine waited %v", d)
	}

	disabled := gateWithLoad(0, 4, func() (float64, error) { return 99, nil })
	if d := disabled.Wait(context.Background()); d != 0 {
		t.Errorf("disabled gate waited %v", d)
	}

	var nilGate *Gate
	if d := nilGate.Wait(context.Background()); d != 0 {
		t.Errorf("nil gate waited %v", d)
	}

	unavailable := gateWithLoad(1.5, 4, func() (float64, error) { return 0, errors.New("no /proc") })
	if d := unavailable.Wait(context.Background()); d > 100*time.Millisecond {
		t.Errorf("unreadable load average must not block, waited %v", d)
	}
}

func TestWaitHoldsWhileBusyAndReleasesWhenLoadDrops(t *testing.T) {
	calls := 0
	g := gateWithLoad(1.5, 2, func() (float64, error) {
		calls++
		if calls < 3 {
			return 8, nil
		}
		return 0.1, nil
	})

	waited := g.Wait(context.Background())
	if waited < pollInterval {
		t.Errorf("busy gate released after %v, want at least one poll interval", waited)
	}
	if waited > 5*time.Second {
		t.Errorf("gate did not release once load dropped: %v", waited)
	}
}

func TestWaitStopsOnContextCancel(t *testing.T) {
	g := gateWithLoad(1.5, 1, func() (float64, error) { return 50, nil })

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	if d := g.Wait(ctx); d > 2*time.Second {
		t.Errorf("Wait ignored the cancelled context: %v", d)
	}
}

func TestWaitUpToHonoursTheShorterCap(t *testing.T) {
	g := gateWithLoad(1.5, 1, func() (float64, error) { return 50, nil })

	if d := g.WaitUpTo(context.Background(), 600*time.Millisecond); d > 3*time.Second {
		t.Errorf("waited %v on a 600ms cap", d)
	}
}

func TestParseLoadAvg(t *testing.T) {
	if v, err := parseLoadAvg("0.52 0.40 0.31 1/411 12345\n"); err != nil || v != 0.52 {
		t.Errorf("got %v %v", v, err)
	}

	for _, bad := range []string{"", "  \n", "x 1 2"} {
		if _, err := parseLoadAvg(bad); err == nil {
			t.Errorf("%q parsed without error", bad)
		}
	}
}
