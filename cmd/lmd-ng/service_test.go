package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func TestServiceCmdArgValidation(t *testing.T) {
	cases := []struct {
		sub, arg string
		ok       bool
	}{
		{"install", "atp", false},
		{"start", "atp", false},
		{"restart", "atp", false},
		{"stop", "atp", true},
		{"uninstall", "atp", true},
		{"uninstall", "dbs", true},
		{"install", "rtp", true},
		{"start", "bogus", false},
	}

	root := serviceCmd()
	for _, c := range cases {
		sub, _, err := root.Find([]string{c.sub})
		if err != nil {
			t.Fatalf("find %s: %v", c.sub, err)
		}

		if err := sub.ValidateArgs([]string{c.arg}); (err == nil) != c.ok {
			t.Errorf("%s %s: ok=%v, err=%v", c.sub, c.arg, c.ok, err)
		}
	}
}

func TestRunServiceActionReportsEachComponentAndStopsOnAFailure(t *testing.T) {
	comps := []service.Component{service.ComponentDBS, service.ComponentRTP}

	for name, tc := range map[string]struct {
		do       func(service.Component) error
		values   []string
		verdict  status.Verdict
		headline string
	}{
		"all done": {
			do:       func(service.Component) error { return nil },
			values:   []string{"started", "started"},
			verdict:  status.Succeeded,
			headline: "Services started",
		},
		"not installed is skipped": {
			do:       func(service.Component) error { return fmt.Errorf("x: %w", service.ErrServiceNotInstalled) },
			values:   []string{"not installed, skipped", "not installed, skipped"},
			verdict:  status.Succeeded,
			headline: "Services started",
		},
		"already installed is skipped": {
			do:       func(service.Component) error { return service.ErrServiceAlreadyInstalled },
			values:   []string{"already installed, skipped", "already installed, skipped"},
			verdict:  status.Succeeded,
			headline: "Services started",
		},
		"a remote host stops the run": {
			do:       func(service.Component) error { return errRemoteHost },
			values:   []string{"not installed here"},
			verdict:  status.Failed,
			headline: "Service start failed",
		},
		"any other error stops the run": {
			do: func(c service.Component) error {
				if c == service.ComponentDBS {
					return nil
				}

				return errors.New("access denied")
			},
			values:   []string{"started", "could not be started"},
			verdict:  status.Failed,
			headline: "Service start failed",
		},
	} {
		var r status.Report

		runServiceAction(&r, nil, "start", "started", comps, tc.do)

		var got []string
		for _, it := range r.Items {
			got = append(got, it.Value)
		}

		if !slices.Equal(got, tc.values) || r.Verdict != tc.verdict || r.Headline != tc.headline {
			t.Errorf("%s: values %v, verdict %q, headline %q; want %v, %q, %q", name, got, r.Verdict, r.Headline, tc.values, tc.verdict, tc.headline)
		}
	}
}

func TestResolveComponentsOrderAndRemoteHosts(t *testing.T) {
	useConfig(t, "app:\n  base_path: {dir}\n")

	dbs, rtp := service.ComponentDBS, service.ComponentRTP

	if got := resolveComponents([]string{"rtp"}, true); !slices.Equal(got, []service.Component{rtp}) {
		t.Errorf("a named component = %v", got)
	}

	if got := resolveComponents(nil, false); !slices.Equal(got, []service.Component{dbs, rtp}) {
		t.Errorf("start order = %v, want dbs then rtp", got)
	}

	stop := resolveComponents(nil, true)
	if len(stop) < 2 || stop[0] != rtp || stop[1] != dbs {
		t.Errorf("stop order = %v, want rtp then dbs first", stop)
	}

	useConfig(t, "app:\n  base_path: {dir}\nserver:\n  remote_address: 127.0.0.1:1\n")

	if got := resolveComponents(nil, false); !slices.Equal(got, []service.Component{rtp}) {
		t.Errorf("a remote host starts %v, want only rtp", got)
	}

	want := []service.Component{rtp}
	if service.IsServiceInstalled(dbs) {
		want = append(want, dbs)
	}

	if service.IsServiceInstalled(service.ComponentATP) {
		want = append(want, service.ComponentATP)
	}

	if got := resolveComponents(nil, true); !slices.Equal(got, want) {
		t.Errorf("a remote host stops %v, want %v", got, want)
	}
}

func TestServiceInstallOfTheDatabaseServerIsRefusedOnARemoteHost(t *testing.T) {
	env := newCLIEnv(t, "")

	raw, _ := os.ReadFile(env.cfgPath)
	body := strings.Replace(string(raw), "server:\n", "server:\n  remote_address: 127.0.0.1:1\n", 1)

	if err := os.WriteFile(env.cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "service", "install", "dbs")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want the reported failure", err)
	}

	if it := find(t, r, "DBS"); it.Value != "not installed here" || !strings.Contains(it.Fix, "remove server.remote_address") {
		t.Errorf("item = %+v", it)
	}
}

func TestServiceStopOfALeftoverServiceThatIsNotThereIsSkipped(t *testing.T) {
	if service.IsServiceInstalled(service.ComponentATP) {
		t.Skip("an ATP service is installed on this machine; the test would stop it")
	}

	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "service", "stop", "atp")
	if err != nil || find(t, r, "ATP").Value != "not installed, skipped" || r.Headline != "Services stopped" {
		t.Errorf("stop atp: %v, %q, %+v", err, r.Headline, r.Items)
	}
}

func TestServiceCommandRefusesAComponentItDoesNotKnow(t *testing.T) {
	env := newCLIEnv(t, "")

	for _, args := range [][]string{{"service", "start", "atp"}, {"service", "stop", "nope"}, {"service", "install", "dbs", "rtp"}} {
		var usage usageError

		if _, err := env.runCLI(t, args...); err == nil || !errors.As(err, &usage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
}
