//go:build !windows

package service

import (
	"strings"
	"testing"
	"text/template"

	kservice "github.com/kardianos/service"
)

func TestSystemdUnitHasResourceLimitsAndDependencies(t *testing.T) {
	funcs := template.FuncMap{
		"cmd":       func(s string) string { return s },
		"cmdEscape": func(s string) string { return s },
	}

	tpl, err := template.New("").Funcs(funcs).Parse(systemdUnit)
	if err != nil {
		t.Fatalf("unit template does not parse: %v", err)
	}

	cfg := buildServiceConfig("/usr/local/bin/lmd-ng", ComponentRTP, "", "", false)
	data := struct {
		*kservice.Config
		Path                  string
		HasOutputFileSupport  bool
		ReloadSignal, PIDFile string
		Restart               string
		SuccessExitStatus     string
		LogOutput             bool
		LogDirectory          string
	}{Config: cfg, Path: "/usr/local/bin/lmd-ng", Restart: "always"}

	// Dependencies are only unit lines under systemd.
	data.Dependencies = []string{"Requires=lmd-ng-dbs.service", "After=lmd-ng-dbs.service"}

	var out strings.Builder
	if err := tpl.Execute(&out, data); err != nil {
		t.Fatalf("unit template does not render: %v", err)
	}

	for _, want := range []string{"LimitNOFILE=infinity", "LimitCORE=0", "Nice=10", "IOSchedulingClass=best-effort", "IOSchedulingPriority=7", "CPUWeight=50",
		"Requires=lmd-ng-dbs.service", "Restart=always", "ExecStart=/usr/local/bin/lmd-ng daemon rtp --service"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("unit is missing %q:\n%s", want, out.String())
		}
	}

	if cfg.Option["SystemdScript"] != systemdUnit {
		t.Error("the custom unit is not passed to the service manager")
	}
}
