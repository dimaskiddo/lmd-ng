//go:build !windows

package service

import (
	"fmt"
	"os"

	kservice "github.com/kardianos/service"
)

var customLaunchdConfig = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Disabled</key>
	<false/>
	{{- if .EnvVars}}
	<key>EnvironmentVariables</key>
	<dict>
		{{- range $k, $v := .EnvVars}}
		<key>{{html $k}}</key>
		<string>{{html $v}}</string>
		{{- end}}
	</dict>
	{{- end}}
	<key>KeepAlive</key>
	<{{bool .KeepAlive}}/>
	<key>Label</key>
	<string>{{html .Name}}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{{html .Path}}</string>
		{{- if .Config.Arguments}}
		{{- range .Config.Arguments}}
		<string>{{html .}}</string>
		{{- end}}
	{{- end}}
	</array>
	{{- if .ChRoot}}
	<key>RootDirectory</key>
	<string>{{html .ChRoot}}</string>
	{{- end}}
	<key>RunAtLoad</key>
	<{{bool .RunAtLoad}}/>
	<key>SessionCreate</key>
	<{{bool .SessionCreate}}/>
	{{- if .StandardErrorPath}}
	<key>StandardErrorPath</key>
	<string>{{html .StandardErrorPath}}</string>
	{{- end}}
	{{- if .StandardOutPath}}
	<key>StandardOutPath</key>
	<string>{{html .StandardOutPath}}</string>
	{{- end}}
	{{- if .UserName}}
	<key>UserName</key>
	<string>{{html .UserName}}</string>
	{{- end}}
	{{- if .WorkingDirectory}}
	<key>WorkingDirectory</key>
	<string>{{html .WorkingDirectory}}</string>
	{{- end}}
	<key>SoftResourceLimits</key>
	<dict>
		<key>NumberOfFiles</key>
		<integer>8192000</integer>
	</dict>
	<key>HardResourceLimits</key>
	<dict>
		<key>NumberOfFiles</key>
		<integer>8192000</integer>
	</dict>
</dict>
</plist>`

// systemdUnit is kardianos/service's stock systemd unit plus resource limits:
// a protector must not compete with the workloads it protects, and the
// scanner is happy to run late. CPUWeight needs systemd 232 or newer; older
// versions ignore the line.
//
// LimitCORE=0 keeps a crash from writing the quarantine key into a core file.
// The limits are literal lines because kardianos only reads an integer
// LimitNOFILE option and ignores LimitCORE and the other Limit* options.
const systemdUnit = `[Unit]
Description={{.Description}}
ConditionFileIsExecutable={{.Path|cmdEscape}}
{{range $i, $dep := .Dependencies}}
{{$dep}} {{end}}

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart={{.Path|cmdEscape}}{{range .Arguments}} {{.|cmd}}{{end}}
{{if .ChRoot}}RootDirectory={{.ChRoot|cmd}}{{end}}
{{if .WorkingDirectory}}WorkingDirectory={{.WorkingDirectory|cmdEscape}}{{end}}
{{if .UserName}}User={{.UserName}}{{end}}
{{if .ReloadSignal}}ExecReload=/bin/kill -{{.ReloadSignal}} "$MAINPID"{{end}}
{{if .PIDFile}}PIDFile={{.PIDFile|cmd}}{{end}}
{{if and .LogOutput .HasOutputFileSupport -}}
StandardOutput=file:{{.LogDirectory}}/{{.Name}}.out
StandardError=file:{{.LogDirectory}}/{{.Name}}.err
{{- end}}
LimitNOFILE=infinity
LimitCORE=0
{{if .Restart}}Restart={{.Restart}}{{end}}
{{if .SuccessExitStatus}}SuccessExitStatus={{.SuccessExitStatus}}{{end}}
RestartSec=120
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
CPUWeight=50
EnvironmentFile=-/etc/sysconfig/{{.Name}}

{{range $k, $v := .EnvVars -}}
Environment={{$k}}={{$v}}
{{end -}}

[Install]
WantedBy=multi-user.target
`

// applyPlatformConfig applies Unix-specific settings to the service Config.
func applyPlatformConfig(cfg *kservice.Config) {
	cfg.UserName = ""

	cfg.Option = kservice.KeyValue{
		"Restart":       "always",
		"KeepAlive":     true,
		"RunAtLoad":     true,
		"LaunchdConfig": customLaunchdConfig,
		"SystemdScript": systemdUnit,
	}
}

// CheckPrivilege verifies the process is running as root (UID 0).
func CheckPrivilege() error {
	if os.Getuid() != 0 {
		return fmt.Errorf("%w (current UID: %d)", ErrInsufficientPrivilege, os.Getuid())
	}

	return nil
}

// serviceDependencies orders a component after the installed services it
// needs. Wants= keeps it startable when that service is later removed or
// stopped. Only systemd takes these as unit lines; other managers get none.
func serviceDependencies(comp Component, remote bool) []string {
	if kservice.ChosenSystem().String() != "linux-systemd" {
		return nil
	}

	var lines []string
	for _, dep := range RequiredServices(comp, remote) {
		unit := ServiceName(dep) + ".service"
		lines = append(lines, "Wants="+unit, "After="+unit)
	}

	return lines
}
