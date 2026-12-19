package status

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/protocol"
)

func remoteEnv() Env {
	env := healthy()
	env.Cfg.Server.RemoteAddress = "10.0.0.5:7890"
	env.LastUpdate = func() time.Time { return time.Time{} } // nothing is stored on this host
	env.DBS = fakeDBS{data: &protocol.StatusData{
		SignatureCounts:     map[string]int{"Total": 500},
		UptimeSeconds:       86400,
		LastUpdateUnix:      now.Add(-2 * time.Hour).Unix(),
		CVDDatabaseVersions: map[string]int{"main.cvd": 62, "daily.cvd": 27000},
	}}

	return env
}

func TestRemoteHostReportsTheServerNotLocalServices(t *testing.T) {
	r := Collect(context.Background(), remoteEnv())

	if it := find(r, "Database server"); it == nil || !strings.HasPrefix(it.Value, "running at 10.0.0.5:7890") {
		t.Errorf("database server item = %+v", it)
	}

	if find(r, "Starts at boot: database server") != nil {
		t.Error("a remote host has no local database server service to report")
	}

	if find(r, "Starts at boot: real-time protection") == nil {
		t.Error("the protector's own service must still be reported")
	}

	if it := find(r, "Last update"); it == nil || it.Severity != Good || it.Value != "2 hours ago" {
		t.Errorf("the server's update time must be used: %+v", it)
	}

	if it := find(r, "ClamAV signatures"); it == nil || !strings.Contains(it.Value, "daily 27000") || !strings.Contains(it.Value, "main 62") {
		t.Errorf("clamav item = %+v", it)
	}

	if r.Verdict != Protected {
		t.Errorf("verdict = %s (%s)", r.Verdict, r.Headline)
	}
}

func TestUnreachableRemoteServerIsExplainedWithoutLocalServiceCommands(t *testing.T) {
	env := remoteEnv()
	env.DBS = fakeDBS{pingErr: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}

	r := Collect(context.Background(), env)
	it := find(r, "Database server")

	if it == nil || it.Severity != Fail {
		t.Fatalf("item = %+v", it)
	}

	if !strings.Contains(it.Why, "10.0.0.5:7890") || !strings.Contains(it.Fix, "7890") || strings.Contains(it.Fix, "service start dbs") {
		t.Errorf("why %q fix %q", it.Why, it.Fix)
	}

	if r.Verdict != NotProtected {
		t.Errorf("verdict = %s", r.Verdict)
	}
}

func TestExplainRemoteCoversTheKindsOfFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		fixHas string
	}{
		"timeout":     {context.DeadlineExceeded, "port 7890"},
		"certificate": {errString("tls: failed to verify certificate: x509: unknown authority"), "cert issue"},
		"missing":     {fmt.Errorf("open client.crt: %w", fs.ErrNotExist), "cert issue"},
		"refused":     {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "port 7890"},
		"reset":       {&net.OpError{Op: "read", Err: syscall.ECONNRESET}, "port 7890"},
		"version":     {errString("DBS error: unknown message type: 14"), "same version"},
		"other":       {errString("boom"), "status --verbose"},
	} {
		_, fix := explainRemote(tc.err, "10.0.0.5:7890")
		if !strings.Contains(fix, tc.fixHas) {
			t.Errorf("%s: fix %q does not mention %q", name, fix, tc.fixHas)
		}
	}
}

func TestServerProblemExplainsForWhereTheServerRuns(t *testing.T) {
	err := &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}

	var local, remote Report

	l := local.ServerProblem("", "Scan", "Database server", "down", Fail, err, "scan")
	r := remote.ServerProblem("10.0.0.5:7890", "Scan", "Database server", "down", Fail, err, "scan")

	if !strings.Contains(l.Fix, "service start dbs") || strings.Contains(r.Fix, "service start dbs") || !strings.Contains(r.Why, "10.0.0.5:7890") {
		t.Errorf("local fix %q, remote why %q fix %q", l.Fix, r.Why, r.Fix)
	}

	if l.Detail != err.Error() || r.Detail != err.Error() {
		t.Error("the technical detail must be kept for --verbose")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
