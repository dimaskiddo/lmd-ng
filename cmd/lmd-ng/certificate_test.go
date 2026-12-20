package main

import (
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func TestClientCertificateListShowsAcceptedFirst(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	recs := []protocol.ClientRecord{
		{Name: "gone", Serial: "1", Issued: now.AddDate(-1, 0, 0), Expires: now.AddDate(9, 0, 0), Revoked: now.AddDate(0, -1, 0)},
		{Name: "old", Serial: "2", Issued: now.AddDate(-12, 0, 0), Expires: now.AddDate(-2, 0, 0)},
		{Name: "hook", Serial: "3", Issued: now.AddDate(0, -2, 0), Expires: now.AddDate(10, 0, 0)},
	}

	r := &status.Report{}
	listClients(r, recs, now)

	want := []struct {
		name, value string
		sev         status.Severity
	}{
		{"hook", "accepted until 2036-12-20", status.Good},
		{"old", "expired 2024-12-20", status.Note},
		{"gone", "revoked 2026-11-20", status.Note},
	}

	if len(r.Items) != len(want) {
		t.Fatalf("rows = %d, want %d", len(r.Items), len(want))
	}

	for i, w := range want {
		if it := r.Items[i]; it.Label != w.name || it.Value != w.value || it.Severity != w.sev {
			t.Errorf("row %d = %q %q %v, want %q %q %v", i, it.Label, it.Value, it.Severity, w.name, w.value, w.sev)
		}
	}
}

func TestClientCertificateListWithNoneSaysSo(t *testing.T) {
	r := &status.Report{}
	listClients(r, nil, time.Now())

	if len(r.Items) != 1 || r.Items[0].Severity != status.Note {
		t.Fatalf("rows = %+v, want one note", r.Items)
	}
}
