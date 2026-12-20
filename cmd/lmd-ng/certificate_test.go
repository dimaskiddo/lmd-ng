package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestCertIssueWritesTheThreeFilesAndRefusesToReplaceThem(t *testing.T) {
	env := newCLIEnv(t, "")
	dir := filepath.Join(env.dir, "certs", "clients", "web1")

	r, err := env.reportOf(t, "cert", "issue", "web1")
	if err != nil || r.Verdict == status.Failed {
		t.Fatalf("issue: %+v, %v", r.Items, err)
	}

	for _, name := range []string{"ca.crt", "client.crt", "client.key"} {
		if got := find(t, r, name).Value; got != filepath.Join(dir, name) {
			t.Errorf("%s reported at %q, want %q", name, got, filepath.Join(dir, name))
		}

		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was not written: %v", name, err)
		}
	}

	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(filepath.Join(dir, "client.key")); info.Mode().Perm()&0o077 != 0 {
			t.Errorf("client.key is readable by others: %v", info.Mode())
		}
	}

	if next := find(t, r, "On the other machine"); next.Fix == "" {
		t.Error("the report does not say what to do with the files")
	}

	before, _ := os.ReadFile(filepath.Join(dir, "client.crt"))

	if r, err := env.reportOf(t, "cert", "issue", "web1"); !errors.Is(err, errReported) || r.Headline != "No certificate was issued" {
		t.Fatalf("a second issue: %q, %v; want a refusal", r.Headline, err)
	}

	if now, _ := os.ReadFile(filepath.Join(dir, "client.crt")); string(now) != string(before) {
		t.Error("the refused issue replaced the certificate")
	}

	if r, err := env.reportOf(t, "cert", "issue", "web1", "--force"); err != nil || r.Verdict == status.Failed {
		t.Fatalf("issue --force: %q, %v", r.Headline, err)
	}

	if now, _ := os.ReadFile(filepath.Join(dir, "client.crt")); string(now) == string(before) {
		t.Error("--force kept the old certificate")
	}
}

func TestCertIssueToAnotherFolderAndAnUnusableName(t *testing.T) {
	env := newCLIEnv(t, "")
	out := filepath.Join(env.dir, "handout")

	if r, err := env.reportOf(t, "cert", "issue", "api", "--out", out); err != nil || find(t, r, "client.key").Value != filepath.Join(out, "client.key") {
		t.Fatalf("--out: %+v, %v", r.Items, err)
	}

	r, err := env.reportOf(t, "cert", "issue", "../escape")
	if !errors.Is(err, errReported) {
		t.Fatalf("a name with a path in it: err = %v, items %+v; want a refusal", err, r.Items)
	}

	if _, statErr := os.Stat(filepath.Join(env.dir, "certs", "escape")); statErr == nil {
		t.Error("the name escaped the clients folder")
	}
}

func TestCertListAndRevokeByNameSerialAndFile(t *testing.T) {
	env := newCLIEnv(t, "")

	empty, err := env.reportOf(t, "cert", "list")
	if err != nil || !strings.Contains(find(t, empty, "Clients").Value, "none issued") {
		t.Fatalf("empty list: %+v, %v", empty.Items, err)
	}

	for _, name := range []string{"alpha", "beta", "gamma"} {
		if _, err := env.reportOf(t, "cert", "issue", name); err != nil {
			t.Fatalf("issue %s: %v", name, err)
		}
	}

	list, err := env.reportOf(t, "cert", "list")
	if err != nil || len(list.Items) != 3 {
		t.Fatalf("list: %d items, %v; want 3", len(list.Items), err)
	}

	for _, it := range list.Items {
		if !strings.HasPrefix(it.Value, "accepted until") {
			t.Errorf("%s = %q, want accepted", it.Label, it.Value)
		}
	}

	if r, err := env.reportOf(t, "cert", "revoke", "alpha"); err != nil || find(t, r, "alpha").Value != "revoked" {
		t.Fatalf("revoke by name: %+v, %v", r.Items, err)
	}

	serial := strings.TrimPrefix(find(t, list, "beta").Detail, "serial ")
	if serial == "" {
		t.Fatal("the list shows no serial for beta")
	}

	if r, err := env.reportOf(t, "cert", "revoke", serial); err != nil || find(t, r, "beta").Value != "revoked" {
		t.Fatalf("revoke by serial: %+v, %v", r.Items, err)
	}

	crt := filepath.Join(env.dir, "certs", "clients", "gamma", "client.crt")
	if r, err := env.reportOf(t, "cert", "revoke", crt); err != nil || find(t, r, "gamma").Value != "revoked" {
		t.Fatalf("revoke by file: %+v, %v", r.Items, err)
	}

	after, _ := env.reportOf(t, "cert", "list")
	for _, it := range after.Items {
		if !strings.HasPrefix(it.Value, "revoked") {
			t.Errorf("%s = %q after revoke, want revoked", it.Label, it.Value)
		}
	}

	if r, err := env.reportOf(t, "cert", "revoke", "nobody"); !errors.Is(err, errReported) || r.Headline != "Nothing was revoked" {
		t.Errorf("revoke of an unknown name: %q, %v", r.Headline, err)
	}
}
