package protocol

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func newCA(t *testing.T) (*config.Config, string) {
	t.Helper()

	dir := t.TempDir()
	cfg := certConfig(dir)

	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	return cfg, dir
}

// issue makes a client certificate and returns the path of its .crt.
func issue(t *testing.T, cfg *config.Config, dir, name string) string {
	t.Helper()

	out := filepath.Join(dir, "issued", name)
	if _, err := IssueClientCert(cfg, name, out, false); err != nil {
		t.Fatal(err)
	}

	return filepath.Join(out, clientCertFile)
}

func active(t *testing.T, cfg *config.Config) map[string]bool {
	t.Helper()

	recs, err := ListClientCerts(cfg)
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]bool{}
	for _, r := range recs {
		got[r.Name] = r.Active(time.Now())
	}

	return got
}

func TestIssueRecordsTheCertificate(t *testing.T) {
	cfg, dir := newCA(t)
	crt := issue(t, cfg, dir, "web01")

	recs, err := ListClientCerts(cfg)
	if err != nil || len(recs) != 1 {
		t.Fatalf("records = %v, %v", recs, err)
	}

	cert, err := parseCertFile(crt)
	if err != nil {
		t.Fatal(err)
	}

	if recs[0].Name != "web01" || recs[0].Serial != serialOf(cert) || !recs[0].Active(time.Now()) {
		t.Errorf("record = %+v, want an active web01 with serial %s", recs[0], serialOf(cert))
	}

	if info, err := os.Stat(filepath.Join(dir, "certs", clientRecordsFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("clients.json = %v, %v, want mode 600", info, err)
	}
}

func TestRevokeByNameSerialAndFile(t *testing.T) {
	cfg, dir := newCA(t)
	issue(t, cfg, dir, "a")
	issue(t, cfg, dir, "b")
	crtC := issue(t, cfg, dir, "c")

	if got, err := RevokeClientCert(cfg, "a"); err != nil || len(got) != 1 || got[0].Name != "a" {
		t.Fatalf("revoke a = %v, %v", got, err)
	}

	recs, _ := ListClientCerts(cfg)

	var serialB string

	for _, r := range recs {
		if r.Name == "b" {
			serialB = r.Serial
		}
	}

	if _, err := RevokeClientCert(cfg, strings.ToUpper(serialB)); err != nil {
		t.Fatalf("revoke by serial: %v", err)
	}

	if _, err := RevokeClientCert(cfg, crtC); err != nil {
		t.Fatalf("revoke by file: %v", err)
	}

	for name, on := range active(t, cfg) {
		if on {
			t.Errorf("%s is still active", name)
		}
	}

	if _, err := RevokeClientCert(cfg, "a"); !errors.Is(err, ErrNoClientCertificate) {
		t.Errorf("revoking twice: err = %v, want ErrNoClientCertificate", err)
	}

	if _, err := RevokeClientCert(cfg, crtC); err == nil || !strings.Contains(err.Error(), "already revoked") {
		t.Errorf("revoking a revoked file: err = %v", err)
	}
}

func TestRevokeByFileCoversACertificateWithoutARecord(t *testing.T) {
	cfg, dir := newCA(t)
	crt := issue(t, cfg, dir, "old")

	if err := os.Remove(filepath.Join(dir, "certs", clientRecordsFile)); err != nil {
		t.Fatal(err)
	}

	got, err := RevokeClientCert(cfg, crt)
	if err != nil || len(got) != 1 || got[0].Name != "old" {
		t.Fatalf("revoke = %v, %v", got, err)
	}

	if on, ok := active(t, cfg)["old"]; !ok || on {
		t.Errorf("old should be listed as revoked, got active=%v listed=%v", on, ok)
	}
}

func TestRevokeRefusesThisHostsOwnCertificates(t *testing.T) {
	cfg, dir := newCA(t)
	certs := filepath.Join(dir, "certs")

	for _, f := range []string{clientCertFile, serverCertFile} {
		if _, err := RevokeClientCert(cfg, filepath.Join(certs, f)); err == nil || !strings.Contains(err.Error(), "own certificate") {
			t.Errorf("%s: err = %v, want a refusal", f, err)
		}
	}

	if recs, _ := ListClientCerts(cfg); len(recs) != 0 {
		t.Errorf("a refused revoke left records: %v", recs)
	}
}

func TestRevokeNeedsTheCA(t *testing.T) {
	cfg, _ := newCA(t)
	cfg.Server.RemoteAddress = "10.0.0.5:7890"

	if _, err := RevokeClientCert(cfg, "a"); !errors.Is(err, ErrRemoteHost) {
		t.Errorf("revoke on a remote client: err = %v, want ErrRemoteHost", err)
	}

	if _, err := ListClientCerts(cfg); !errors.Is(err, ErrRemoteHost) {
		t.Errorf("list on a remote client: err = %v, want ErrRemoteHost", err)
	}
}

func TestRevocationsFollowTheFile(t *testing.T) {
	cfg, dir := newCA(t)
	crt := issue(t, cfg, dir, "hook")

	cert, err := parseCertFile(crt)
	if err != nil {
		t.Fatal(err)
	}

	r := NewRevocations(cfg)
	r.interval = 0

	if r.Revoked(cert) {
		t.Fatal("a fresh certificate is revoked")
	}

	if _, err := RevokeClientCert(cfg, "hook"); err != nil {
		t.Fatal(err)
	}

	if !r.Revoked(cert) {
		t.Fatal("the revocation was not noticed")
	}

	path := filepath.Join(dir, "certs", clientRecordsFile)

	if err := os.WriteFile(path, []byte("{ not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if !r.Revoked(cert) {
		t.Error("a damaged list let a revoked client back in")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	if r.Revoked(cert) {
		t.Error("with no list nothing is revoked")
	}

	var none *Revocations
	if none.Revoked(cert) {
		t.Error("a nil list revokes nothing")
	}
}
