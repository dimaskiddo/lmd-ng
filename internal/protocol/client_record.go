package protocol

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	// clientRecordsFile lists the certificates 'cert issue' made, and which of them were revoked.
	clientRecordsFile = "clients.json"

	maxClientRecords = 4 << 20
)

var (
	// ErrNoClientCertificate means no active client certificate matched a name, serial or file.
	ErrNoClientCertificate = errors.New("no active client certificate matches")

	// ErrRemoteHost means a host that uses a remote database server was asked to
	// issue or revoke client certificates; only the server's own host holds the CA.
	ErrRemoteHost = errors.New("this host uses a remote database server and has no CA; run this on the database server")
)

// ClientRecord is one client certificate the server issued or revoked.
type ClientRecord struct {
	Name    string    `json:"name"`
	Serial  string    `json:"serial"`
	Issued  time.Time `json:"issued,omitzero"`
	Expires time.Time `json:"expires,omitzero"`
	Revoked time.Time `json:"revoked,omitzero"`
}

// Active reports whether the certificate is neither revoked nor expired.
func (r ClientRecord) Active(now time.Time) bool {
	return r.Revoked.IsZero() && (r.Expires.IsZero() || now.Before(r.Expires))
}

func recordsPath(cfg *config.Config) string {
	return filepath.Join(certsDirOf(cfg), clientRecordsFile)
}

func readRecords(path string) ([]ClientRecord, error) {
	var recs []ClientRecord

	if err := util.ReadTrustedJSON(path, maxClientRecords, &recs); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	return recs, nil
}

// updateRecords changes the list under the certificate lock, so a concurrent
// issue and revoke cannot undo each other.
func updateRecords(cfg *config.Config, change func([]ClientRecord) ([]ClientRecord, error)) error {
	dir := certsDirOf(cfg)

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create certs directory %s: %w", dir, err)
	}

	unlock, err := util.Lock(filepath.Join(dir, ".generate.lck"), 15*time.Second)
	if err != nil {
		return fmt.Errorf("failed to wait for another process changing the certificates in %s: %w", dir, err)
	}
	defer unlock()

	path := recordsPath(cfg)

	recs, err := readRecords(path)
	if err != nil {
		return err
	}

	if recs, err = change(recs); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(recs, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}

	if err := util.WriteFileAtomic(path, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}

	return nil
}

// ListClientCerts returns every client certificate this server issued or revoked.
func ListClientCerts(cfg *config.Config) ([]ClientRecord, error) {
	if cfg.Server.Remote() {
		return nil, ErrRemoteHost
	}

	return readRecords(recordsPath(cfg))
}

// RevokeClientCert stops the client certificates named by target from being
// accepted: a name (all its active certificates), a serial number, or the path
// of a .crt file, which also covers certificates issued before records were
// kept. The server notices within a second and needs no restart. A certificate
// that was already issued keeps working on a server that never reads the list,
// so revoke on the host that runs DBS.
func RevokeClientCert(cfg *config.Config, target string) ([]ClientRecord, error) {
	if cfg.Server.Remote() {
		return nil, ErrRemoteHost
	}

	own, err := ownSerials(cfg)
	if err != nil {
		return nil, err
	}

	var revoked []ClientRecord

	err = updateRecords(cfg, func(recs []ClientRecord) ([]ClientRecord, error) {
		now := time.Now()

		matches, extra, err := matchTarget(recs, target, now)
		if err != nil {
			return nil, err
		}

		recs = append(recs, extra...)

		for _, i := range matches {
			if slices.Contains(own, recs[i].Serial) {
				return nil, fmt.Errorf("%s is this host's own certificate: revoking it would cut off its real-time protection", recs[i].Name)
			}
		}

		for _, i := range matches {
			recs[i].Revoked = now
			revoked = append(revoked, recs[i])
		}

		return recs, nil
	})
	if err != nil {
		return nil, err
	}

	return revoked, nil
}

// matchTarget finds the active records target names. A certificate file that
// has no record yet is returned in extra, to be added.
func matchTarget(recs []ClientRecord, target string, now time.Time) (matches []int, extra []ClientRecord, err error) {
	if fileTarget(target) {
		rec, err := recordOfFile(target)
		if err != nil {
			return nil, nil, err
		}

		for i, r := range recs {
			if r.Serial != rec.Serial {
				continue
			}

			if !r.Active(now) {
				return nil, nil, fmt.Errorf("%s (%s) is already revoked or expired", r.Name, r.Serial)
			}

			return []int{i}, nil, nil
		}

		return []int{len(recs)}, []ClientRecord{rec}, nil
	}

	serial := strings.ToLower(target)

	for i, r := range recs {
		if r.Active(now) && r.Serial == serial {
			return []int{i}, nil, nil
		}
	}

	for i, r := range recs {
		if r.Active(now) && r.Name == target {
			matches = append(matches, i)
		}
	}

	if len(matches) == 0 {
		return nil, nil, fmt.Errorf("%w %q; run 'lmd-ng cert list' to see them", ErrNoClientCertificate, target)
	}

	return matches, nil, nil
}

// fileTarget tells a path from a name or serial: a bare name must never be
// taken for a file that happens to sit in the current folder.
func fileTarget(target string) bool {
	return strings.ContainsRune(target, filepath.Separator) || strings.HasSuffix(target, ".crt") || strings.HasSuffix(target, ".pem")
}

func recordOfFile(path string) (ClientRecord, error) {
	cert, err := parseCertFile(path)
	if err != nil {
		return ClientRecord{}, err
	}

	return ClientRecord{
		Name:    cert.Subject.CommonName,
		Serial:  serialOf(cert),
		Issued:  cert.NotBefore,
		Expires: cert.NotAfter,
	}, nil
}

func parseCertFile(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate %s: %w", path, err)
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s is not a PEM certificate", path)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid certificate: %w", path, err)
	}

	return cert, nil
}

func serialOf(cert *x509.Certificate) string { return cert.SerialNumber.Text(16) }

// ownSerials are the serial numbers of this host's own server and client
// certificates, which stay out of reach of revoke.
func ownSerials(cfg *config.Config) ([]string, error) {
	serverCert, _, _ := ServerCertPaths(cfg)
	clientCert, _, _ := ClientCertPaths(cfg)

	var serials []string

	for _, path := range []string{serverCert, clientCert} {
		cert, err := parseCertFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, err
		}

		serials = append(serials, serialOf(cert))
	}

	return serials, nil
}
