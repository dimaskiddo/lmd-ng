package protocol

import (
	"crypto/x509"
	"os"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// revocationCheckEvery bounds how often the list is looked at: a revoked
// certificate stops working within this time, and a busy server stats the file
// once per interval, not once per request.
const revocationCheckEvery = time.Second

// Revocations answers whether a client certificate was revoked. It re-reads the
// list when the file changes. A list that cannot be read keeps the previous one
// in force, so a damaged file does not let revoked clients back in.
type Revocations struct {
	path     string
	interval time.Duration

	mu      sync.Mutex
	checked time.Time
	seen    os.FileInfo
	serials map[string]struct{}
}

// NewRevocations watches the client list of this server's certificates folder.
func NewRevocations(cfg *config.Config) *Revocations {
	return &Revocations{path: recordsPath(cfg), interval: revocationCheckEvery}
}

// Revoked reports whether cert was revoked. A nil Revocations revokes nothing.
func (r *Revocations) Revoked(cert *x509.Certificate) bool {
	if r == nil || cert == nil {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.refresh()

	_, revoked := r.serials[serialOf(cert)]

	return revoked
}

func (r *Revocations) refresh() {
	if time.Since(r.checked) < r.interval {
		return
	}

	r.checked = time.Now()

	info, err := os.Stat(r.path)
	if err != nil {
		if os.IsNotExist(err) {
			r.seen, r.serials = nil, nil
		} else {
			log.Warn("Could not check the client certificate list, keeping the previous one", "error", err)
		}

		return
	}

	if r.seen != nil && os.SameFile(r.seen, info) && r.seen.ModTime().Equal(info.ModTime()) && r.seen.Size() == info.Size() {
		return
	}

	// Remembered even when the read fails, so a bad file is reported once.
	r.seen = info

	recs, err := readRecords(r.path)
	if err != nil {
		log.Warn("Could not read the client certificate list, keeping the previous one", "error", err)
		return
	}

	r.serials = make(map[string]struct{}, len(recs))

	for _, rec := range recs {
		if !rec.Revoked.IsZero() {
			r.serials[rec.Serial] = struct{}{}
		}
	}
}
