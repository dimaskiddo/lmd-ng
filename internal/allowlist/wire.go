package allowlist

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// WireMax is the largest encoded allowlist a client may send. A list bigger
// than one protocol frame travels in several.
const WireMax = 16 << 20

// maxWireEntries bounds how many files and signature names one list may hold.
const maxWireEntries = 100000

// ErrTooLarge is returned when an allowlist is bigger than a client may send.
var ErrTooLarge = errors.New("allowlist is too large to send to the database server")

// Wire is the part of the allowlist a client sends to a remote database server
// so that the server applies it to that client's scans.
type Wire struct {
	Files      []WireFile `json:"files,omitempty"`
	Signatures []string   `json:"signatures,omitempty"`
}

// WireFile is one allowed file content.
type WireFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Wire returns what a remote database server needs from the list.
func (d *Data) Wire() Wire {
	w := Wire{Signatures: slices.Clone(d.Signatures)}

	for _, f := range d.Files {
		w.Files = append(w.Files, WireFile{SHA256: f.SHA256, Size: f.Size})
	}

	return w
}

// Empty reports whether the list allows nothing.
func (w Wire) Empty() bool { return len(w.Files) == 0 && len(w.Signatures) == 0 }

// EncodeWire serialises w. A list over WireMax or over the entry limit is refused.
func EncodeWire(w Wire) ([]byte, error) {
	if len(w.Files) > maxWireEntries || len(w.Signatures) > maxWireEntries {
		return nil, ErrTooLarge
	}

	raw, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}

	if len(raw) > WireMax {
		return nil, ErrTooLarge
	}

	return raw, nil
}

// DecodeWire checks a list received from a client and turns it into a Matcher.
// Everything in it is untrusted: hashes, sizes and patterns are validated.
func DecodeWire(payload []byte) (*Matcher, error) {
	if len(payload) > WireMax {
		return nil, ErrTooLarge
	}

	var w Wire
	if err := json.Unmarshal(payload, &w); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}

	if len(w.Files) > maxWireEntries || len(w.Signatures) > maxWireEntries {
		return nil, ErrTooLarge
	}

	m := &Matcher{files: make(map[fileKey]struct{}, len(w.Files)), sigs: make([]string, 0, len(w.Signatures))}

	for _, f := range w.Files {
		if sum, err := hex.DecodeString(f.SHA256); err != nil || len(sum) != 32 || f.Size < 0 {
			return nil, fmt.Errorf("file entry %q is not a SHA-256 and a size", f.SHA256)
		}

		m.files[fileKey{strings.ToLower(f.SHA256), f.Size}] = struct{}{}
	}

	for _, g := range w.Signatures {
		if len(g) > 512 {
			return nil, fmt.Errorf("signature pattern is longer than 512 bytes")
		}

		if _, err := path.Match(g, ""); err != nil {
			return nil, fmt.Errorf("signature pattern %q is invalid: %w", g, err)
		}

		m.sigs = append(m.sigs, g)
	}

	return m, nil
}

// Union answers for every matcher given. It shares them, so it is cheap to
// build for each scan. Nil matchers are skipped.
func Union(ms ...*Matcher) *Matcher {
	var parts []*Matcher

	for _, m := range ms {
		if m != nil {
			parts = append(parts, m)
		}
	}

	switch len(parts) {
	case 0:
		return nil
	case 1:
		return parts[0]
	}

	return &Matcher{also: parts}
}

// Watcher serves the allowlist file and re-reads it when it changes. Version
// changes with every re-read, so a holder can tell its copy is old.
type Watcher struct {
	file string

	mu      sync.Mutex
	seen    bool
	statBad bool // the last stat failed for a reason other than a missing file
	mtime   time.Time
	size    int64
	data    *Data
	version uint64
}

// NewWatcher watches the allowlist at file.
func NewWatcher(file string) *Watcher { return &Watcher{file: file, data: &Data{}} }

// Current returns the list and its version. It costs one stat when nothing
// changed. A file that cannot be read keeps the previous list in force, as the
// database server does.
func (w *Watcher) Current() (*Data, uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()

	info, err := os.Stat(w.file)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			if !w.statBad {
				w.statBad = true
				log.Warn("Could not check the allowlist, keeping the previous one", "error", err)
			}

			return w.data, w.version
		}

		w.statBad = false

		if w.seen {
			w.seen, w.data = false, &Data{}
			w.version++
		}

		return w.data, w.version
	}

	w.statBad = false

	if w.seen && info.ModTime().Equal(w.mtime) && info.Size() == w.size {
		return w.data, w.version
	}

	// Remembered even when the read fails, so a bad file is reported once.
	w.seen, w.mtime, w.size = true, info.ModTime(), info.Size()

	d, err := Load(w.file)
	if err != nil {
		log.Warn("Could not read the allowlist, keeping the previous one", "error", err)
		return w.data, w.version
	}

	w.data = d
	w.version++

	return w.data, w.version
}
