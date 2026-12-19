// Package allowlist holds what the operator has told LMD-NG to leave alone:
// individual files (by content hash), signature names, and paths for the
// ransomware-activity check.
package allowlist

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// FileEntry allows one exact file content. It is keyed by hash and size, so it
// keeps working when the file moves and stops working when the file changes.
type FileEntry struct {
	ID     string    `json:"id"`
	SHA256 string    `json:"sha256"`
	Size   int64     `json:"size"`
	Path   string    `json:"path"` // where the file was when it was allowed; for people to read
	Added  time.Time `json:"added"`
}

// Data is the allowlist as stored on disk.
type Data struct {
	Files      []FileEntry `json:"files,omitempty"`
	Signatures []string    `json:"signatures,omitempty"`
	BurstPaths []string    `json:"burst_paths,omitempty"`
}

// ErrNotFound is returned by Remove when no entry has the given ID.
var ErrNotFound = errors.New("no allowlist entry with that id")

// Path returns where the allowlist lives.
func Path(cfg *config.Config) string {
	return filepath.Join(cfg.App.BasePath, "allowlist.json")
}

// ErrUntrusted is returned by Load when a root process finds a file that other
// users could have written: an allowlist silences detections, so it must not
// be editable by anyone who could drop malware.
var ErrUntrusted = errors.New("allowlist is not owned by root or is writable by others")

// Load reads the allowlist. A missing file is an empty list.
func Load(file string) (*Data, error) {
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return &Data{}, nil
	}

	if err != nil {
		return nil, fmt.Errorf("failed to read allowlist: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to read allowlist: %w", err)
	}

	if untrusted(info) {
		return nil, fmt.Errorf("%w: %s (fix with chown root and chmod 644)", ErrUntrusted, file)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read allowlist: %w", err)
	}

	var d Data
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("allowlist %s is not valid JSON: %w", file, err)
	}

	return &d, nil
}

// Save writes the allowlist atomically.
func (d *Data) Save(file string) error {
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}

	if err := util.WriteFileAtomic(file, append(raw, '\n'), 0o644); err != nil {
		return fmt.Errorf("failed to write allowlist: %w", err)
	}

	return nil
}

// maxFileSize bounds what Load reads; a real allowlist is a few kilobytes.
const maxFileSize = 16 << 20

// lockStale is how old a lock file must be before it is taken as abandoned.
const lockStale = 30 * time.Second

// Update loads the allowlist, applies change and saves it, all under a lock so
// two `allow` commands cannot lose each other's change.
func Update(file string, change func(d *Data) error) error {
	unlock, err := lock(file + ".lock")
	if err != nil {
		return err
	}
	defer unlock()

	d, err := Load(file)
	if err != nil {
		return err
	}

	if err := change(d); err != nil {
		return err
	}

	return d.Save(file)
}

func lock(lockFile string) (func(), error) {
	deadline := time.Now().Add(10 * time.Second)

	for {
		f, err := os.OpenFile(lockFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()

			return func() { os.Remove(lockFile) }, nil
		}

		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("failed to lock the allowlist: %w", err)
		}

		if info, statErr := os.Stat(lockFile); statErr == nil && time.Since(info.ModTime()) > lockStale {
			os.Remove(lockFile)
			continue
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("another allowlist change is in progress (%s is locked)", lockFile)
		}

		time.Sleep(50 * time.Millisecond)
	}
}

// AddFile allows the content of the regular file at filePath.
func (d *Data) AddFile(filePath string) (FileEntry, error) {
	abs, err := filepath.Abs(filePath)
	if err != nil {
		return FileEntry{}, err
	}

	f, info, err := util.OpenRegular(abs)
	if err != nil {
		return FileEntry{}, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return FileEntry{}, fmt.Errorf("failed to read %s: %w", abs, err)
	}

	entry, _ := d.AddHash(hex.EncodeToString(h.Sum(nil)), info.Size(), abs)

	return entry, nil
}

// AddHash allows content known by its SHA-256 and size. added is false when the
// same content was already allowed.
func (d *Data) AddHash(sum string, size int64, filePath string) (entry FileEntry, added bool) {
	for _, existing := range d.Files {
		if existing.SHA256 == sum && existing.Size == size {
			return existing, false
		}
	}

	entry = FileEntry{ID: sum[:12], SHA256: sum, Size: size, Path: filePath, Added: time.Now().UTC().Truncate(time.Second)}
	d.Files = append(d.Files, entry)

	return entry, true
}

// AddSignature never reports signatures whose name matches glob.
func (d *Data) AddSignature(glob string) error {
	if _, err := path.Match(glob, ""); err != nil || glob == "" {
		return fmt.Errorf("invalid signature pattern %q", glob)
	}

	if !slices.Contains(d.Signatures, glob) {
		d.Signatures = append(d.Signatures, glob)
	}

	return nil
}

// AddBurstPath excludes paths matching glob from ransomware-activity checks.
func (d *Data) AddBurstPath(glob string) error {
	if _, err := util.NewPathMatcher([]string{glob}); err != nil || glob == "" {
		return fmt.Errorf("invalid path pattern %q", glob)
	}

	if !slices.Contains(d.BurstPaths, glob) {
		d.BurstPaths = append(d.BurstPaths, glob)
	}

	return nil
}

// Entry is one line of `allow list`.
type Entry struct{ ID, Kind, Value, Detail string }

// Entries lists everything allowed, with the IDs Remove accepts.
func (d *Data) Entries() []Entry {
	var out []Entry

	for _, f := range d.Files {
		out = append(out, Entry{f.ID, "file", f.Path, fmt.Sprintf("%d bytes, added %s", f.Size, f.Added.Format("2006-01-02"))})
	}

	for _, s := range d.Signatures {
		out = append(out, Entry{"sig:" + s, "signature", s, ""})
	}

	for _, p := range d.BurstPaths {
		out = append(out, Entry{"burst:" + p, "ransomware-check path", p, ""})
	}

	return out
}

// Remove deletes the entry with the given ID, or a file entry whose ID starts
// with it (at least 4 characters, and unique). It returns what was removed.
func (d *Data) Remove(id string) (Entry, error) {
	var matches []Entry

	for _, e := range d.Entries() {
		if e.ID == id || (e.Kind == "file" && len(id) >= 4 && strings.HasPrefix(e.ID, id)) {
			matches = append(matches, e)
		}
	}

	switch len(matches) {
	case 0:
		return Entry{}, ErrNotFound

	case 1:

	default:
		return Entry{}, fmt.Errorf("%q matches %d entries, use more characters", id, len(matches))
	}

	e := matches[0]

	switch e.Kind {
	case "file":
		d.Files = slices.DeleteFunc(d.Files, func(f FileEntry) bool { return f.ID == e.ID })
	case "signature":
		d.Signatures = slices.DeleteFunc(d.Signatures, func(s string) bool { return s == e.Value })
	default:
		d.BurstPaths = slices.DeleteFunc(d.BurstPaths, func(p string) bool { return p == e.Value })
	}

	return e, nil
}

type fileKey struct {
	sha256 string
	size   int64
}

// Matcher answers scan-time questions. It is immutable, so it can be swapped
// in while scans run.
type Matcher struct {
	files map[fileKey]struct{}
	sigs  []string
}

// Matcher builds the scan-time view of the list.
func (d *Data) Matcher() *Matcher {
	m := &Matcher{files: make(map[fileKey]struct{}, len(d.Files)), sigs: slices.Clone(d.Signatures)}

	for _, f := range d.Files {
		m.files[fileKey{f.SHA256, f.Size}] = struct{}{}
	}

	return m
}

// HasFiles reports whether any file is allowed, which is when scans need a SHA-256.
func (m *Matcher) HasFiles() bool { return m != nil && len(m.files) > 0 }

// HasFile reports whether a file with this content is allowed.
func (m *Matcher) HasFile(sha256 string, size int64) bool {
	if m == nil {
		return false
	}

	_, ok := m.files[fileKey{sha256, size}]

	return ok
}

// IgnoresSignature reports whether a signature name is allowed.
func (m *Matcher) IgnoresSignature(name string) bool {
	if m == nil {
		return false
	}

	for _, glob := range m.sigs {
		if ok, _ := path.Match(glob, name); ok {
			return true
		}
	}

	return false
}
