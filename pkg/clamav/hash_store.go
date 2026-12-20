package clamav

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// HashEntry is one hash signature. Size is the size of the whole file (HDB) or
// of the PE section (MDB) it must have; -1 means any size.
type HashEntry struct {
	Name string
	Size int64
}

// hashStore holds hash signatures by algorithm, told apart by the length of
// the hash: MD5=32, SHA1=40, SHA256=64.
type hashStore struct {
	MD5Hashes    map[string]HashEntry
	SHA1Hashes   map[string]HashEntry
	SHA256Hashes map[string]HashEntry
}

func newHashStore() hashStore {
	return hashStore{
		MD5Hashes:    make(map[string]HashEntry),
		SHA1Hashes:   make(map[string]HashEntry),
		SHA256Hashes: make(map[string]HashEntry),
	}
}

// TotalCount returns the total number of signatures loaded across all types.
func (s *hashStore) TotalCount() int {
	return len(s.MD5Hashes) + len(s.SHA1Hashes) + len(s.SHA256Hashes)
}

// load parses one database file; sizeFirst is set for the MDB column order.
func (s *hashStore) load(r io.Reader, kind, sourceName string, sizeFirst bool) error {
	loaded, skipped, err := parseHashLines(r, kind, sourceName, sizeFirst, func(hash string, size int64, name string) bool {
		m := s.byLength(len(hash))
		if m == nil {
			return false
		}

		m[hash] = HashEntry{Name: name, Size: size}

		return true
	})
	if err != nil {
		return fmt.Errorf("error reading %s signatures from %s: %w", kind, sourceName, err)
	}

	slog.Info("Loaded "+kind+" signatures",
		"source", sourceName,
		"loaded", loaded,
		"skipped", skipped)

	return nil
}

// byLength is the map for hashes of n hex characters, or nil for an unknown algorithm.
func (s *hashStore) byLength(n int) map[string]HashEntry {
	switch n {
	case 32:
		return s.MD5Hashes
	case 40:
		return s.SHA1Hashes
	case 64:
		return s.SHA256Hashes
	}

	return nil
}

func (s *hashStore) lookup(m map[string]HashEntry, hash string, size int64) (HashEntry, bool) {
	entry, ok := m[strings.ToLower(hash)]
	if !ok || entry.Size >= 0 && entry.Size != size {
		return HashEntry{}, false
	}

	return entry, true
}

// LookupMD5 checks if the given MD5 hash, of a file or section of this size, is a known signature.
func (s *hashStore) LookupMD5(hash string, size int64) (HashEntry, bool) {
	return s.lookup(s.MD5Hashes, hash, size)
}

// LookupSHA1 is LookupMD5 for SHA-1.
func (s *hashStore) LookupSHA1(hash string, size int64) (HashEntry, bool) {
	return s.lookup(s.SHA1Hashes, hash, size)
}

// LookupSHA256 is LookupMD5 for SHA-256.
func (s *hashStore) LookupSHA256(hash string, size int64) (HashEntry, bool) {
	return s.lookup(s.SHA256Hashes, hash, size)
}

// removeNames deletes every signature whose name is in names and returns how many.
func (s *hashStore) removeNames(names map[string]struct{}) int {
	return deleteByName([]map[string]HashEntry{s.MD5Hashes, s.SHA1Hashes, s.SHA256Hashes}, func(e HashEntry) string { return e.Name }, names)
}
