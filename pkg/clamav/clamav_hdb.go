package clamav

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// HashEntry represents a single hash-based ClamAV signature entry.
type HashEntry struct {
	Name     string // Malware name
	FileSize int64  // Expected file size, -1 means wildcard (any size)
}

// HDBStore holds all loaded hash signatures from .hdb and .hsb files,
// organized by hash algorithm type for efficient lookup.
type HDBStore struct {
	MD5Hashes    map[string]HashEntry // 32-char hex MD5 → entry
	SHA1Hashes   map[string]HashEntry // 40-char hex SHA1 → entry
	SHA256Hashes map[string]HashEntry // 64-char hex SHA256 → entry
}

// NewHDBStore creates a new empty HDBStore.
func NewHDBStore() *HDBStore {
	return &HDBStore{
		MD5Hashes:    make(map[string]HashEntry),
		SHA1Hashes:   make(map[string]HashEntry),
		SHA256Hashes: make(map[string]HashEntry),
	}
}

// TotalCount returns the total number of hash signatures loaded across all types.
func (s *HDBStore) TotalCount() int {
	return len(s.MD5Hashes) + len(s.SHA1Hashes) + len(s.SHA256Hashes)
}

// LoadHDB parses hash signatures from a reader (content of .hdb or .hsb file).
// Format: HashString:FileSize:MalwareName
// Hash type is auto-detected by length: MD5=32, SHA1=40, SHA256=64.
func (s *HDBStore) LoadHDB(r io.Reader, sourceName string) error {
	loaded, skipped, err := parseHashLines(r, "HDB", sourceName, false, func(hash string, size int64, name string) bool {
		entry := HashEntry{Name: name, FileSize: size}

		switch len(hash) {
		case 32:
			s.MD5Hashes[hash] = entry
		case 40:
			s.SHA1Hashes[hash] = entry
		case 64:
			s.SHA256Hashes[hash] = entry
		default:
			return false
		}

		return true
	})
	if err != nil {
		return fmt.Errorf("error reading HDB signatures from %s: %w", sourceName, err)
	}

	slog.Info("Loaded HDB/HSB signatures",
		"source", sourceName,
		"loaded", loaded,
		"skipped", skipped,
		"md5_count", len(s.MD5Hashes),
		"sha1_count", len(s.SHA1Hashes),
		"sha256_count", len(s.SHA256Hashes))

	return nil
}

// lookupEntry checks a specific hash map for a matching HDB signature.
func (s *HDBStore) lookupEntry(m map[string]HashEntry, hash string, fileSize int64) (HashEntry, bool) {
	entry, ok := m[strings.ToLower(hash)]
	if !ok {
		return HashEntry{}, false
	}

	if entry.FileSize >= 0 && entry.FileSize != fileSize {
		return HashEntry{}, false
	}

	return entry, true
}

// LookupMD5 checks if the given MD5 hash matches a known signature.
func (s *HDBStore) LookupMD5(hash string, fileSize int64) (HashEntry, bool) {
	return s.lookupEntry(s.MD5Hashes, hash, fileSize)
}

// LookupSHA1 checks if the given SHA1 hash matches a known signature.
func (s *HDBStore) LookupSHA1(hash string, fileSize int64) (HashEntry, bool) {
	return s.lookupEntry(s.SHA1Hashes, hash, fileSize)
}

// LookupSHA256 checks if the given SHA256 hash matches a known signature.
func (s *HDBStore) LookupSHA256(hash string, fileSize int64) (HashEntry, bool) {
	return s.lookupEntry(s.SHA256Hashes, hash, fileSize)
}

// removeNames deletes every signature whose name is in names and returns how many.
func (s *HDBStore) removeNames(names map[string]struct{}) int {
	return deleteByName([]map[string]HashEntry{s.MD5Hashes, s.SHA1Hashes, s.SHA256Hashes}, func(e HashEntry) string { return e.Name }, names)
}
