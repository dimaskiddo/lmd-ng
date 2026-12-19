package clamav

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// MDBEntry represents a single PE section hash signature from .mdb/.msb files.
type MDBEntry struct {
	Name        string // Malware name
	SectionSize int64  // Expected PE section size
}

// MDBStore holds all loaded PE section hash signatures from .mdb and .msb files.
// These signatures match against individual PE sections rather than entire files.
type MDBStore struct {
	MD5Hashes    map[string]MDBEntry // MD5Hashes maps PE section MD5 hashes to their entries.
	SHA1Hashes   map[string]MDBEntry // SHA1Hashes maps PE section SHA1 hashes to their entries.
	SHA256Hashes map[string]MDBEntry // SHA256Hashes maps PE section SHA256 hashes to their entries.
}

// NewMDBStore creates a new empty MDBStore.
func NewMDBStore() *MDBStore {
	return &MDBStore{
		MD5Hashes:    make(map[string]MDBEntry),
		SHA1Hashes:   make(map[string]MDBEntry),
		SHA256Hashes: make(map[string]MDBEntry),
	}
}

// TotalCount returns the total number of MDB signatures loaded across all types.
func (s *MDBStore) TotalCount() int {
	return len(s.MD5Hashes) + len(s.SHA1Hashes) + len(s.SHA256Hashes)
}

// lookupEntry checks a specific hash map for a matching MDB signature.
func (s *MDBStore) lookupEntry(m map[string]MDBEntry, hash string, sectionSize int64) (MDBEntry, bool) {
	entry, ok := m[strings.ToLower(hash)]
	if !ok {
		return MDBEntry{}, false
	}

	// Check section size if the signature specifies one (-1 = wildcard, matches any size)
	if entry.SectionSize >= 0 && entry.SectionSize != sectionSize {
		return MDBEntry{}, false
	}

	return entry, true
}

// LookupMD5 checks if the given MD5 hash matches a known PE section signature.
func (s *MDBStore) LookupMD5(hash string, sectionSize int64) (MDBEntry, bool) {
	return s.lookupEntry(s.MD5Hashes, hash, sectionSize)
}

// LookupSHA1 checks if the given SHA1 hash matches a known PE section signature.
func (s *MDBStore) LookupSHA1(hash string, sectionSize int64) (MDBEntry, bool) {
	return s.lookupEntry(s.SHA1Hashes, hash, sectionSize)
}

// LookupSHA256 checks if the given SHA256 hash matches a known PE section signature.
func (s *MDBStore) LookupSHA256(hash string, sectionSize int64) (MDBEntry, bool) {
	return s.lookupEntry(s.SHA256Hashes, hash, sectionSize)
}

// LoadMDB parses PE section hash signatures from a reader (content of .mdb or .msb file).
// Format: PESectionSize:PESectionHash:MalwareName
// Note: The order is reversed compared to HDB (size comes first, then hash).
// Hash type is auto-detected by length: MD5=32, SHA1=40, SHA256=64.
func (s *MDBStore) LoadMDB(r io.Reader, sourceName string) error {
	loaded, skipped, err := parseHashLines(r, "MDB", sourceName, true, func(hash string, size int64, name string) bool {
		entry := MDBEntry{Name: name, SectionSize: size}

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
		return fmt.Errorf("error reading MDB signatures from %s: %w", sourceName, err)
	}

	slog.Info("Loaded ClamAV MDB/MSB signatures",
		"source", sourceName,
		"loaded", loaded,
		"skipped", skipped)

	return nil
}

// removeNames deletes every signature whose name is in names and returns how many.
func (s *MDBStore) removeNames(names map[string]struct{}) int {
	return deleteByName([]map[string]MDBEntry{s.MD5Hashes, s.SHA1Hashes, s.SHA256Hashes}, func(e MDBEntry) string { return e.Name }, names)
}
