package clamav

import "io"

// HDBStore holds the whole-file hash signatures of .hdb and .hsb files.
type HDBStore struct{ hashStore }

// NewHDBStore creates a new empty HDBStore.
func NewHDBStore() *HDBStore { return &HDBStore{newHashStore()} }

// LoadHDB parses hash signatures from a reader (content of .hdb or .hsb file).
// Format: HashString:FileSize:MalwareName
// Hash type is auto-detected by length: MD5=32, SHA1=40, SHA256=64.
func (s *HDBStore) LoadHDB(r io.Reader, sourceName string) error {
	return s.load(r, "HDB", sourceName, false)
}
