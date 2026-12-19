package clamav

import "io"

// MDBStore holds the PE section hash signatures of .mdb and .msb files. They
// match individual PE sections rather than whole files.
type MDBStore struct{ hashStore }

// NewMDBStore creates a new empty MDBStore.
func NewMDBStore() *MDBStore { return &MDBStore{newHashStore()} }

// LoadMDB parses PE section hash signatures from a reader (content of .mdb or .msb file).
// Format: PESectionSize:PESectionHash:MalwareName
// Note: The order is reversed compared to HDB (size comes first, then hash).
// Hash type is auto-detected by length: MD5=32, SHA1=40, SHA256=64.
func (s *MDBStore) LoadMDB(r io.Reader, sourceName string) error {
	return s.load(r, "MDB", sourceName, true)
}
