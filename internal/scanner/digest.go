package scanner

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/pkg/clamav"
)

// hashSet selects which whole-file hashes to compute.
type hashSet uint8

const (
	hashMD5 hashSet = 1 << iota
	hashSHA1
	hashSHA256
)

// hashesFor returns the hash algorithms an HDB store has signatures for.
func hashesFor(hdb *clamav.HDBStore) hashSet {
	var w hashSet

	if len(hdb.MD5Hashes) > 0 {
		w |= hashMD5
	}

	if len(hdb.SHA1Hashes) > 0 {
		w |= hashSHA1
	}

	if len(hdb.SHA256Hashes) > 0 {
		w |= hashSHA256
	}

	return w
}

// fileDigests holds the whole-file hashes engines asked for, from one pass.
// Algorithms that were not requested stay empty and never match.
type fileDigests struct {
	md5, sha1, sha256 string
	size              int64
}

// of returns the digest of one algorithm.
func (d fileDigests) of(h hashSet) string {
	switch h {
	case hashMD5:
		return d.md5
	case hashSHA1:
		return d.sha1
	default:
		return d.sha256
	}
}

// computeDigests streams r once through the wanted hashes, checking ctx
// between chunks. With nothing wanted the file is not read at all.
func computeDigests(ctx context.Context, r io.ReadSeeker, want hashSet) (fileDigests, error) {
	if want == 0 {
		return fileDigests{size: streamSize(r)}, nil
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return fileDigests{}, fmt.Errorf("failed to seek reader to start for hash: %w", err)
	}

	var md5H, sha1H, sha256H hash.Hash
	var writers []io.Writer

	if want&hashMD5 != 0 {
		md5H = md5.New()
		writers = append(writers, md5H)
	}

	if want&hashSHA1 != 0 {
		sha1H = sha1.New()
		writers = append(writers, sha1H)
	}

	if want&hashSHA256 != 0 {
		sha256H = sha256.New()
		writers = append(writers, sha256H)
	}

	multi := io.MultiWriter(writers...)

	var size int64
	buf := make([]byte, 32*1024)

	for {
		if err := ctx.Err(); err != nil {
			return fileDigests{}, err
		}

		n, err := r.Read(buf)
		if n > 0 {
			size += int64(n)
			multi.Write(buf[:n])
		}

		if err == io.EOF {
			break
		}

		if err != nil {
			return fileDigests{}, fmt.Errorf("failed to calculate hash: %w", err)
		}
	}

	d := fileDigests{size: size}

	if md5H != nil {
		d.md5 = hex.EncodeToString(md5H.Sum(nil))
	}

	if sha1H != nil {
		d.sha1 = hex.EncodeToString(sha1H.Sum(nil))
	}

	if sha256H != nil {
		d.sha256 = hex.EncodeToString(sha256H.Sum(nil))
	}

	return d, nil
}

// streamSize returns the length of r, or -1 when it cannot be determined.
func streamSize(r io.Seeker) int64 {
	size, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return -1
	}

	return size
}

// readHead reads up to depth bytes from the start of r into one exactly sized
// buffer (reading to the end and growing would leave about as much garbage
// again), and returns them with the length of r, or -1 when it is unknown.
func readHead(r io.ReadSeeker, depth int64) ([]byte, int64, error) {
	size := streamSize(r)

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, size, fmt.Errorf("failed to seek to the start: %w", err)
	}

	n := depth
	if size >= 0 {
		n = min(n, size)
	}

	buf := make([]byte, n)

	got, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, size, err
	}

	return buf[:got], size, nil
}

// hashHit is a whole-file hash signature match.
type hashHit struct {
	name, kind, hash string
}

// lookupHDB checks the file hashes against an HDB store, MD5 first.
func lookupHDB(hdb *clamav.HDBStore, d fileDigests) *hashHit {
	if e, ok := hdb.LookupMD5(d.md5, d.size); ok {
		return &hashHit{e.Name, "md5", d.md5}
	}

	if e, ok := hdb.LookupSHA1(d.sha1, d.size); ok {
		return &hashHit{e.Name, "sha1", d.sha1}
	}

	if e, ok := hdb.LookupSHA256(d.sha256, d.size); ok {
		return &hashHit{e.Name, "sha256", d.sha256}
	}

	return nil
}

// mdbHit is a PE section hash signature match.
type mdbHit struct {
	name, section, hash string
}

// lookupMDB hashes the sections of a PE file and checks them against an MDB
// store. Non-PE files and unparsable PEs yield no hit.
func lookupMDB(ctx context.Context, r io.ReadSeeker, mdb *clamav.MDBStore) (*mdbHit, error) {
	if mdb == nil || mdb.TotalCount() == 0 {
		return nil, nil
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek for MDB lookup: %w", err)
	}

	magic := make([]byte, 512)
	n, _ := io.ReadFull(r, magic)
	if clamav.DetectFileType(magic[:n]) != clamav.NDBTargetPE {
		return nil, nil
	}

	sections, err := ParsePESections(ctx, r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		log.Debug("PE section parsing failed, skipping MDB lookup", "error", err)
		return nil, nil
	}

	for _, sec := range sections {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if sec.MD5 == "" {
			continue // not hashed: past EOF or over the hashing budget
		}

		if e, ok := mdb.LookupMD5(sec.MD5, sec.Size); ok {
			return &mdbHit{e.Name, sec.Name, sec.MD5}, nil
		}

		if e, ok := mdb.LookupSHA1(sec.SHA1, sec.Size); ok {
			return &mdbHit{e.Name, sec.Name, sec.SHA1}, nil
		}

		if e, ok := mdb.LookupSHA256(sec.SHA256, sec.Size); ok {
			return &mdbHit{e.Name, sec.Name, sec.SHA256}, nil
		}
	}

	return nil, nil
}
