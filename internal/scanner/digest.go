package scanner

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/pkg/clamav"
)

// fileDigests holds the whole-file hashes every hash engine needs, from one pass.
type fileDigests struct {
	md5, sha1, sha256 string
	size              int64
}

// computeDigests streams r once through MD5, SHA1 and SHA256, checking ctx
// between chunks.
func computeDigests(ctx context.Context, r io.ReadSeeker) (fileDigests, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return fileDigests{}, fmt.Errorf("failed to seek reader to start for hash: %w", err)
	}

	md5H, sha1H, sha256H := md5.New(), sha1.New(), sha256.New()
	multi := io.MultiWriter(md5H, sha1H, sha256H)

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

	return fileDigests{
		md5:    hex.EncodeToString(md5H.Sum(nil)),
		sha1:   hex.EncodeToString(sha1H.Sum(nil)),
		sha256: hex.EncodeToString(sha256H.Sum(nil)),
		size:   size,
	}, nil
}

// streamSize returns the length of r, or -1 when it cannot be determined.
func streamSize(r io.Seeker) int64 {
	size, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return -1
	}

	return size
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
		return nil, nil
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
