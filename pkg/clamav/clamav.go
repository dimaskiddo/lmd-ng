// Package clamav reads ClamAV signature databases (CVD and CLD archives, and
// the HDB, MDB and NDB signature files) and matches files against them, in pure
// Go. A .cvd is loaded only when its payload matches the header MD5 and
// ClamAV's RSA signature of that MD5.
package clamav

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// CVDHeader represents the parsed metadata from a ClamAV .cvd or .cld file header.
type CVDHeader struct {
	Magic        string // Should be "ClamAV-VDB"
	BuildTime    string // Build timestamp string
	Version      int    // Database version number
	NumSigs      int    // Total number of signatures
	FLevel       int    // Minimum functionality level required
	MD5Sum       string // MD5 checksum of the database payload
	DSig         string // Digital signature
	Builder      string // Builder name
	BuildTimeSec int64  // Build time in seconds (epoch)
}

// ClamAVSignatureDB represents the complete in-memory database of ClamAV signatures
// loaded from one or more CVD/CLD files or flat signature files.
type ClamAVSignatureDB struct {
	HDB         *HDBStore            // File hash signatures (.hdb, .hsb)
	MDB         *MDBStore            // PE section hash signatures (.mdb, .msb)
	NDB         *NDBStore            // Body/extended signatures (.ndb)
	CVDVersions map[string]CVDHeader // CVD filename -> parsed header metadata

	// ClamAV ships its own false-positive lists (.fp, .sfp: files that must
	// never be reported) and ignore lists (.ign, .ign2: signature names to
	// drop). The ignore lists are applied once every database is loaded; the
	// false-positive list is asked about each detection.
	fp      map[fpKey]struct{}
	fpKinds [3]bool // MD5, SHA-1, SHA-256 entries exist
	ignored map[string]struct{}
	skipNDB bool

	// FPEntries counts the false-positive hashes; IgnoredRemoved the
	// signatures the ignore lists took out.
	FPEntries, IgnoredRemoved int
}

type fpKey struct {
	hash string
	size int64 // -1 matches any size
}

// Option changes how a database directory is loaded.
type Option func(*ClamAVSignatureDB)

// WithoutNDB leaves out body-pattern signatures, which take the most memory.
func WithoutNDB() Option { return func(db *ClamAVSignatureDB) { db.skipNDB = true } }

// sigTypeByExt maps a signature file extension to how it is loaded.
var sigTypeByExt = map[string]string{
	".hdb": "hdb", ".hsb": "hdb",
	".ndb": "ndb",
	".mdb": "mdb", ".msb": "mdb",
	".fp": "fp", ".sfp": "fp",
	".ign": "ign", ".ign2": "ign",
}

// NewClamAVSignatureDB creates a new empty ClamAVSignatureDB.
func NewClamAVSignatureDB() *ClamAVSignatureDB {
	return &ClamAVSignatureDB{
		HDB:         NewHDBStore(),
		MDB:         NewMDBStore(),
		NDB:         NewNDBStore(),
		CVDVersions: make(map[string]CVDHeader),
		fp:          make(map[fpKey]struct{}),
		ignored:     make(map[string]struct{}),
	}
}

// TotalSignatures returns the total number of signatures loaded across all types.
func (db *ClamAVSignatureDB) TotalSignatures() int {
	return db.HDB.TotalCount() + db.MDB.TotalCount() + db.NDB.TotalCount()
}

// LoadFromDirectory loads all ClamAV signature databases from the given directory.
// It searches for .cvd, .cld, and flat signature files (.hdb, .hsb, .ndb, .mdb, .msb).
func LoadFromDirectory(clamAVDir string, opts ...Option) (*ClamAVSignatureDB, error) {
	db := NewClamAVSignatureDB()

	for _, opt := range opts {
		opt(db)
	}

	if _, err := os.Stat(clamAVDir); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("ClamAV database directory does not exist: %s", clamAVDir)
	}

	for _, base := range []string{"main", "daily"} {
		db.loadNewestContainer(clamAVDir, base)
	}

	entries, err := os.ReadDir(clamAVDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read ClamAV directory %s: %w", clamAVDir, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		sigType, isFlatSig := sigTypeByExt[strings.ToLower(filepath.Ext(entry.Name()))]
		if !isFlatSig {
			continue
		}

		flatPath := filepath.Join(clamAVDir, entry.Name())
		slog.Info("Loading "+strings.ToUpper(sigType)+" signatures file", "path", flatPath, "type", sigType)

		file, err := os.Open(flatPath)
		if err != nil {
			slog.Warn("Failed to open signature file, skipping", "path", flatPath, "error", err)
			continue
		}

		if err := db.loadSignatureReader(file, entry.Name(), sigType); err != nil {
			slog.Warn("Failed to load signature file, skipping", "path", flatPath, "error", err)
		}

		file.Close()
	}

	db.applyAllowLists()

	slog.Info("Signature database loaded",
		"hdb_total", db.HDB.TotalCount(),
		"mdb_total", db.MDB.TotalCount(),
		"ndb_total", db.NDB.TotalCount(),
		"total_signatures", db.TotalSignatures())

	return db, nil
}

// loadNewestContainer loads base.cvd or base.cld, whichever is newer. freshclam
// leaves both after an incremental update and loading both doubles the memory.
func (db *ClamAVSignatureDB) loadNewestContainer(dir, base string) {
	type candidate struct {
		path    string
		version int
	}

	var candidates []candidate

	for _, ext := range []string{".cvd", ".cld"} {
		path := filepath.Join(dir, base+ext)
		if _, err := os.Stat(path); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				slog.Warn("Cannot use ClamAV container", "path", path, "error", err)
			}

			continue
		}

		version := -1

		if hdr, err := ReadCVDHeader(path); err == nil {
			version = hdr.Version
		} else {
			slog.Debug("Unreadable ClamAV container header", "path", path, "error", err)
		}

		candidates = append(candidates, candidate{path, version})
	}

	slices.SortStableFunc(candidates, func(a, b candidate) int { return b.version - a.version })

	for _, c := range candidates {
		slog.Info("Loading ClamAV container", "path", c.path, "version", c.version)

		err := db.loadCVD(c.path)
		if err == nil {
			return
		}

		slog.Warn("Failed to load ClamAV container, skipping", "path", c.path, "error", err)
	}
}

// cvdHeaderSize is the fixed size of the text header in front of a CVD/CLD payload.
const cvdHeaderSize = 512

func readCVDHeader(r io.Reader) (*CVDHeader, error) {
	buf := make([]byte, cvdHeaderSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("failed to read CVD header: %w", err)
	}

	return parseCVDHeader(string(buf))
}

// ReadCVDHeader parses the 512-byte header of a CVD/CLD file.
func ReadCVDHeader(path string) (*CVDHeader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hdr, err := readCVDHeader(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return hdr, nil
}

// VerifyCVD checks that the file starts with a valid header and, when
// authenticate is set (for a .cvd), that the payload matches the header's MD5
// and that ClamAV signed that MD5. That refuses a damaged download and a forged one.
func VerifyCVD(path string, authenticate bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	hdr, err := readCVDHeader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	if !authenticate {
		return nil
	}

	return verifyCVD(f, hdr)
}

// verifyCVD hashes the rest of f, which must be positioned after the header,
// compares it with the header's MD5, and checks ClamAV's signature of that MD5.
func verifyCVD(f io.Reader, hdr *CVDHeader) error {
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("failed to read the database: %w", err)
	}

	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, hdr.MD5Sum) {
		return fmt.Errorf("database is damaged or incomplete: checksum %s does not match the header's %s", got, hdr.MD5Sum)
	}

	return verifyDSig(cvdKey, hdr.MD5Sum, hdr.DSig)
}

// loadCVD loads signatures from a single .cvd or .cld container file.
// The CVD format: 512-byte text header + tar.gz payload. A .cvd must carry
// ClamAV's signature and match its header digest, so a forged or damaged one
// is refused before any of it is loaded. A .cld is built locally by
// ClamAV's updater, so it has no signature to check.
func (db *ClamAVSignatureDB) loadCVD(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open CVD/CLD file %s: %w", filePath, err)
	}
	defer file.Close()

	isCVD := strings.EqualFold(filepath.Ext(filePath), ".cvd")

	cvdHeader, err := readCVDHeader(file)
	if err != nil && (isCVD || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) {
		return fmt.Errorf("failed to read CVD header from %s: %w", filePath, err)
	}

	if err != nil {
		slog.Warn("Failed to parse CVD header, attempting to extract anyway", "path", filePath, "error", err)
	} else {
		slog.Info("CVD header parsed",
			"path", filePath,
			"version", cvdHeader.Version,
			"sigs", cvdHeader.NumSigs,
			"flevel", cvdHeader.FLevel,
			"builder", cvdHeader.Builder)

		if isCVD {
			if err := verifyCVD(file, cvdHeader); err != nil {
				return fmt.Errorf("%s: %w", filePath, err)
			}

			if _, err := file.Seek(cvdHeaderSize, io.SeekStart); err != nil {
				return fmt.Errorf("failed to seek in CVD file %s: %w", filePath, err)
			}
		}
	}

	// The rest of the file is a tar.gz archive; some CLD files hold a plain tar.
	if err := db.extractAndLoadTarGz(file, filePath); err != nil {
		// Only a file that does not start like gzip can be a plain tar. A gzip
		// stream that broke half way has already added signatures; running a
		// second parser over it would add them again.
		if !errors.Is(err, gzip.ErrHeader) {
			return fmt.Errorf("failed to extract CVD/CLD file %s: %w", filePath, err)
		}

		if _, seekErr := file.Seek(cvdHeaderSize, io.SeekStart); seekErr != nil {
			return fmt.Errorf("failed to seek in CVD file %s: %w", filePath, seekErr)
		}

		if err2 := db.extractAndLoadTar(file, filePath); err2 != nil {
			return fmt.Errorf("failed to extract CVD/CLD file %s (tried gzip and plain tar): gzip error: %w, tar error: %w", filePath, err, err2)
		}
	}

	if cvdHeader != nil {
		db.CVDVersions[filepath.Base(filePath)] = *cvdHeader
	}

	return nil
}

// extractAndLoadTarGz decompresses a gzip-compressed tar archive and loads all
// recognized signature files from it into memory.
func (db *ClamAVSignatureDB) extractAndLoadTarGz(r io.Reader, sourcePath string) error {
	gzReader, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer gzReader.Close()

	return db.extractAndLoadTar(gzReader, sourcePath)
}

// extractAndLoadTar reads a tar archive and loads all recognized signature files.
func (db *ClamAVSignatureDB) extractAndLoadTar(r io.Reader, sourcePath string) error {
	tarReader := tar.NewReader(r)

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}

		if err != nil {
			return fmt.Errorf("error reading tar entry from %s: %w", sourcePath, err)
		}

		if header.Typeflag != tar.TypeReg {
			continue
		}

		name := filepath.Base(header.Name)

		sigType, ok := sigTypeByExt[strings.ToLower(filepath.Ext(name))]
		if !ok {
			continue
		}

		sourceName := fmt.Sprintf("%s:%s", filepath.Base(sourcePath), name)
		if err := db.loadSignatureReader(tarReader, sourceName, sigType); err != nil {
			slog.Warn("Failed to load signature file from CVD archive, skipping", "file", name, "cvd", sourcePath, "error", err)
		}
	}

	return nil
}

// loadSignatureReader dispatches signature loading to the appropriate store
// based on the signature type.
func (db *ClamAVSignatureDB) loadSignatureReader(r io.Reader, sourceName, sigType string) error {
	switch sigType {
	case "hdb":
		return db.HDB.LoadHDB(r, sourceName)

	case "ndb":
		if db.skipNDB {
			return nil
		}

		return db.NDB.LoadNDB(r, sourceName)

	case "mdb":
		return db.MDB.LoadMDB(r, sourceName)

	case "fp":
		return db.loadFalsePositives(r, sourceName)

	case "ign":
		return db.loadIgnored(r, sourceName)

	default:
		return fmt.Errorf("unknown signature type: %s", sigType)
	}
}

// parseCVDHeader parses the 512-byte CVD header string.
// Format: ClamAV-VDB:buildtime:version:sigs:flevel:md5:dsig:builder:stime
func parseCVDHeader(headerStr string) (*CVDHeader, error) {
	headerStr = strings.TrimRight(headerStr, "\x00 \n\r\t")

	parts := strings.Split(headerStr, ":")
	if len(parts) < 8 {
		return nil, fmt.Errorf("invalid CVD header: expected at least 8 colon-separated fields, got %d", len(parts))
	}

	if parts[0] != "ClamAV-VDB" {
		return nil, fmt.Errorf("invalid CVD magic: expected 'ClamAV-VDB', got '%s'", parts[0])
	}

	header := &CVDHeader{
		Magic:     parts[0],
		BuildTime: parts[1],
		MD5Sum:    parts[5],
		DSig:      parts[6],
		Builder:   parts[7],
	}

	header.Version = atoiOr(parts[2], 0)
	header.NumSigs = atoiOr(parts[3], 0)
	header.FLevel = atoiOr(parts[4], 0)

	if len(parts) > 8 {
		if v, err := strconv.ParseInt(strings.TrimSpace(parts[8]), 10, 64); err == nil {
			header.BuildTimeSec = v
		}
	}

	return header, nil
}

// loadFalsePositives reads a .fp or .sfp list: "hash:size:name" lines naming
// files that must not be reported by any signature.
func (db *ClamAVSignatureDB) loadFalsePositives(r io.Reader, sourceName string) error {
	loaded, _, err := parseHashLines(r, "FP", sourceName, false, func(hash string, size int64, _ string) bool {
		switch len(hash) {
		case 32:
			db.fpKinds[0] = true
		case 40:
			db.fpKinds[1] = true
		case 64:
			db.fpKinds[2] = true
		default:
			return false
		}

		db.fp[fpKey{hash, size}] = struct{}{}

		return true
	})
	if err != nil {
		return fmt.Errorf("error reading false-positive list %s: %w", sourceName, err)
	}

	slog.Debug("Loaded false-positive list", "source", sourceName, "entries", loaded)

	return nil
}

// FalsePositiveHashes says which digests IsFalsePositive needs: MD5, SHA-1, SHA-256.
func (db *ClamAVSignatureDB) FalsePositiveHashes() (md5, sha1, sha256 bool) {
	return db.fpKinds[0], db.fpKinds[1], db.fpKinds[2]
}

// IsFalsePositive reports whether ClamAV's own false-positive lists clear a
// file with these digests (empty ones are skipped). Such a file must not be
// reported by any signature, hash or pattern.
func (db *ClamAVSignatureDB) IsFalsePositive(md5, sha1, sha256 string, size int64) bool {
	if len(db.fp) == 0 {
		return false
	}

	for _, h := range []string{md5, sha1, sha256} {
		if h == "" {
			continue
		}

		if _, ok := db.fp[fpKey{h, size}]; ok {
			return true
		}

		if _, ok := db.fp[fpKey{h, -1}]; ok {
			return true
		}
	}

	return false
}

// loadIgnored reads an ignore list. A line is "name", "name:md5" or
// "database:line:name[:md5]", whatever the file's extension: ClamAV tells them
// apart by the number of fields.
// the md5 (of the signature text) is not checked, so every signature
// with the name is dropped; a renamed-in-place fix of a listed signature is
// lost too. Add a signature digest to the loaders if that bites.
func (db *ClamAVSignatureDB) loadIgnored(r io.Reader, sourceName string) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}

		fields := strings.Split(line, ":")
		name := fields[0]

		if len(fields) >= 3 {
			if _, err := strconv.Atoi(strings.TrimSpace(fields[1])); err == nil {
				name = fields[2]
			}
		}

		if name = strings.TrimSpace(name); name != "" {
			db.ignored[name] = struct{}{}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading ignore list %s: %w", sourceName, err)
	}

	slog.Debug("Loaded ignore list", "source", sourceName)

	return nil
}

// applyAllowLists removes the signatures the ignore lists name. It runs once at
// the end of loading, so matching pays nothing for it.
func (db *ClamAVSignatureDB) applyAllowLists() {
	db.FPEntries = len(db.fp)

	if len(db.ignored) > 0 {
		db.IgnoredRemoved = db.HDB.removeNames(db.ignored) + db.MDB.removeNames(db.ignored) + db.NDB.removeNames(db.ignored)
		db.ignored = nil
	}

	if db.FPEntries > 0 || db.IgnoredRemoved > 0 {
		slog.Info("ClamAV false-positive and ignore lists applied",
			"files_cleared", db.FPEntries, "signatures_ignored", db.IgnoredRemoved)
	}
}
