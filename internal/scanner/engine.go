package scanner

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/dimaskiddo/lmd-ng/pkg/clamav"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// ScanResult represents a single detected malware match within a file.
type ScanResult struct {
	SignatureName string
	SignatureType string
	FilePath      string
	DetectionID   string
}

// SignatureEngine defines the contract for malware signature matching engines.
type SignatureEngine interface {
	// Scan returns all detected matches. It must not close the reader.
	Scan(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error)
	// Name returns the name of the signature engine.
	Name() string
}

// digestEngine is implemented by hash engines that can reuse whole-file
// digests computed once for all engines.
type digestEngine interface {
	scanDigests(ctx context.Context, r io.ReadSeeker, filePath string, d fileDigests) ([]*ScanResult, error)
	// wants lists the whole-file hashes the engine can match.
	wants() hashSet
}

// HeuristicScanner is an optional interface for engines that perform pattern
// (HEX, NDB) matching in a separate pass.
type HeuristicScanner interface {
	ScanHeuristics(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error)
}

// LMDSignatureScanner implements the SignatureEngine interface for LMD native signatures.
type LMDSignatureScanner struct {
	cfg           *config.Config
	md5Scanner    *hashScanner
	sha256Scanner *hashScanner
	hexScanner    *hexScanner
	clamavScanner *clamav.ClamAVSignatureDB
	yara          *clamav.YARAStore
}

// NewLMDSignatureScanner creates a new LMD native signature scanner.
func NewLMDSignatureScanner(cfg *config.Config) (*LMDSignatureScanner, error) {
	md5S := newHashScanner(cfg, "md5", 32)
	sha256S := newHashScanner(cfg, "sha256", 64)

	hexS, err := newHexScanner(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create HEX scanner: %w", err)
	}

	rfxnPath := filepath.Join(cfg.App.SignaturesDir, "rfxn")
	clamavS, err := clamav.LoadFromDirectory(rfxnPath)
	if err != nil {
		// Log warning rather than erroring out if rfxn directory doesn't exist yet
		log.Debug("Failed to load RFXN ClamAV signatures", "error", err)
	}

	if clamavS != nil && clamavS.TotalSignatures() > 0 {
		log.Info("RXFN signatures loaded",
			"hdb_total", clamavS.HDB.TotalCount(),
			"mdb_total", clamavS.MDB.TotalCount(),
			"ndb_total", clamavS.NDB.TotalCount(),
			"total_signatures", clamavS.TotalSignatures())
	} else {
		log.Debug("No RXFN signatures found", "path", rfxnPath)
	}

	if cfg.Scanner.IsHeuristicEnabled("hex") && hexS != nil && hexS.Count() > 0 {
		log.Warn("HEX heuristic enabled — may produce false positives",
			"hex_sigs", hexS.Count())
	}
	if cfg.Scanner.IsHeuristicEnabled("ndb") && clamavS != nil && clamavS.NDB.TotalCount() > 0 {
		log.Warn("NDB heuristic enabled — may produce false positives",
			"ndb_sigs", clamavS.NDB.TotalCount())
	}

	var yaraS *clamav.YARAStore
	if cfg.Scanner.IsHeuristicEnabled("yara") {
		yaraS = loadYARA(cfg)
	}

	return &LMDSignatureScanner{
		cfg:           cfg,
		md5Scanner:    md5S,
		sha256Scanner: sha256S,
		hexScanner:    hexS,
		clamavScanner: clamavS,
		yara:          yaraS,
	}, nil
}

// Scan implements the SignatureEngine interface for LMDSignatureScanner.
func (s *LMDSignatureScanner) Scan(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	d, err := computeDigests(ctx, r, s.wants())
	if err != nil {
		return nil, err
	}

	return s.scanDigests(ctx, r, filePath, d)
}

func (s *LMDSignatureScanner) wants() hashSet {
	var w hashSet

	if len(s.md5Scanner.signatures) > 0 {
		w |= hashMD5
	}

	if len(s.sha256Scanner.signatures) > 0 {
		w |= hashSHA256
	}

	if s.clamavScanner != nil {
		w |= hashesFor(s.clamavScanner.HDB)
	}

	return w
}

func (s *LMDSignatureScanner) scanDigests(ctx context.Context, r io.ReadSeeker, filePath string, d fileDigests) ([]*ScanResult, error) {
	if name := s.md5Scanner.Check(d.md5, filePath); name != "" {
		return single(name, "MD5", filePath, "md5."+d.md5), nil
	}

	if name := s.sha256Scanner.Check(d.sha256, filePath); name != "" {
		return single(name, "SHA256", filePath, "sha256."+d.sha256), nil
	}

	if s.clamavScanner == nil {
		return nil, nil
	}

	allowlisted := s.isPathAllowlisted(filePath)

	if hit := lookupHDB(s.clamavScanner.HDB, d); hit != nil {
		if allowlisted {
			log.Warn("RFXN hash match suppressed by allowlist", "file", filePath, "signature", hit.name, "hash_type", hit.kind)
			return nil, nil
		}

		return single(hit.name, "RFXN-"+strings.ToUpper(hit.kind), filePath, "rfxn."+hit.kind+"."+hit.hash), nil
	}

	if allowlisted {
		return nil, nil
	}

	hit, err := lookupMDB(ctx, r, s.clamavScanner.MDB)
	if err != nil {
		return nil, err
	}

	if hit != nil {
		return single(hit.name, "RFXN-MDB", filePath, "rfxn.mdb."+hit.section+"."+hit.hash), nil
	}

	return nil, nil
}

// single builds a one-element result list.
func single(name, sigType, filePath, detectionID string) []*ScanResult {
	return []*ScanResult{{
		SignatureName: name,
		SignatureType: sigType,
		FilePath:      filePath,
		DetectionID:   detectionID,
	}}
}

// ScanHeuristics performs heuristic pattern scanning (HEX, NDB, YARA, web-shell scoring) for the
// LMD engine. Called in the heuristic pass after all engines complete hash-based Scan.
func (s *LMDSignatureScanner) ScanHeuristics(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	hexOn := s.cfg.Scanner.IsHeuristicEnabled("hex") && s.hexScanner != nil && s.hexScanner.Count() > 0
	ndbOn := s.cfg.Scanner.IsHeuristicEnabled("ndb") && s.clamavScanner != nil && s.clamavScanner.NDB.TotalCount() > 0
	yaraOn := s.yara != nil
	shellOn := s.cfg.Scanner.IsHeuristicEnabled("webshell")

	if !hexOn && !ndbOn && !yaraOn && !shellOn {
		return nil, nil
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek reader for heuristic scan: %w", err)
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	hexDepth := int64(s.cfg.Scanner.HexDepth)
	if hexDepth <= 0 {
		hexDepth = 65536
	}

	readDepth := hexDepth
	if yaraOn {
		readDepth = max(readDepth, int64(s.cfg.Scanner.YARADepth))
	}

	buf, err := io.ReadAll(io.LimitReader(r, readDepth))
	if err != nil {
		return nil, fmt.Errorf("failed to read content for heuristic scan: %w", err)
	}

	content := buf[:min(int64(len(buf)), hexDepth)]

	if hexOn {
		if matches := s.hexScanner.Check(ctx, content, filePath); len(matches) > 0 {
			return single(matches[0], "HEX", filePath, "hex."+matches[0]), nil
		}
	}

	// Size is read after the content so the file cursor position is irrelevant.
	size := streamSize(r)

	if ndbOn {
		if matches := s.clamavScanner.NDB.Match(ctx, content, size); len(matches) > 0 {
			return single(matches[0], "RFXN-NDB", filePath, "rfxn.ndb."+matches[0]), nil
		}
	}

	if yaraOn {
		if matches := s.yara.Match(ctx, buf, size); len(matches) > 0 {
			return single(matches[0], "YARA", filePath, "yara."+matches[0]), nil
		}
	}

	if shellOn {
		if name, score := webshellScore(content, filePath); name != "" {
			return single(name, "WEBSHELL", filePath, webshellDetectionID(name, score)), nil
		}
	}

	return nil, nil
}

// Name returns the name of the LMDSignatureScanner.
func (s *LMDSignatureScanner) Name() string {
	return "LMD Native Signature Engine"
}

// MD5Count returns the number of loaded MD5 hash signatures.
func (s *LMDSignatureScanner) MD5Count() int {
	if s.md5Scanner == nil {
		return 0
	}
	return s.md5Scanner.Count()
}

// SHA256Count returns the number of loaded SHA256 hash signatures.
func (s *LMDSignatureScanner) SHA256Count() int {
	if s.sha256Scanner == nil {
		return 0
	}
	return s.sha256Scanner.Count()
}

// HEXCount returns the number of loaded HEX pattern signatures.
func (s *LMDSignatureScanner) HEXCount() int {
	if s.hexScanner == nil || !s.cfg.Scanner.IsHeuristicEnabled("hex") {
		return 0
	}
	return s.hexScanner.Count()
}

// YARACount returns the number of loaded YARA rules.
func (s *LMDSignatureScanner) YARACount() int {
	if s.yara == nil {
		return 0
	}

	return s.yara.TotalCount()
}

// WeakSkipped counts RFXN pattern signatures dropped at load for being too short.
func (s *LMDSignatureScanner) WeakSkipped() int {
	if s.clamavScanner == nil {
		return 0
	}

	return s.clamavScanner.NDB.SkippedWeak
}

// RFXNCount returns the total number of RFXN ClamAV signatures (NDB + HDB + MDB).
// When NDB heuristic is disabled, NDB count is excluded from the total.
func (s *LMDSignatureScanner) RFXNCount() int {
	if s.clamavScanner == nil {
		return 0
	}
	total := s.clamavScanner.TotalSignatures()
	if !s.cfg.Scanner.IsHeuristicEnabled("ndb") {
		total -= s.clamavScanner.NDB.TotalCount()
	}
	return total
}

// isPathAllowlisted reports whether filePath is under a configured
// HashAllowlistPaths directory.
func (s *LMDSignatureScanner) isPathAllowlisted(filePath string) bool {
	for _, prefix := range s.cfg.Scanner.HashAllowlistPaths {
		if util.HasPathPrefix(filePath, prefix) {
			return true
		}
	}
	return false
}

// ClamAVSignatureEngine matches against ClamAV signature databases.
type ClamAVSignatureEngine struct {
	cfg *config.Config
	db  *clamav.ClamAVSignatureDB
}

// NewClamAVSignatureEngine creates a new ClamAV signature scanner by loading
// all signature databases from the configured ClamAV directory.
func NewClamAVSignatureEngine(cfg *config.Config) (*ClamAVSignatureEngine, error) {
	clamDBPath := cfg.Scanner.ClamAVDBPath

	log.Info("Initializing ClamAV signature engine", "db_path", clamDBPath)

	var opts []clamav.Option
	if !cfg.Scanner.IsHeuristicEnabled("ndb") {
		opts = append(opts, clamav.WithoutNDB())
	}

	db, err := clamav.LoadFromDirectory(clamDBPath, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to load ClamAV signature databases from %s: %w", clamDBPath, err)
	}

	if db.TotalSignatures() == 0 {
		log.Warn("ClamAV signature engine initialized with zero signatures", "db_path", clamDBPath)
	} else {
		log.Info("ClamAV signature engine ready",
			"total_signatures", db.TotalSignatures(),
			"hdb_sigs", db.HDB.TotalCount(),
			"ndb_sigs", db.NDB.TotalCount(),
			"mdb_sigs", db.MDB.TotalCount())
	}

	if cfg.Scanner.IsHeuristicEnabled("ndb") && db.NDB.TotalCount() > 0 {
		log.Warn("NDB heuristic enabled — may produce false positives",
			"ndb_sigs", db.NDB.TotalCount())
	}

	return &ClamAVSignatureEngine{
		cfg: cfg,
		db:  db,
	}, nil
}

// Scan implements the SignatureEngine interface for ClamAVSignatureEngine.
func (s *ClamAVSignatureEngine) Scan(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	d, err := computeDigests(ctx, r, s.wants())
	if err != nil {
		return nil, err
	}

	return s.scanDigests(ctx, r, filePath, d)
}

func (s *ClamAVSignatureEngine) wants() hashSet {
	return hashesFor(s.db.HDB) | s.fpWants()
}

// fpWants is the digests ClamAV's false-positive lists are keyed by.
func (s *ClamAVSignatureEngine) fpWants() hashSet {
	md5, sha1, sha256 := s.db.FalsePositiveHashes()

	var w hashSet

	if md5 {
		w |= hashMD5
	}

	if sha1 {
		w |= hashSHA1
	}

	if sha256 {
		w |= hashSHA256
	}

	return w
}

// cleared reports whether ClamAV's false-positive lists clear the file.
func (s *ClamAVSignatureEngine) cleared(d fileDigests) bool {
	return s.db.IsFalsePositive(d.md5, d.sha1, d.sha256, d.size)
}

func (s *ClamAVSignatureEngine) scanDigests(ctx context.Context, r io.ReadSeeker, filePath string, d fileDigests) ([]*ScanResult, error) {
	var found []*ScanResult

	if hit := lookupHDB(s.db.HDB, d); hit != nil {
		found = single(hit.name, "ClamAV-"+strings.ToUpper(hit.kind), filePath, "clamav."+hit.kind+"."+hit.hash)
	} else {
		hit, err := lookupMDB(ctx, r, s.db.MDB)
		if err != nil {
			return nil, err
		}

		if hit != nil {
			found = single(hit.name, "ClamAV-MDB", filePath, "clamav.mdb."+hit.section+"."+hit.hash)
		}
	}

	if len(found) > 0 && s.cleared(d) {
		log.Debug("Detection dropped: the file is on ClamAV's false-positive list", "filepath", filePath)
		return nil, nil
	}

	return found, nil
}

// ScanHeuristics performs ClamAV NDB body-pattern scanning for the ClamAV
// engine. Called in the heuristic pass after all engines complete hash-based Scan.
func (s *ClamAVSignatureEngine) ScanHeuristics(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	if !s.cfg.Scanner.IsHeuristicEnabled("ndb") || s.db == nil || s.db.NDB.TotalCount() == 0 {
		return nil, nil
	}

	fileSize := streamSize(r)

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to start for NDB scan: %w", err)
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	hexDepth := int64(s.cfg.Scanner.ClamAVHexDepth)
	if hexDepth <= 0 {
		hexDepth = 65536
	}

	content, err := io.ReadAll(io.LimitReader(r, hexDepth))
	if err != nil {
		return nil, fmt.Errorf("failed to read content for NDB scan: %w", err)
	}

	var results []*ScanResult
	for _, sigName := range s.db.NDB.Match(ctx, content, fileSize) {
		results = append(results, single(sigName, "ClamAV-NDB", filePath, "clamav.ndb."+sigName)...)
	}

	if len(results) > 0 && s.fpWants() != 0 {
		d, err := computeDigests(ctx, r, s.fpWants())
		if err != nil {
			return nil, err
		}

		if s.cleared(d) {
			log.Debug("Detection dropped: the file is on ClamAV's false-positive list", "filepath", filePath)
			return nil, nil
		}
	}

	return results, nil
}

// Name returns the name of the ClamAV signature engine.
func (s *ClamAVSignatureEngine) Name() string {
	return "ClamAV Signature Engine"
}

// WeakSkipped counts ClamAV pattern signatures dropped at load for being too short.
func (s *ClamAVSignatureEngine) WeakSkipped() int {
	if s.db == nil {
		return 0
	}

	return s.db.NDB.SkippedWeak
}

// HDBCount returns the number of HDB (file hash) signatures.
func (s *ClamAVSignatureEngine) HDBCount() int {
	if s.db == nil {
		return 0
	}
	return s.db.HDB.TotalCount()
}

// NDBCount returns the number of NDB (body pattern) signatures.
func (s *ClamAVSignatureEngine) NDBCount() int {
	if s.db == nil || !s.cfg.Scanner.IsHeuristicEnabled("ndb") {
		return 0
	}
	return s.db.NDB.TotalCount()
}

// MDBCount returns the number of MDB (PE section hash) signatures.
func (s *ClamAVSignatureEngine) MDBCount() int {
	if s.db == nil {
		return 0
	}
	return s.db.MDB.TotalCount()
}

// TotalSignatures returns the total signature count across all store types.
func (s *ClamAVSignatureEngine) TotalSignatures() int {
	if s.db == nil {
		return 0
	}
	total := s.db.TotalSignatures()
	if !s.cfg.Scanner.IsHeuristicEnabled("ndb") {
		total -= s.db.NDB.TotalCount()
	}
	return total
}

// CVDVersions returns the CVD database versions keyed by filename (e.g. "main.cvd" → 62).
func (s *ClamAVSignatureEngine) CVDVersions() map[string]int {
	if s.db == nil || len(s.db.CVDVersions) == 0 {
		return nil
	}

	versions := make(map[string]int, len(s.db.CVDVersions))
	for name, hdr := range s.db.CVDVersions {
		versions[name] = hdr.Version
	}
	return versions
}
