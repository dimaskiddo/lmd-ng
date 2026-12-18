package scanner

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// hashScanner loads and checks LMD native hash signatures (md5v2.dat,
// sha256v2.dat and the matching custom.* file) for one hash algorithm.
type hashScanner struct {
	kind           string // "md5" or "sha256": file name prefix and log label
	hashLen        int
	signatures     map[string]string
	allowlistPaths []string
}

// newHashScanner loads every dat/<kind>*.dat file plus custom.<kind>. Missing
// or unreadable files are logged and skipped, so it never fails.
func newHashScanner(cfg *config.Config, kind string, hashLen int) *hashScanner {
	s := &hashScanner{
		kind:           kind,
		hashLen:        hashLen,
		signatures:     make(map[string]string),
		allowlistPaths: cfg.Scanner.HashAllowlistPaths,
	}

	datDir := filepath.Join(cfg.App.SignaturesDir, "dat")
	entries, err := os.ReadDir(datDir)
	if err != nil {
		log.Warn("Failed to read dat signatures directory", "dir", datDir, "error", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), kind) || !strings.HasSuffix(entry.Name(), ".dat") {
			continue
		}

		filePath := filepath.Join(datDir, entry.Name())
		if err := s.loadSignatures(filePath); err != nil {
			log.Warn("Failed to load hash signatures", "type", kind, "file", filePath, "error", err)
		}
	}

	customSigPath := filepath.Join(cfg.App.SignaturesDir, "custom."+kind)
	if err := s.loadSignatures(customSigPath); err != nil {
		log.Warn("Failed to load custom hash signatures", "type", kind, "error", err)
	}

	return s
}

// loadSignatures reads a signature file and populates the internal map. A
// missing file is not an error.
func (s *hashScanner) loadSignatures(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Debug("Hash signature file not found, skipping load", "type", s.kind, "file", filePath)
			return nil
		}

		return err
	}
	defer file.Close()

	before := len(s.signatures)

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Formats: hash:name, hash:size:name (size is numeric).
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			log.Debug("Invalid hash signature format", "type", s.kind, "line", line, "file", filePath)
			continue
		}

		hash := strings.ToLower(strings.TrimSpace(parts[0]))
		if len(hash) != s.hashLen {
			log.Debug("Invalid hash length", "type", s.kind, "hash", hash, "file", filePath)
			continue
		}

		name := strings.TrimSpace(parts[1])
		if len(parts) == 3 {
			if _, numErr := strconv.Atoi(name); numErr == nil && name != "" {
				name = strings.TrimSpace(parts[2])
			} else {
				name += ":" + strings.TrimSpace(parts[2])
			}
		}

		s.signatures[hash] = name
	}

	if err := scanner.Err(); err != nil {
		log.Warn("Scanner error while loading hash signatures", "type", s.kind, "file", filePath, "error", err)
	}

	log.Info("Loaded hash signatures", "type", s.kind, "count", len(s.signatures)-before, "file", filePath)
	return nil
}

// Count returns the number of loaded signatures.
func (s *hashScanner) Count() int {
	return len(s.signatures)
}

// Check returns the signature name for hash, or "" when unknown or suppressed
// by the system-path allowlist.
func (s *hashScanner) Check(hash, filePath string) string {
	name := s.signatures[hash]
	if name == "" {
		return ""
	}

	for _, prefix := range s.allowlistPaths {
		if util.HasPathPrefix(filePath, prefix) {
			log.Warn("Hash match suppressed by system-path allowlist",
				"type", s.kind,
				"file", filePath,
				"signature", name,
				"allowlist_prefix", prefix)
			return ""
		}
	}

	return name
}
