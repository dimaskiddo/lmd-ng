package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/pkg/clamav"
)

// hexSegment is a run of literal bytes at a fixed offset inside a wildcard
// pattern.
type hexSegment struct {
	data   []byte
	offset int
}

// hexSignatureEntry represents a single hex pattern signature.
type hexSignatureEntry struct {
	pattern []byte
	fixed   bool
	// segments holds the literal runs between ?? wildcards, precomputed at
	// load time; empty for fixed patterns.
	segments    []hexSegment
	wildcardPos []int
	name        string
}

// hexScanner is responsible for loading and checking hex signatures.
type hexScanner struct {
	signatures []hexSignatureEntry

	// index rules out most signatures for a buffer in one pass. It is built
	// once loading is done; nil (a scanner assembled by hand) runs them all.
	index *clamav.AtomIndex
}

// newHexScanner creates and initializes a new hex scanner.
func newHexScanner(cfg *config.Config) *hexScanner {
	s := &hexScanner{
		signatures: make([]hexSignatureEntry, 0, 50000),
	}

	datDir := filepath.Join(cfg.App.SignaturesDir, "dat")
	entries, err := os.ReadDir(datDir)
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasPrefix(entry.Name(), "hex") && strings.HasSuffix(entry.Name(), ".dat") {
				filePath := filepath.Join(datDir, entry.Name())
				if err := s.loadSignatures(filePath); err != nil {
					log.Warn("Failed to load HEX signatures", "file", filePath, "error", err)
				}
			}
		}
	} else {
		log.Warn("Failed to read dat signatures directory", "dir", datDir, "error", err)
	}

	customSigPath := filepath.Join(cfg.App.SignaturesDir, "custom.hex")
	if err := s.loadSignatures(customSigPath); err != nil {
		log.Warn("Failed to load custom HEX signatures", "error", err)
	}

	s.buildIndex()

	return s
}

// buildIndex files every signature under the literal runs it must contain.
func (s *hexScanner) buildIndex() {
	runs := make([][][]byte, len(s.signatures))

	for i := range s.signatures {
		sig := &s.signatures[i]

		if sig.fixed {
			runs[i] = [][]byte{sig.pattern}
			continue
		}

		for _, seg := range sig.segments {
			runs[i] = append(runs[i], seg.data)
		}
	}

	s.index = clamav.NewAtomIndex(runs)
}

// loadSignatures reads a signature file and populates the internal slice.
// Supports Maldet caret (s^hex^name^level) and legacy colon (hex:name) formats.
func (s *hexScanner) loadSignatures(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Info("HEX signature file not found, skipping load", "file", filePath)
			return nil
		}

		return fmt.Errorf("failed to open HEX signature file %s: %w", filePath, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	loaded := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 0 || strings.HasPrefix(line, "#") {
			continue
		}

		var patternHex, sigName string

		if strings.HasPrefix(line, "s^") {
			parts := strings.SplitN(line[2:], "^", 3)
			if len(parts) < 2 {
				log.Debug("Invalid HEX signature format (caret)", "line", line, "file", filePath)
				continue
			}

			patternHex = strings.TrimSpace(parts[0])
			sigName = strings.TrimSpace(parts[1])
		} else {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) < 2 {
				log.Debug("Invalid HEX signature format (colon)", "line", line, "file", filePath)
				continue
			}

			patternHex = strings.TrimSpace(parts[0])
			sigName = strings.TrimSpace(parts[1])
		}

		sig, err := compileHexSignature(patternHex, sigName)
		if err != nil {
			log.Debug("Invalid HEX pattern in signature", "pattern_hex", patternHex, "error", err, "file", filePath)
			continue
		}

		if !sig.fixed {
			staticBytes := len(sig.pattern) - len(sig.wildcardPos)
			if staticBytes < 4 {
				log.Warn("HEX signature too short, skipping (high false positive risk)",
					"name", sig.name, "static_bytes", staticBytes, "file", filePath)
				continue
			}
		}

		s.signatures = append(s.signatures, *sig)
		loaded++
	}

	if err := scanner.Err(); err != nil {
		log.Warn("Scanner error while loading HEX signatures", "file", filePath, "error", err)
	}

	log.Info("Loaded HEX signatures", "count", loaded, "file", filePath)
	return nil
}

// compileHexSignature decodes a hex pattern (with optional ?? wildcards) into
// a hexSignatureEntry.
func compileHexSignature(patternHex, name string) (*hexSignatureEntry, error) {
	if len(patternHex) == 0 {
		return nil, fmt.Errorf("empty hex pattern")
	}

	if len(patternHex)%2 != 0 {
		return nil, fmt.Errorf("odd-length hex pattern")
	}

	hasWildcards := false
	for i := 0; i < len(patternHex); i++ {
		if patternHex[i] == '?' {
			hasWildcards = true
			break
		}
	}

	if !hasWildcards {
		decoded, err := hex.DecodeString(patternHex)
		if err != nil {
			return nil, fmt.Errorf("failed to decode hex pattern: %w", err)
		}

		return &hexSignatureEntry{pattern: decoded, fixed: true, name: name}, nil
	}

	pattern := make([]byte, len(patternHex)/2)
	var wildcardPos []int
	hasComplexWildcards := false

	for i := 0; i < len(patternHex); i += 2 {
		byteIdx := i / 2
		high := patternHex[i]
		low := patternHex[i+1]

		if high == '?' && low == '?' {
			pattern[byteIdx] = 0x00
			wildcardPos = append(wildcardPos, byteIdx)
		} else if high == '?' || low == '?' {
			hasComplexWildcards = true
		} else if high == '*' || low == '*' {
			hasComplexWildcards = true
		} else {
			v, err := hex.DecodeString(string([]byte{high, low}))
			if err != nil {
				return nil, fmt.Errorf("failed to decode hex pair '%c%c' at position %d: %w", high, low, i, err)
			}

			pattern[byteIdx] = v[0]
		}
	}

	if hasComplexWildcards {
		return nil, fmt.Errorf("complex wildcards (nibble, *, {}) not supported in LMD hex — use RFXN NDB")
	}

	if len(wildcardPos) == len(pattern) {
		return nil, fmt.Errorf("pattern has no fixed bytes (all wildcards)")
	}

	return &hexSignatureEntry{
		pattern:     pattern,
		segments:    literalSegments(pattern, wildcardPos),
		wildcardPos: wildcardPos,
		name:        name,
	}, nil
}

// literalSegments splits pattern into its runs of non-wildcard bytes.
func literalSegments(pattern []byte, wildcardPos []int) []hexSegment {
	isWildcard := make(map[int]bool, len(wildcardPos))
	for _, p := range wildcardPos {
		isWildcard[p] = true
	}

	var segments []hexSegment
	start := -1

	for i := 0; i <= len(pattern); i++ {
		if i < len(pattern) && !isWildcard[i] {
			if start < 0 {
				start = i
			}
			continue
		}

		if start >= 0 {
			segments = append(segments, hexSegment{data: pattern[start:i], offset: start})
			start = -1
		}
	}

	return segments
}

// hexWildcardMatch reports whether content contains the pattern, allowing any
// byte at wildcard positions. The whole pattern, wildcards included, must fit.
func hexWildcardMatch(content []byte, sig *hexSignatureEntry) bool {
	first := sig.segments[0]

	for from := 0; ; {
		idx := bytes.Index(content[from:], first.data)
		if idx < 0 {
			return false
		}

		// Segment offsets are relative to the pattern start, so anchor the
		// whole pattern on where the first segment was found.
		base := from + idx - first.offset
		from += idx + 1

		if base < 0 || base+len(sig.pattern) > len(content) {
			continue
		}

		matched := true
		for _, seg := range sig.segments[1:] {
			if !bytes.Equal(content[base+seg.offset:base+seg.offset+len(seg.data)], seg.data) {
				matched = false
				break
			}
		}

		if matched {
			return true
		}
	}
}

// Count returns the number of loaded HEX signatures.
func (s *hexScanner) Count() int {
	return len(s.signatures)
}

// Check returns the name of the first loaded hex signature found in content.
// Callers report one detection per file, so scanning stops at the first hit.
func (s *hexScanner) Check(ctx context.Context, content []byte, filePath string) []string {
	var cand clamav.Candidates
	if s.index != nil {
		cand = s.index.Candidates(ctx, content)
	}

	for i := range s.signatures {
		if cand != nil && !cand.Has(i) {
			continue
		}

		if i%256 == 0 && ctx.Err() != nil {
			return nil
		}

		sig := &s.signatures[i]

		if sig.fixed {
			if bytes.Contains(content, sig.pattern) {
				return []string{sig.name}
			}
		} else if hexWildcardMatch(content, sig) {
			return []string{sig.name}
		}
	}

	return nil
}
