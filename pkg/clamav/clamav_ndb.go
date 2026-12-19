package clamav

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// NDB TargetType constants as defined by the ClamAV signature specification.
const (
	NDBTargetAny      = 0
	NDBTargetPE       = 1
	NDBTargetOLE2     = 2
	NDBTargetHTML     = 3
	NDBTargetMail     = 4
	NDBTargetGraphics = 5
	NDBTargetELF      = 6
	NDBTargetASCII    = 7
	NDBTargetMachO    = 9
	NDBTargetPDF      = 10
	NDBTargetFlash    = 11
	NDBTargetJava     = 12
)

// ClamAVFLevel is the functionality level of this pure-Go engine.
const ClamAVFLevel = 240

// Magic byte sequences used to detect file type for NDB TargetType filtering.
var (
	magicMZ        = []byte{0x4D, 0x5A}
	magicELF       = []byte{0x7F, 0x45, 0x4C, 0x46}
	magicOLE2      = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	magicMachO32   = []byte{0xCE, 0xFA, 0xED, 0xFE}
	magicMachO64   = []byte{0xCF, 0xFA, 0xED, 0xFE}
	magicMachO32BE = []byte{0xFE, 0xED, 0xFA, 0xCE}
	magicMachO64BE = []byte{0xFE, 0xED, 0xFA, 0xCF}
)

// DetectFileType inspects the leading bytes to determine the NDB TargetType.
func DetectFileType(content []byte) int {
	if len(content) < 2 {
		return NDBTargetAny
	}

	if len(content) >= 4 && bytes.HasPrefix(content, magicELF) {
		return NDBTargetELF
	}

	if bytes.HasPrefix(content, magicMZ) {
		return NDBTargetPE
	}

	// OLE2 compound document.
	if len(content) >= 8 && bytes.HasPrefix(content, magicOLE2) {
		return NDBTargetOLE2
	}

	// Mach-O (any endianness / bitness).
	if len(content) >= 4 {
		prefix4 := content[:4]
		if bytes.Equal(prefix4, magicMachO32) || bytes.Equal(prefix4, magicMachO64) ||
			bytes.Equal(prefix4, magicMachO32BE) || bytes.Equal(prefix4, magicMachO64BE) {
			return NDBTargetMachO
		}
	}

	// Fallback: treat as generic / any.
	return NDBTargetAny
}

// NDBSignature represents a single ClamAV NDB (body/extended) signature.
type NDBSignature struct {
	Name       string // Malware name
	TargetType int    // 0=any, 1=PE, 2=OLE2, 3=HTML, 4=Mail, 5=Graphics, 6=ELF, 7=ASCII, 9=MachO

	offset  ndbOffset
	pattern *bytePattern
}

// NDBStore holds all loaded NDB body signatures.
type NDBStore struct {
	// Signatures must not change once the store is in use: Match files them in
	// an index on first use (LoadNDB and the false-positive removal reset it).
	Signatures []*NDBSignature

	// SkippedWeak counts signatures dropped at load for having too few static bytes.
	SkippedWeak int

	mu  sync.Mutex
	idx atomic.Pointer[AtomIndex]
}

func (s *NDBStore) index() *AtomIndex {
	if x := s.idx.Load(); x != nil {
		return x
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if x := s.idx.Load(); x != nil {
		return x
	}

	runs := make([][][]byte, len(s.Signatures))
	for i, sig := range s.Signatures {
		runs[i] = sig.pattern.required
	}

	x := NewAtomIndex(runs)
	s.idx.Store(x)

	return x
}

// NewNDBStore creates a new empty NDBStore.
func NewNDBStore() *NDBStore {
	return &NDBStore{
		Signatures: make([]*NDBSignature, 0, 1024),
	}
}

// TotalCount returns the number of loaded NDB signatures.
func (s *NDBStore) TotalCount() int {
	return len(s.Signatures)
}

// removeNames drops every signature whose name is in names and returns how many.
func (s *NDBStore) removeNames(names map[string]struct{}) int {
	kept := make([]*NDBSignature, 0, len(s.Signatures))

	for _, sig := range s.Signatures {
		if _, ok := names[sig.Name]; !ok {
			kept = append(kept, sig)
		}
	}

	removed := len(s.Signatures) - len(kept)
	s.Signatures = kept
	s.idx.Store(nil)

	return removed
}

// LoadNDB parses body signatures from a reader (content of .ndb file).
// Format: MalwareName:TargetType:Offset:HexSignature[:MinFL[:MaxFL]]
func (s *NDBStore) LoadNDB(r io.Reader, sourceName string) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	lineNum := 0
	loaded := 0
	skipped := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if len(line) == 0 || line[0] == '#' {
			continue
		}

		// Split into at least 4 fields: Name:TargetType:Offset:HexSig[:MinFL[:MaxFL]]
		parts := strings.SplitN(line, ":", 6)
		if len(parts) < 4 {
			slog.Debug("Invalid NDB signature format, skipping", "source", sourceName, "line", lineNum)
			skipped++
			continue
		}

		name := strings.TrimSpace(parts[0])
		targetTypeStr := strings.TrimSpace(parts[1])
		offset := strings.TrimSpace(parts[2])
		hexSig := strings.TrimSpace(parts[3])

		if len(name) == 0 || len(hexSig) == 0 {
			skipped++
			continue
		}

		targetType, err := strconv.Atoi(targetTypeStr)
		if err != nil {
			slog.Debug("Invalid target type in NDB signature, skipping", "source", sourceName, "line", lineNum, "target_type", targetTypeStr)
			skipped++
			continue
		}

		minFL, maxFL := -1, -1
		if len(parts) >= 5 {
			minFL = atoiOr(parts[4], -1)
		}

		if len(parts) >= 6 {
			maxFL = atoiOr(parts[5], -1)
		}

		if !flevelOK(minFL, maxFL) {
			skipped++
			continue
		}

		sig, err := compileNDBSignature(name, targetType, offset, hexSig)
		if err != nil {
			if errors.Is(err, errWeakPattern) {
				s.SkippedWeak++
			}

			slog.Debug("Failed to compile NDB signature, skipping", "source", sourceName, "line", lineNum, "name", name, "error", err)
			skipped++
			continue
		}

		s.Signatures = append(s.Signatures, sig)
		s.idx.Store(nil)
		loaded++
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading NDB signatures from %s: %w", sourceName, err)
	}

	slog.Info("Loaded NDB signatures",
		"source", sourceName,
		"loaded", loaded,
		"skipped", skipped)

	return nil
}

// Match checks the given content against all loaded NDB signatures and returns
// the names of any matching signatures. The fileSize is used for EOF-based offsets.
//
// TargetType enforcement: each signature carries a ClamAV target type (e.g. 1=PE,
// 6=ELF). This method detects the actual file type from content magic bytes and
// skips any signature whose TargetType does not match, preventing Windows-targeted
// signatures (Win.Trojan.*) from firing on Linux ELF binaries.
func (s *NDBStore) Match(ctx context.Context, content []byte, fileSize int64) []string {
	var matches []string

	// Detect the file type once for the entire buffer so signatures can be
	// filtered without re-reading magic bytes in the loop.
	detectedType := DetectFileType(content)

	cand := s.index().Candidates(ctx, content)

	for n, sig := range s.Signatures {
		if !cand.Has(n) {
			continue
		}

		select {
		case <-ctx.Done():
			return matches
		default:
		}

		if sig.matches(content, fileSize, detectedType) {
			matches = append(matches, sig.Name)
		}
	}

	return matches
}

// matches runs one signature against content of the detected file type.
func (sig *NDBSignature) matches(content []byte, fileSize int64, detectedType int) bool {
	if sig.TargetType != NDBTargetAny {
		if detectedType != NDBTargetAny {
			if sig.TargetType != detectedType {
				return false
			}
		} else {
			switch sig.TargetType {
			case NDBTargetPE, NDBTargetELF, NDBTargetMachO, NDBTargetOLE2, NDBTargetPDF, NDBTargetFlash, NDBTargetJava:
				return false
			}
		}
	}

	region, maxStart, ok := sig.offset.region(content, fileSize)

	return ok && sig.pattern.match(region, maxStart)
}

// compileNDBSignature compiles a ClamAV hex pattern string into an NDBSignature.
func compileNDBSignature(name string, targetType int, offset, hexSig string) (*NDBSignature, error) {
	off, err := parseNDBOffset(offset)
	if err != nil {
		return nil, err
	}

	pattern, err := parseBytePattern(hexSig)
	if err != nil {
		return nil, fmt.Errorf("failed to parse hex pattern: %w", err)
	}

	// Too few static bytes matches unrelated files: high false positive risk.
	if pattern.staticBytes < minStaticBytes {
		return nil, fmt.Errorf("%w (%d static bytes, minimum %d)", errWeakPattern, pattern.staticBytes, minStaticBytes)
	}

	return &NDBSignature{
		Name:       name,
		TargetType: targetType,
		offset:     off,
		pattern:    pattern,
	}, nil
}

// minStaticBytes is the fewest fixed bytes a body signature may rely on. A
// shorter pattern matches unrelated files, large PE files such as Wine DLLs
// above all.
const minStaticBytes = 8

var errWeakPattern = errors.New("hex pattern too short")

type ndbOffsetKind int

const (
	offsetAny      ndbOffsetKind = iota // "*": anywhere
	offsetExact                         // "n": match starts at byte n
	offsetFloating                      // "n,m": match starts within [n, n+m]
	offsetFromEOF                       // "EOF-n": match starts n bytes before the end
)

type ndbOffset struct {
	kind  ndbOffsetKind
	n     int64
	shift int64
}

// parseNDBOffset parses the offsets that can be evaluated from file content
// alone. EP+n, Sx+n and friends need PE/ELF header parsing, which this engine
// does not do; such signatures are rejected instead of matching anywhere.
func parseNDBOffset(spec string) (ndbOffset, error) {
	spec = strings.TrimSpace(spec)
	if spec == "*" || spec == "" {
		return ndbOffset{kind: offsetAny}, nil
	}

	parse := func(s string) (int64, error) {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid offset %q", spec)
		}

		return n, nil
	}

	if rest, ok := strings.CutPrefix(spec, "EOF-"); ok {
		n, err := parse(rest)
		return ndbOffset{kind: offsetFromEOF, n: n}, err
	}

	base, shift, floating := strings.Cut(spec, ",")

	n, err := parse(base)
	if err != nil {
		return ndbOffset{}, fmt.Errorf("unsupported offset %q: %w", spec, err)
	}

	if !floating {
		return ndbOffset{kind: offsetExact, n: n}, nil
	}

	m, err := parse(shift)
	if err != nil {
		return ndbOffset{}, fmt.Errorf("unsupported offset %q: %w", spec, err)
	}

	return ndbOffset{kind: offsetFloating, n: n, shift: m}, nil
}

// region returns the part of content to search and the highest offset within
// it at which a match may start (-1 for no limit). ok is false when the offset
// cannot be evaluated against this buffer.
func (o ndbOffset) region(content []byte, fileSize int64) (region []byte, maxStart int, ok bool) {
	switch o.kind {
	case offsetAny:
		return content, -1, true

	case offsetExact, offsetFloating:
		if o.n >= int64(len(content)) {
			return nil, 0, false
		}

		region = content[o.n:]
		if o.kind == offsetExact {
			return region, 0, true
		}

		return region, int(min(o.shift, int64(len(region)))), true

	case offsetFromEOF:
		// Only the head of a large file is read, so its tail is unknown.
		if fileSize < 0 || fileSize > int64(len(content)) || o.n > int64(len(content)) {
			return nil, 0, false
		}

		return content[int64(len(content))-o.n:], 0, true
	}

	return nil, 0, false
}
