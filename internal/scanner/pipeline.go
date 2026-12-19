package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/scanner/archive"
	"github.com/dimaskiddo/lmd-ng/internal/trust"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// Pipeline is the scan policy around the signature engines: which paths only
// get hash signatures, and which signature names are never reported.
type Pipeline struct {
	noHeuristics *util.PathMatcher
	hashAllow    []string
	ignore       []string
	allow        atomic.Pointer[allowlist.Matcher]
	trust        *trust.Index
	archive      *archive.Limits
	stats        archiveStats
}

// SetAllowlist swaps in the operator's allowlist while scans run.
func (p *Pipeline) SetAllowlist(m *allowlist.Matcher) {
	if p != nil {
		p.allow.Store(m)
	}
}

func (p *Pipeline) allowlist() *allowlist.Matcher {
	if p == nil {
		return nil
	}

	return p.allow.Load()
}

type clientAllowKey struct{}

// WithClientAllowlist makes a scan also honour the allowlist a remote client
// sent for its own scans.
func WithClientAllowlist(ctx context.Context, m *allowlist.Matcher) context.Context {
	if m == nil {
		return ctx
	}

	return context.WithValue(ctx, clientAllowKey{}, m)
}

// ClientAllowlistFrom returns the client's own allowlist, or nil.
func ClientAllowlistFrom(ctx context.Context) *allowlist.Matcher {
	m, _ := ctx.Value(clientAllowKey{}).(*allowlist.Matcher)

	return m
}

// allowlistFor is the server's allowlist together with the client's.
func (p *Pipeline) allowlistFor(ctx context.Context) *allowlist.Matcher {
	return allowlist.Union(p.allowlist(), ClientAllowlistFrom(ctx))
}

// NewPipeline builds the policy from the scanner config. Patterns are checked
// when the config loads, so a bad one here is logged and left out.
func NewPipeline(cfg *config.Config) *Pipeline {
	zones, err := util.NewPathMatcher(cfg.Scanner.HeuristicExcludePaths)
	if err != nil {
		log.Warn("Ignoring invalid heuristic_exclude_paths", "error", err)
		zones = nil
	}

	p := &Pipeline{noHeuristics: zones, hashAllow: cfg.Scanner.HashAllowlistPaths, ignore: cfg.Scanner.IgnoreSignatures, archive: newArchiveLimits(cfg)}
	if cfg.Scanner.TrustSystemPackages {
		p.trust = trust.New()
	}

	return p
}

// heuristicsOff reports whether pattern signatures must not run on path.
func (p *Pipeline) heuristicsOff(filePath string) bool {
	return p != nil && p.noHeuristics.Match(filePath)
}

// PathNeutral reports whether the verdict for filePath depends on the file's
// content alone. Only then may a clean verdict be reused for another path to the
// same inode, since trusted zones and hash-allowlist paths change the outcome.
func (p *Pipeline) PathNeutral(filePath string) bool {
	if p == nil {
		return true
	}

	return !p.heuristicsOff(filePath) && !p.hashAllowed(filePath)
}

// filter drops results whose signature name is on the ignore list.
func (p *Pipeline) filter(ctx context.Context, results []*ScanResult) []*ScanResult {
	if p == nil || len(results) == 0 {
		return results
	}

	kept := results[:0:0]
	allow := p.allowlistFor(ctx)

	for _, r := range results {
		if !p.ignored(allow, r.SignatureName) {
			kept = append(kept, r)
		}
	}

	return kept
}

func (p *Pipeline) ignored(allow *allowlist.Matcher, name string) bool {
	if allow.IgnoresSignature(name) {
		return true
	}

	for _, pattern := range p.ignore {
		if ok, _ := path.Match(pattern, name); ok {
			return true
		}
	}

	return false
}

// packageFile reports whether filePath is a system-package file that still
// matches the package record.
func (p *Pipeline) packageFile(ctx context.Context, filePath string, r io.ReadSeeker, shared *sharedDigests) bool {
	// The digests were taken earlier than the pattern pass read the file. A
	// rewrite in between would be vouched for by the old content's record.
	return p != nil && unchangedSince(r, shared.started) && p.trust.Verified(filePath, func(alg trust.Alg) (string, error) {
		want := hashMD5
		if alg == trust.SHA256 {
			want = hashSHA256
		}

		if shared.ok {
			if sum := shared.d.of(want); sum != "" {
				return sum, nil
			}
		}

		d, err := computeDigests(ctx, r, want)

		return d.of(want), err
	})
}

// unchangedSince reports false when r is a file whose ctime is after t, which a
// process cannot set back: it was changed during the scan.
func unchangedSince(r io.ReadSeeker, t time.Time) bool {
	f, ok := r.(*os.File)
	if !ok {
		return true
	}

	info, err := f.Stat()
	if err != nil {
		return false
	}

	key, ok := KeyOf(info)

	return !ok || key.CtimeNs <= t.UnixNano()
}

// sharedDigests hashes a stream at most once for every digestEngine.
type sharedDigests struct {
	d    fileDigests
	ok   bool
	want hashSet

	// started is when the scan began, to tell a file rewritten meanwhile.
	started time.Time
}

// newSharedDigests hashes only what the engines together can match.
func newSharedDigests(engines []SignatureEngine) *sharedDigests {
	c := &sharedDigests{started: time.Now()}

	for _, e := range engines {
		if de, ok := e.(digestEngine); ok {
			c.want |= de.wants()
		}
	}

	return c
}

// ensure computes the digests the first time and returns them.
func (c *sharedDigests) ensure(ctx context.Context, r io.ReadSeeker) (fileDigests, error) {
	if !c.ok {
		d, err := computeDigests(ctx, r, c.want)
		if err != nil {
			return fileDigests{}, err
		}

		c.d, c.ok = d, true
	}

	return c.d, nil
}

func (c *sharedDigests) scan(ctx context.Context, engine SignatureEngine, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	de, ok := engine.(digestEngine)
	if !ok {
		return engine.Scan(ctx, r, filePath)
	}

	d, err := c.ensure(ctx, r)
	if err != nil {
		return nil, err
	}

	return de.scanDigests(ctx, r, filePath, d)
}

// rawPatternMaxArchive is the largest archive whose own bytes still get the
// pattern pass, so a script with a small archive glued on cannot hide.
// ponytail: bigger archives skip it for CPU; raise it if polyglots grow.
const rawPatternMaxArchive = 1 << 20

// Scan runs the engines against a seekable reader. Order: allowlist, hash
// signatures, the files inside an archive, then pattern signatures; the first
// result that survives the ignore list wins, except that a pattern match inside
// an archive gives way to a hash match found later. A nil Pipeline applies no
// policy.
func (p *Pipeline) Scan(ctx context.Context, engines []SignatureEngine, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	shared := newSharedDigests(engines)

	res, errs, allowed, err := p.hashPass(ctx, engines, r, filePath, shared)
	if err != nil {
		return nil, err
	}

	if allowed {
		return nil, nil
	}

	if len(res) > 0 {
		return res, nil
	}

	var inArchive []*ScanResult

	if p.archiveOn() {
		var opened bool

		inArchive, opened, err = p.scanArchive(ctx, engines, r, filePath, shared)
		if err != nil {
			return nil, err
		}

		if len(inArchive) > 0 && !HeuristicOnly(inArchive) {
			return inArchive, nil
		}

		if opened && streamSize(r) > rawPatternMaxArchive {
			return engineOutcome(errs, inArchive)
		}
	}

	hres, herrs, err := p.heuristicPass(ctx, engines, r, filePath, shared)
	if err != nil {
		return nil, err
	}

	if len(hres) > 0 {
		return hres, nil
	}

	return engineOutcome(append(errs, herrs...), inArchive)
}

// engineOutcome turns engine failures into an error unless something was found.
func engineOutcome(errs []error, found []*ScanResult) ([]*ScanResult, error) {
	if len(errs) > 0 && len(found) == 0 {
		return nil, fmt.Errorf("engine errors: %w", errors.Join(errs...))
	}

	return found, nil
}

// hashPass runs the allowlist check and every engine's hash signatures. A
// result is only returned when it survives the ignore list; allowed means the
// file is on the allowlist and nothing else may run on it.
func (p *Pipeline) hashPass(ctx context.Context, engines []SignatureEngine, r io.ReadSeeker, filePath string, shared *sharedDigests) (res []*ScanResult, errs []error, allowed bool, err error) {
	if allow := p.allowlistFor(ctx); allow.HasFiles() {
		shared.want |= hashSHA256

		d, err := shared.ensure(ctx, r)
		if err != nil {
			return nil, nil, false, err
		}

		if allow.HasFile(d.sha256, d.size) {
			log.Debug("File is on the allowlist, not scanning", "filepath", filePath)
			return nil, nil, true, nil
		}
	}

	for _, engine := range engines {
		if err := ctx.Err(); err != nil {
			return nil, nil, false, err
		}

		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return nil, nil, false, fmt.Errorf("failed to seek reader to start for engine %s: %w", engine.Name(), err)
		}

		found, err := shared.scan(ctx, engine, r, filePath)
		if err != nil {
			log.Error("Signature engine scan failed", "engine", engine.Name(), "filepath", filePath, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", engine.Name(), err))

			continue
		}

		if found = p.filter(ctx, found); len(found) > 0 {
			if p.hashAllowed(filePath) {
				log.Warn("Hash match suppressed by hash_allowlist_paths", "file", filePath, "signature", found[0].SignatureName, "engine", engine.Name())
				continue
			}

			return found, errs, false, nil
		}
	}

	return nil, errs, false, nil
}

// hashAllowed reports whether filePath is under a hash_allowlist_paths prefix,
// where hash detections are not reported, whichever engine made them.
func (p *Pipeline) hashAllowed(filePath string) bool {
	if p == nil {
		return false
	}

	for _, prefix := range p.hashAllow {
		if util.HasPathPrefix(filePath, prefix) {
			return true
		}
	}

	return false
}

// heuristicPass runs every engine's pattern signatures, unless filePath is in a
// trusted zone. A nil shared skips package trust, which only fits whole files.
func (p *Pipeline) heuristicPass(ctx context.Context, engines []SignatureEngine, r io.ReadSeeker, filePath string, shared *sharedDigests) ([]*ScanResult, []error, error) {
	// The engines decide what still runs in a trusted zone: binaries there are
	// the point of the zone, but a script is not, and web shells hide in them.
	if p.heuristicsOff(filePath) {
		ctx = withTrustedZone(ctx)
	}

	var errs []error

	for _, engine := range engines {
		hs, ok := engine.(HeuristicScanner)
		if !ok {
			continue
		}

		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return nil, nil, fmt.Errorf("failed to seek reader for heuristic scan %s: %w", engine.Name(), err)
		}

		res, err := hs.ScanHeuristics(ctx, r, filePath)

		// Engines stop quietly when cancelled, which looks like "nothing found".
		if cerr := ctx.Err(); cerr != nil && len(res) == 0 {
			return nil, nil, cerr
		}

		if err != nil {
			log.Error("Heuristic scan failed", "engine", engine.Name(), "filepath", filePath, "error", err)
			errs = append(errs, fmt.Errorf("%s ScanHeuristics: %w", engine.Name(), err))

			continue
		}

		if res = p.filter(ctx, res); len(res) > 0 {
			if shared != nil && p.packageFile(ctx, filePath, r, shared) {
				log.Debug("Pattern match ignored, file is unchanged from its system package", "filepath", filePath)
				continue
			}

			return res, errs, nil
		}
	}

	return nil, errs, nil
}
