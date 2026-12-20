// Package archive walks the files inside zip, tar, gzip, bzip2, xz, 7z and rar
// archives, with limits that keep a hostile archive from using up memory, disk
// or time. Nothing is ever extracted to its stored name: entry names are only
// reported, so they cannot write anywhere.
package archive

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Kind is an archive format.
type Kind uint8

const (
	KindZip Kind = iota + 1
	KindTar
	KindGzip
	KindBzip2
	KindXz
	Kind7z
	KindRar
)

// HeadSize is how many leading bytes Detect needs to recognise every format.
const HeadSize = 512

// Detect identifies an archive from its leading bytes, never from a file name.
func Detect(head []byte) (Kind, bool) {
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return KindZip, true

	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return KindGzip, true

	case len(head) >= 4 && bytes.HasPrefix(head, []byte("BZh")) && head[3] >= '1' && head[3] <= '9':
		return KindBzip2, true

	case bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return KindXz, true

	case bytes.HasPrefix(head, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
		return Kind7z, true

	case bytes.HasPrefix(head, []byte("Rar!\x1a\x07")):
		return KindRar, true

	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return KindTar, true
	}

	return 0, false
}

// zipTailSize is how far from the end a zip trailer is looked for in a file
// that does not start like an archive: a zip appended to an image or a phar
// stub still opens in PHP, Python and Java.
const zipTailSize = 64<<10 + 22

var tailPool = sync.Pool{New: func() any { b := make([]byte, zipTailSize); return &b }}

// Identify is Detect for a whole file: a file that does not start like an
// archive still counts as a zip when it ends with a zip trailer.
func Identify(r io.ReaderAt, size int64) (Kind, bool) {
	head := make([]byte, HeadSize)
	n, _ := r.ReadAt(head, 0)

	if kind, ok := Detect(head[:n]); ok {
		return kind, true
	}

	if size < 22 {
		return 0, false
	}

	bp := tailPool.Get().(*[]byte)
	defer tailPool.Put(bp)

	tail := (*bp)[:min(size, zipTailSize)]
	m, _ := r.ReadAt(tail, size-int64(len(tail)))

	if bytes.Contains(tail[:m], []byte("PK\x05\x06")) {
		return KindZip, true
	}

	return 0, false
}

// Limits bound what one archive may cost.
type Limits struct {
	MaxDepth     int           // nested archives followed
	MaxEntries   int           // files visited, all levels together
	MaxEntrySize int64         // largest single file
	MaxTotalSize int64         // all files together
	MaxRatio     int           // uncompressed bytes allowed per compressed byte of the outer archive
	Timeout      time.Duration // whole walk
	MemoryLimit  int64         // files up to this size stay in memory, larger ones spill to TempDir
	TempDir      string
}

// Stats describes what a walk did.
type Stats struct {
	Entries   int    // files visited
	Encrypted int    // files or archives skipped because they need a password
	Skipped   int    // files skipped: too large, damaged, or an unsupported type
	Partial   bool   // a limit ended the walk early
	Reason    string // which limit
}

// Content is one file from an archive, valid until the visitor returns.
type Content interface {
	io.ReadSeeker
	io.ReaderAt
}

// Visitor inspects one file. Returning true ends the walk.
type Visitor func(name string, c Content, size int64) (stop bool)

// ErrCorrupt means the archive could not be read.
var ErrCorrupt = errors.New("archive is damaged or unreadable")

// limitError ends a walk because a limit was reached.
type limitError struct{ reason string }

func (e *limitError) Error() string { return "archive limit reached: " + e.reason }

// decoderDictionaryLimit bounds the memory one xz or RAR stream may make the
// decoder allocate; nested levels and parallel workers multiply it.
const decoderDictionaryLimit = 64 << 20

// ratioFloor is the output size below which the ratio limit is not applied,
// so a small, very compressible file is not mistaken for a bomb.
const ratioFloor = 4 << 20

// Session is one walk through an archive and everything nested in it.
type Session struct {
	lim      Limits
	rootSize int64
	deadline time.Time
	total    int64
	entries  int

	Stats Stats
}

// NewSession starts a walk of an archive whose size on disk is rootSize.
func NewSession(lim Limits, rootSize int64) *Session {
	s := &Session{lim: lim, rootSize: max(rootSize, 1)}
	if lim.Timeout > 0 {
		s.deadline = time.Now().Add(lim.Timeout)
	}

	return s
}

// Walk visits every file in the archive r and in archives nested in it.
// Reaching a limit is not an error: Stats.Partial says so.
func (s *Session) Walk(ctx context.Context, r io.ReaderAt, size int64, visit Visitor) error {
	_, err := s.walk(ctx, r, size, 0, "", visit)

	var le *limitError
	if errors.As(err, &le) {
		s.Stats.Partial, s.Stats.Reason = true, le.reason
		return nil
	}

	return err
}

func (s *Session) walk(ctx context.Context, r io.ReaderAt, size int64, depth int, prefix string, visit Visitor) (bool, error) {
	kind, ok := Identify(r, size)
	if !ok {
		return false, fmt.Errorf("%w: unknown format", ErrCorrupt)
	}

	switch kind {
	case KindZip:
		return s.walkZip(ctx, r, size, depth, prefix, visit)

	case KindTar:
		return s.walkTar(ctx, io.NewSectionReader(r, 0, size), false, depth, prefix, visit)

	case KindGzip:
		zr, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}

		defer zr.Close()

		return s.walkCompressed(ctx, zr, zr.Name, depth, prefix, visit)

	case KindBzip2:
		return s.walkCompressed(ctx, bzip2.NewReader(io.NewSectionReader(r, 0, size)), "", depth, prefix, visit)

	case KindXz:
		xr, err := xz.ReaderConfig{DictCap: decoderDictionaryLimit}.NewReader(io.NewSectionReader(r, 0, size))
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}

		return s.walkCompressed(ctx, xr, "", depth, prefix, visit)

	case Kind7z:
		return s.walk7z(ctx, r, size, depth, prefix, visit)

	case KindRar:
		return s.walkRar(ctx, r, size, depth, prefix, visit)
	}

	return false, fmt.Errorf("%w: unsupported format", ErrCorrupt)
}

// walkCompressed handles a gzip/bzip2/xz stream: a tar archive inside it is
// walked, anything else is one file. The decoder's output is charged to the
// limits here, so its files are not charged again.
func (s *Session) walkCompressed(ctx context.Context, dec io.Reader, name string, depth int, prefix string, visit Visitor) (bool, error) {
	br := bufio.NewReaderSize(s.budget(ctx, dec), HeadSize*2)

	// An error before the first byte must not look like an empty file.
	head, err := br.Peek(HeadSize)
	if len(head) == 0 && err != nil && !errors.Is(err, io.EOF) {
		if isLimit(err) {
			return false, err
		}

		if le := dictionaryLimit(err); le != nil {
			return false, le
		}

		return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}

	if kind, ok := Detect(head); ok && kind == KindTar {
		return s.walkTar(ctx, br, true, depth, prefix, visit)
	}

	if name == "" {
		name = "content"
	}

	return s.emit(ctx, depth, prefix, name, br, true, visit)
}

func (s *Session) walkTar(ctx context.Context, r io.Reader, charged bool, depth int, prefix string, visit Visitor) (bool, error) {
	tr := tar.NewReader(r)

	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return false, nil
		}

		if err != nil {
			if isLimit(err) {
				return false, err
			}

			return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}

		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeGNUSparse && h.Typeflag != tar.TypeCont {
			continue
		}

		if stop, err := s.emit(ctx, depth, prefix, h.Name, tr, charged && !sparse(h), visit); stop || err != nil {
			return stop, err
		}
	}
}

// sparse reports an entry whose holes the tar reader makes up, so most of what
// it returns never came out of the decoder and has to be charged on its own.
func sparse(h *tar.Header) bool {
	return h.Typeflag == tar.TypeGNUSparse || h.PAXRecords["GNU.sparse.major"] != "" || h.PAXRecords["GNU.sparse.map"] != ""
}

// dictionaryLimit maps a decoder's refusal of a huge dictionary to a limit, so
// the archive is reported as only partly scanned instead of silently clean.
func dictionaryLimit(err error) error {
	var d *lzma.ErrDictSize
	if errors.As(err, &d) {
		return &limitError{"decoder dictionary too large"}
	}

	return nil
}

// isLimit reports whether err ends a walk because a limit was reached.
func isLimit(err error) bool {
	var le *limitError

	return errors.As(err, &le)
}

// halts reports whether a walk must end after a file: the visitor stopped it,
// a limit was reached, or the context is done.
func halts(ctx context.Context, stop bool, err error) bool {
	return stop || (err != nil && (isLimit(err) || ctx.Err() != nil))
}

// drain reads the rest of r through the limits. Solid formats decode skipped
// bytes anyway, so this makes that work count.
func (s *Session) drain(ctx context.Context, r io.Reader) error {
	_, err := io.Copy(io.Discard, s.budget(ctx, r))
	if isLimit(err) || ctx.Err() != nil {
		return err
	}

	return nil
}

// emit reads one file under the limits, shows it to the visitor, and descends
// into it when it is an archive itself. charged says src was already counted
// against the limits.
func (s *Session) emit(ctx context.Context, depth int, prefix, name string, src io.Reader, charged bool, visit Visitor) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	s.entries++
	if s.lim.MaxEntries > 0 && s.entries > s.lim.MaxEntries {
		return false, &limitError{"too many files"}
	}

	c, size, cleanup, err := s.materialize(ctx, src, charged)
	if err != nil {
		if isLimit(err) {
			return false, err
		}

		if le := dictionaryLimit(err); le != nil {
			return false, le
		}

		s.Stats.Skipped++

		if errors.Is(err, errSpill) {
			slog.Warn("Archive file skipped: could not write it to the scan folder", "error", err)
		}

		// A damaged or oversized entry does not hide the rest of the archive.
		return false, ctx.Err()
	}
	defer cleanup()

	s.Stats.Entries++
	fullName := prefix + name

	if visit(fullName, c, size) {
		return true, nil
	}

	if _, ok := Identify(c, size); !ok {
		return false, nil
	}

	if depth >= s.lim.MaxDepth {
		s.Stats.Partial, s.Stats.Reason = true, "archives nested too deeply"
		return false, nil
	}

	stop, err := s.walk(ctx, c, size, depth+1, fullName+"!/", visit)
	if err != nil && !isLimit(err) && ctx.Err() == nil {
		s.Stats.Skipped++ // a damaged inner archive: keep going with the outer one
		return stop, nil
	}

	return stop, err
}

var (
	errEntryTooLarge = errors.New("entry too large")
	errSpill         = errors.New("spill file failed")
)

// tolerableEnd reports whether err only says the stream ends badly (bad
// checksum, trailing bytes, truncation) after n bytes were delivered: those
// bytes still run on the machine that opens the file, so they are scanned.
func tolerableEnd(err error, n int64) bool {
	return n > 0 && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, gzip.ErrChecksum) ||
		errors.Is(err, gzip.ErrHeader) || errors.Is(err, zip.ErrChecksum))
}

// materialize reads src into memory, or into a spill file when it is large, and
// returns it as Content with a cleanup func.
func (s *Session) materialize(ctx context.Context, src io.Reader, charged bool) (Content, int64, func(), error) {
	memLimit := s.lim.MemoryLimit
	if s.lim.MaxEntrySize > 0 {
		memLimit = min(memLimit, s.lim.MaxEntrySize)
	}

	r := src
	if !charged {
		r = s.budget(ctx, src)
	}

	var buf bytes.Buffer

	n, err := io.CopyN(&buf, r, memLimit+1)
	if errors.Is(err, io.EOF) || tolerableEnd(err, n) {
		return bytes.NewReader(buf.Bytes()), n, func() {}, nil
	}

	if err != nil {
		return nil, 0, nil, err
	}

	if s.lim.MaxEntrySize > 0 && n > s.lim.MaxEntrySize {
		return nil, 0, nil, errEntryTooLarge
	}

	f, err := s.spill()
	if err != nil {
		return nil, 0, nil, err
	}

	cleanup := func() {
		f.Close()

		if err := os.Remove(f.Name()); err != nil && !os.IsNotExist(err) {
			slog.Warn("Archive scan file could not be removed", "path", f.Name(), "error", err)
		}
	}

	kept := false
	defer func() {
		if !kept {
			cleanup()
		}
	}()

	out := spillWriter{f}

	if _, err := out.Write(buf.Bytes()); err != nil {
		return nil, 0, nil, err
	}

	rest := io.Reader(r)
	if s.lim.MaxEntrySize > 0 {
		rest = io.LimitReader(r, s.lim.MaxEntrySize-n+1)
	}

	copied, err := io.Copy(out, rest)
	if err != nil && !tolerableEnd(err, n+copied) {
		return nil, 0, nil, err
	}

	size := n + copied
	if s.lim.MaxEntrySize > 0 && size > s.lim.MaxEntrySize {
		return nil, 0, nil, errEntryTooLarge
	}

	kept = true

	return f, size, cleanup, nil
}

// spillWriter marks write failures so they are told apart from decoder errors.
type spillWriter struct{ f *os.File }

func (w spillWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err != nil {
		err = fmt.Errorf("%w: %w", errSpill, err)
	}

	return n, err
}

// spill creates an empty spill file under the scan folder.
func (s *Session) spill() (*os.File, error) {
	if err := os.MkdirAll(s.lim.TempDir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: %w", errSpill, err)
	}

	f, err := os.CreateTemp(s.lim.TempDir, "lmd-scan-arch-*")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errSpill, err)
	}

	return f, nil
}

// budget counts everything read through it against the session's limits.
func (s *Session) budget(ctx context.Context, r io.Reader) io.Reader {
	return &budgetReader{s: s, ctx: ctx, r: r}
}

type budgetReader struct {
	s   *Session
	ctx context.Context
	r   io.Reader
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}

	n, err := b.r.Read(p)
	if n > 0 {
		if lerr := b.s.consume(int64(n)); lerr != nil {
			return n, lerr
		}
	}

	return n, err
}

// consume charges n uncompressed bytes against the limits.
func (s *Session) consume(n int64) error {
	s.total += n

	switch {
	case s.lim.MaxTotalSize > 0 && s.total > s.lim.MaxTotalSize:
		return &limitError{"unpacked size limit"}

	case s.lim.MaxRatio > 0 && s.total > ratioFloor && s.total > int64(s.lim.MaxRatio)*s.rootSize:
		return &limitError{"compression ratio limit (possible archive bomb)"}

	case !s.deadline.IsZero() && time.Now().After(s.deadline):
		return &limitError{"time limit"}
	}

	return nil
}
