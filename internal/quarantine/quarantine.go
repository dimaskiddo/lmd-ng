package quarantine

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	filePerm = 0o000 // Read/write/execute denied for all

	quarantinedSuffix = ".quarantined"
	metadataSuffix    = ".metadata.json"

	// gcmTagSize is the AES-GCM authentication tag appended to every ciphertext.
	gcmTagSize = 16

	// maxBaseNameLen keeps "<base>.<32 hex>.quarantined.metadata.json" within the
	// 255-byte filename limit.
	maxBaseNameLen = 255 - 1 - 32 - len(quarantinedSuffix) - len(metadataSuffix)
)

var (
	// ErrFileTooLarge is returned when a file exceeds the quarantine max_file_size.
	ErrFileTooLarge = errors.New("file exceeds quarantine max_file_size")

	// ErrTargetExists is returned when a restore would overwrite an existing file.
	ErrTargetExists = errors.New("restore target already exists (use --force to overwrite)")

	// ErrUnsafeTarget is returned when a restore target is, or sits below, a symlink.
	ErrUnsafeTarget = errors.New("refusing to restore through a symlink")

	// ErrNotCleaned is returned when a cleaning attempt leaves the file as it
	// was: nothing to remove, nothing left, or the result still matches.
	ErrNotCleaned = errors.New("file could not be cleaned")

	// errChanged is returned when the file was written to while it was cleaned.
	errChanged = errors.New("file changed while it was being cleaned")
)

// IsQuarantineArtifact reports whether path lies inside the quarantine
// directory, so the file system monitor ignores quarantine's own writes.
// Matching by location, not by name, keeps attacker-named files scannable.
func IsQuarantineArtifact(path, quarantineDir string) bool {
	return quarantineDir != "" && util.HasPathPrefix(filepath.Clean(path), filepath.Clean(quarantineDir))
}

// Metadata stores information about a quarantined file, including the POSIX
// attributes needed for a bit-perfect restore.
type Metadata struct {
	OriginalPath    string `json:"original_path"`
	QuarantinePath  string `json:"quarantine_path"`
	DetectionInfo   string `json:"detection_info"`
	DetectionEngine string `json:"detection_engine,omitempty"`

	FileMode    uint32    `json:"file_mode"`
	FileModeStr string    `json:"file_mode_str"`
	UID         uint32    `json:"uid"`
	GID         uint32    `json:"gid"`
	Username    string    `json:"username,omitempty"`
	GroupName   string    `json:"group_name,omitempty"`
	ModTime     time.Time `json:"mod_time"`
	FileSize    int64     `json:"file_size"`

	QuarantinedAt time.Time `json:"quarantined_at"`

	// Cleaned marks the backup of a file that was cleaned in place. The file at
	// OriginalPath is the cleaned copy, so a restore needs force.
	Cleaned bool `json:"cleaned,omitempty"`

	// EncryptionKey is the file key wrapped with the master key. ChunkSize marks
	// the streamed format; entries from older versions carry a single Nonce for
	// the whole file instead.
	EncryptionKey []byte `json:"encryption_key,omitempty"`
	ChunkSize     int    `json:"chunk_size,omitempty"`
	Nonce         []byte `json:"nonce,omitempty"`
}

func (m *Metadata) encrypted() bool {
	return len(m.EncryptionKey) > 0 && (m.ChunkSize > 0 || len(m.Nonce) > 0)
}

// ListEntry is a summary of a single quarantined file returned by List.
type ListEntry struct {
	ID              string
	ShortID         string
	OriginalPath    string
	QuarantinePath  string
	DetectionInfo   string
	DetectionEngine string
	Encrypted       bool
	Cleaned         bool
	FileMode        string
	Username        string
	GroupName       string
	QuarantinedAt   time.Time
}

// RewriteFunc copies src to dst without the injected code and reports whether
// it removed anything.
type RewriteFunc func(src io.Reader, dst io.Writer) (changed bool, err error)

// VerifyFunc scans the cleaned copy at path. An error means it still matches,
// or could not be checked, and must not replace the original.
type VerifyFunc func(ctx context.Context, path string) error

// Manager defines the interface for quarantine operations.
type Manager interface {
	Quarantine(ctx context.Context, filePath string, detectionInfo string, detectionEngine string) (string, error)
	Clean(ctx context.Context, filePath string, detectionInfo string, detectionEngine string, rewrite RewriteFunc, verify VerifyFunc) (string, error)
	Restore(ctx context.Context, quarantinePath string, force bool) (string, error)
	List(ctx context.Context) ([]ListEntry, error)
	ResolveByID(id string) (string, error)
	Remove(ctx context.Context, quarantinePath string) error
}

// QuarantineManager implements the Manager interface.
type QuarantineManager struct {
	cfg *config.QuarantineConfig

	warnKeyOnce, sweepOnce sync.Once
}

// staleStaging is how old a leftover staging file must be before it is removed.
const staleStaging = time.Hour

// NewQuarantineManager creates a new QuarantineManager.
func NewQuarantineManager(cfg *config.QuarantineConfig) *QuarantineManager {
	return &QuarantineManager{cfg: cfg}
}

// maxFileSize returns the configured quarantine file size limit in bytes.
func (qm *QuarantineManager) maxFileSize() (int64, error) {
	max, err := util.ParseSizeString(qm.cfg.MaxFileSize)
	if err != nil || max <= 0 {
		return 0, fmt.Errorf("invalid quarantine max_file_size %q", qm.cfg.MaxFileSize)
	}

	return max, nil
}

// sweepStaging removes staging files that a crash left behind: they can hold
// a plaintext copy of the malware.
func (qm *QuarantineManager) sweepStaging() {
	entries, err := os.ReadDir(qm.cfg.Path)
	if err != nil {
		return
	}

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !isStagingName(name) {
			continue
		}

		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > staleStaging {
			if err := os.Remove(filepath.Join(qm.cfg.Path, name)); err == nil {
				log.Info("Removed a leftover quarantine staging file", "file", name)
			}
		}
	}
}

// maxStagingExt bounds the extension a cleaning copy keeps from its original.
const maxStagingExt = 16

// isStagingName matches q-*.tmp and q-*.tmp<ext> (cleaning copies) and
// .lmd-*.tmp. Entries and metadata end in a quarantine suffix, never in .tmp.
func isStagingName(name string) bool {
	if !strings.HasPrefix(name, "q-") && !strings.HasPrefix(name, ".lmd-") {
		return false
	}

	return strings.HasSuffix(name, ".tmp") || strings.HasSuffix(strings.TrimSuffix(name, filepath.Ext(name)), ".tmp")
}

// target is a file opened for quarantine through its pinned folder, so a path
// component swapped afterwards cannot redirect the copy, the removal or the
// replacement to another file.
type target struct {
	root    *os.Root
	base    string
	src     *os.File
	info    os.FileInfo
	path    string
	maxSize int64
}

func (t *target) close() {
	t.src.Close()
	t.root.Close()
}

// openTarget prepares the quarantine folder and opens filePath, resolving
// symlinks so the real file is handled, not just the link.
func (qm *QuarantineManager) openTarget(filePath string) (*target, error) {
	if err := os.MkdirAll(qm.cfg.Path, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create quarantine directory %s: %w", qm.cfg.Path, err)
	}

	// Tightens a directory created world-readable by an older version.
	if err := os.Chmod(qm.cfg.Path, 0o700); err != nil {
		log.Debug("Failed to restrict quarantine directory permissions", "path", qm.cfg.Path, "error", err)
	}

	qm.sweepOnce.Do(qm.sweepStaging)

	maxSize, err := qm.maxFileSize()
	if err != nil {
		return nil, err
	}

	abs, err := filepath.Abs(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %s before quarantine: %w", filePath, err)
	}

	resolved, err := util.ResolveChecked(abs)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %s before quarantine: %w", filePath, err)
	}

	root, err := util.PinDir(filepath.Dir(resolved))
	if err != nil {
		return nil, fmt.Errorf("failed to open the folder of %s for quarantine: %w", resolved, err)
	}

	base := filepath.Base(resolved)

	src, info, err := util.OpenRegularIn(root, base)
	if err != nil {
		root.Close()
		return nil, fmt.Errorf("failed to open %s for quarantine: %w", resolved, err)
	}

	if info.Size() > maxSize {
		src.Close()
		root.Close()

		return nil, fmt.Errorf("file %s is %d bytes, exceeds quarantine max_file_size (%d): %w", resolved, info.Size(), maxSize, ErrFileTooLarge)
	}

	return &target{root: root, base: base, src: src, info: info, path: canonicalPath(resolved), maxSize: maxSize}, nil
}

func (t *target) metadata(detectionInfo, detectionEngine string) Metadata {
	uid, gid, username, groupName := captureOwnership(t.info)

	return Metadata{
		OriginalPath:    t.path,
		DetectionInfo:   detectionInfo,
		DetectionEngine: detectionEngine,
		FileMode:        uint32(t.info.Mode()),
		FileModeStr:     t.info.Mode().String(),
		UID:             uid,
		GID:             gid,
		Username:        username,
		GroupName:       groupName,
		ModTime:         t.info.ModTime(),
		FileSize:        t.info.Size(),
		QuarantinedAt:   time.Now(),
	}
}

// place stores what is left to read of t.src as a quarantine entry, with its
// metadata, and returns the entry's path and a function that undoes it. The
// original file is not touched.
func (qm *QuarantineManager) place(ctx context.Context, t *target, metadata *Metadata) (string, func(), error) {
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", nil, fmt.Errorf("failed to generate unique quarantine ID: %w", err)
	}

	quarantinePath := filepath.Join(qm.cfg.Path, fmt.Sprintf("%s.%s%s",
		util.CutRunes(filepath.Base(t.path), maxBaseNameLen), hex.EncodeToString(idBytes), quarantinedSuffix))
	metadata.QuarantinePath = quarantinePath

	stagedPath, err := qm.stage(ctx, t.src, t.maxSize, metadata)
	if err != nil {
		return "", nil, err
	}

	if err := os.Rename(stagedPath, quarantinePath); err != nil {
		os.Remove(stagedPath)
		return "", nil, fmt.Errorf("failed to place quarantined file: %w", err)
	}

	metadataPath := quarantinePath + metadataSuffix
	rollback := func() {
		os.Remove(quarantinePath)
		os.Remove(metadataPath)
	}

	metadataBytes, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		rollback()
		return "", nil, fmt.Errorf("failed to marshal quarantine metadata: %w", err)
	}

	if err := util.WriteFileAtomic(metadataPath, metadataBytes, 0o600); err != nil {
		rollback()
		return "", nil, fmt.Errorf("failed to write quarantine metadata file: %w", err)
	}

	if err := os.Chmod(quarantinePath, filePerm); err != nil {
		log.Warn("Failed to set restrictive permissions on quarantined file", "file", quarantinePath, "error", err)
	}

	return quarantinePath, rollback, nil
}

// Quarantine moves a file to quarantine, captures its full POSIX metadata,
// sets restrictive permissions, and optionally encrypts it. Symlinks are
// resolved so the real file is quarantined, not just the link.
func (qm *QuarantineManager) Quarantine(ctx context.Context, filePath string, detectionInfo string, detectionEngine string) (string, error) {
	t, err := qm.openTarget(filePath)
	if err != nil {
		return "", err
	}
	defer t.close()

	metadata := t.metadata(detectionInfo, detectionEngine)

	quarantinePath, rollback, err := qm.place(ctx, t, &metadata)
	if err != nil {
		return "", err
	}

	// The original goes last: every earlier failure leaves it untouched.
	if err := removeIfSame(t.root, t.base, t.info); err != nil {
		rollback()
		return "", err
	}

	log.Info("File quarantined",
		"original_path", t.path,
		"quarantine_path", quarantinePath,
		"detection_info", detectionInfo,
		"detection_engine", detectionEngine,
		"mode", metadata.FileModeStr,
		"owner", fmt.Sprintf("%s(%d):%s(%d)", metadata.Username, metadata.UID, metadata.GroupName, metadata.GID),
		"encrypted", metadata.encrypted())

	return quarantinePath, nil
}

// Clean removes the injected code from a file, replaces the file with the
// cleaned copy, and keeps the original in quarantine as a backup. The copy
// replaces the file only if verify passes, so a failed attempt changes nothing
// and returns ErrNotCleaned or another error; the caller then falls back to
// quarantining the file.
func (qm *QuarantineManager) Clean(ctx context.Context, filePath string, detectionInfo string, detectionEngine string, rewrite RewriteFunc, verify VerifyFunc) (string, error) {
	t, err := qm.openTarget(filePath)
	if err != nil {
		return "", err
	}
	defer t.close()

	cleaned, err := qm.stageCleaned(ctx, t, rewrite)
	if err != nil {
		return "", err
	}
	defer os.Remove(cleaned)

	if err := verify(ctx, cleaned); err != nil {
		return "", fmt.Errorf("%w: %v", ErrNotCleaned, err)
	}

	if _, err := t.src.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("failed to read %s again: %w", t.path, err)
	}

	metadata := t.metadata(detectionInfo, detectionEngine)
	metadata.Cleaned = true

	quarantinePath, rollback, err := qm.place(ctx, t, &metadata)
	if err != nil {
		return "", err
	}

	if err := qm.install(ctx, t, cleaned, &metadata); err != nil {
		rollback()
		return "", err
	}

	log.Info("File cleaned",
		"original_path", t.path,
		"backup_path", quarantinePath,
		"detection_info", detectionInfo,
		"detection_engine", detectionEngine,
		"encrypted", metadata.encrypted())

	return quarantinePath, nil
}

// stageCleaned writes the rewritten file into the quarantine folder and
// returns its path. Cleaning that changes nothing, or leaves nothing, is
// ErrNotCleaned.
func (qm *QuarantineManager) stageCleaned(ctx context.Context, t *target, rewrite RewriteFunc) (string, error) {
	// The original's extension is kept: web-shell scoring picks the language by it.
	ext := filepath.Ext(t.base)
	if len(ext) > maxStagingExt {
		ext = ""
	}

	tmp, err := os.CreateTemp(qm.cfg.Path, "q-*.tmp"+ext)
	if err != nil {
		return "", fmt.Errorf("failed to create cleaning staging file: %w", err)
	}

	path := tmp.Name()
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(path)
		return "", err
	}

	changed, err := rewrite(ctxReader{ctx, io.LimitReader(t.src, t.maxSize+1)}, tmp)
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrNotCleaned, err))
	}

	info, err := tmp.Stat()
	if err != nil {
		return fail(err)
	}

	if !changed || info.Size() == 0 {
		return fail(ErrNotCleaned)
	}

	if err := tmp.Close(); err != nil {
		os.Remove(path)
		return "", err
	}

	return path, nil
}

// install puts the cleaned copy in place of the original, keeping its owner and
// mode, but only while the original is still the file that was backed up.
func (qm *QuarantineManager) install(ctx context.Context, t *target, cleaned string, metadata *Metadata) error {
	src, err := os.Open(cleaned)
	if err != nil {
		return fmt.Errorf("failed to open the cleaned copy: %w", err)
	}
	defer src.Close()

	// The cleaned file is new content: it gets the time of the change, not
	// the original's.
	attrs := *metadata
	attrs.ModTime = time.Time{}

	return replaceIn(ctx, t.root, t.base, src,
		func(f *os.File) error { applyFileAttrs(f, &attrs); return nil },
		func() error {
			cur, err := t.src.Stat()
			if err != nil || cur.Size() != t.info.Size() || !cur.ModTime().Equal(t.info.ModTime()) {
				return errChanged
			}

			if onDisk, err := t.root.Lstat(t.base); err != nil || !os.SameFile(t.info, onDisk) {
				return errChanged
			}

			return nil
		})
}

// stage writes src (encrypted when configured) to a fresh file inside the
// quarantine directory and returns its path. O_EXCL creation in the 0700
// directory means no planted symlink can be followed.
func (qm *QuarantineManager) stage(ctx context.Context, src io.Reader, maxSize int64, metadata *Metadata) (string, error) {
	tmp, err := os.CreateTemp(qm.cfg.Path, "q-*.tmp")
	if err != nil {
		return "", fmt.Errorf("failed to create quarantine staging file: %w", err)
	}

	tmpPath := tmp.Name()
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(tmpPath)
		return "", err
	}

	// One byte more than the limit tells a file that grew from one that fits.
	limited := io.LimitReader(ctxReader{ctx, src}, maxSize+1)

	var (
		n       int64
		copyErr error
	)

	if qm.cfg.EnableEncryption {
		if qm.cfg.EncryptionKey == "" {
			return fail(errors.New("quarantine encryption is enabled but encryption_key is empty in config"))
		}

		if qm.cfg.EncryptionKey == config.DefaultEncryptionKey {
			qm.warnKeyOnce.Do(func() {
				log.Warn("Quarantine encryption_key is the shipped default; set a private key")
			})
		}

		aead, wrappedKey, err := newFileKey(deriveMasterKey(qm.cfg.EncryptionKey))
		if err != nil {
			return fail(err)
		}

		metadata.EncryptionKey, metadata.ChunkSize = wrappedKey, chunkSize
		n, copyErr = sealStream(tmp, limited, aead)
	} else {
		n, copyErr = io.Copy(tmp, limited)
	}

	if copyErr != nil {
		return fail(fmt.Errorf("failed to copy file into quarantine: %w", copyErr))
	}

	if n > maxSize {
		return fail(fmt.Errorf("file grew beyond quarantine max_file_size (%d): %w", maxSize, ErrFileTooLarge))
	}

	// A Sync or Close failure here means the data may not be on disk, and the
	// original is about to be deleted.
	if err := tmp.Sync(); err != nil {
		return fail(fmt.Errorf("failed to sync quarantined data: %w", err))
	}

	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("failed to close quarantined data: %w", err)
	}

	return tmpPath, nil
}

// removeIfSame deletes name from root only if it is still the file that was quarantined.
func removeIfSame(root *os.Root, name string, quarantined os.FileInfo) error {
	path := filepath.Join(root.Name(), name)

	current, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to stat original %s after quarantine copy: %w", path, err)
	}

	if !os.SameFile(quarantined, current) {
		return fmt.Errorf("original %s changed during quarantine, leaving it in place", path)
	}

	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to remove original %s after quarantine copy: %w", path, err)
	}

	return nil
}

// Restore puts a quarantined file back at its original path, decrypting if
// necessary and restoring POSIX attributes. Without force it refuses to
// overwrite an existing file; it never writes through a symlink.
func (qm *QuarantineManager) Restore(ctx context.Context, quarantinePath string, force bool) (string, error) {
	metadata, err := readMetadata(quarantinePath)
	if err != nil {
		return "", err
	}

	root, err := pinRestoreDir(metadata.OriginalPath)
	if err != nil {
		return "", err
	}
	defer root.Close()

	base := filepath.Base(metadata.OriginalPath)

	if err := checkTarget(root, base, force); err != nil {
		return "", err
	}

	if err := qm.extract(ctx, root, base, quarantinePath, &metadata, force, false); err != nil {
		return "", err
	}

	log.Info("File restored",
		"quarantine_path", quarantinePath,
		"original_path", metadata.OriginalPath)

	if err := os.Remove(quarantinePath); err != nil && !os.IsNotExist(err) {
		log.Warn("Failed to remove quarantined file after restoration", "file", quarantinePath, "error", err)
	}

	if err := os.Remove(quarantinePath + metadataSuffix); err != nil && !os.IsNotExist(err) {
		log.Warn("Failed to remove metadata file after restoration", "file", quarantinePath+metadataSuffix, "error", err)
	}

	return metadata.OriginalPath, nil
}

// ExportTo writes the quarantined file to destPath without removing it from
// quarantine: the sample is made available for analysis while the original entry
// (and its metadata) are preserved as evidence. The original path is preserved
// by writing a .original-path.txt note beside the exported file.
func (qm *QuarantineManager) ExportTo(ctx context.Context, quarantinePath, destPath string, force bool) (string, error) {
	metadata, err := readMetadata(quarantinePath)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return "", fmt.Errorf("failed to create destination directory for %s: %w", destPath, err)
	}

	root, err := util.PinDir(filepath.Dir(destPath))
	if err != nil {
		return "", fmt.Errorf("failed to open destination directory for %s: %w", destPath, err)
	}
	defer root.Close()

	base := filepath.Base(destPath)

	if err := checkTarget(root, base, force); err != nil {
		return "", err
	}

	if err := qm.extract(ctx, root, base, quarantinePath, &metadata, force, true); err != nil {
		return "", err
	}

	noteName := base + ".original-path.txt"
	if err := checkTarget(root, noteName, true); err != nil {
		log.Warn("Skipping original-path note", "file", destPath+".original-path.txt", "error", err)
	} else if err := root.WriteFile(noteName, []byte(metadata.OriginalPath+"\n"), 0o600); err != nil {
		log.Warn("Failed to write original-path note", "file", destPath+".original-path.txt", "error", err)
	}

	log.Info("File exported for analysis",
		"quarantine_path", quarantinePath,
		"exported_to", destPath,
		"original_path", metadata.OriginalPath)

	return destPath, nil
}

// openPlain returns the plaintext of a quarantined file. The caller must call
// release, which locks the file down again.
func (qm *QuarantineManager) openPlain(quarantinePath string, metadata *Metadata) (plain io.Reader, release func(), err error) {
	// The file is locked down (mode 000) at rest.
	if err := os.Chmod(quarantinePath, 0o400); err != nil {
		return nil, nil, fmt.Errorf("failed to grant read permission on quarantined file: %w", err)
	}

	src, err := os.Open(quarantinePath)

	release = func() {
		if src != nil {
			src.Close()
		}

		if chmodErr := os.Chmod(quarantinePath, filePerm); chmodErr != nil {
			log.Warn("Failed to re-lock quarantined file", "file", quarantinePath, "error", chmodErr)
		}
	}

	fail := func(err error) (io.Reader, func(), error) {
		release()
		return nil, nil, err
	}

	if err != nil {
		return fail(fmt.Errorf("failed to open quarantined file %s: %w", quarantinePath, err))
	}

	// Decryption follows what the metadata says, not the current config: turning
	// encryption off must not turn existing ciphertext into "restored" garbage.
	if !metadata.encrypted() {
		return src, release, nil
	}

	if qm.cfg.EncryptionKey == "" {
		return fail(errors.New("quarantined file is encrypted but encryption_key is empty in config"))
	}

	master := deriveMasterKey(qm.cfg.EncryptionKey)

	if metadata.ChunkSize == 0 {
		opened, err := qm.openWhole(src, quarantinePath, metadata, master)
		if err != nil {
			return fail(err)
		}

		return opened, release, nil
	}

	if metadata.ChunkSize != chunkSize {
		return fail(fmt.Errorf("quarantined file %s uses an unsupported chunk size %d", quarantinePath, metadata.ChunkSize))
	}

	aead, err := unwrapKey(metadata.EncryptionKey, master)
	if err != nil {
		return fail(err)
	}

	return openStream(src, aead), release, nil
}

// openWhole decrypts an entry written before streaming, which was sealed in
// one piece and has to be held in memory, so max_file_size still bounds it.
func (qm *QuarantineManager) openWhole(src *os.File, quarantinePath string, metadata *Metadata, master []byte) (io.Reader, error) {
	maxSize, err := qm.maxFileSize()
	if err != nil {
		return nil, err
	}

	info, err := src.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat quarantined file %s: %w", quarantinePath, err)
	}

	if info.Size() > maxSize+gcmTagSize {
		return nil, fmt.Errorf("quarantined file %s is %d bytes, exceeds quarantine max_file_size (%d): %w", quarantinePath, info.Size(), maxSize, ErrFileTooLarge)
	}

	ciphertext, err := io.ReadAll(src)
	if err != nil {
		return nil, fmt.Errorf("failed to read ciphertext: %w", err)
	}

	aead, err := unwrapKey(metadata.EncryptionKey, master)
	if err != nil {
		return nil, err
	}

	if len(metadata.Nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size: expected %d, got %d", aead.NonceSize(), len(metadata.Nonce))
	}

	opened, err := aead.Open(nil, metadata.Nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt quarantined file: %w", err)
	}

	return bytes.NewReader(opened), nil
}

// Digest describes a quarantined file's plaintext.
type Digest struct {
	SHA256       string
	Size         int64
	OriginalPath string
}

// Digest hashes a quarantined file's plaintext from quarantine itself, so
// nothing a local user can touch is read.
func (qm *QuarantineManager) Digest(quarantinePath string) (Digest, error) {
	metadata, err := readMetadata(quarantinePath)
	if err != nil {
		return Digest{}, err
	}

	plain, release, err := qm.openPlain(quarantinePath, &metadata)
	if err != nil {
		return Digest{}, err
	}
	defer release()

	h := sha256.New()

	size, err := io.Copy(h, plain)
	if err != nil {
		return Digest{}, fmt.Errorf("failed to read quarantined file: %w", err)
	}

	return Digest{SHA256: hex.EncodeToString(h.Sum(nil)), Size: size, OriginalPath: metadata.OriginalPath}, nil
}

// extract writes the plaintext of a quarantined file to name inside root
// through a temp file created beside it, then renames it into place. The temp
// file is created exclusively, so nothing planted at name is followed. An
// export keeps no ownership or setuid bits, so a sample cannot run as its owner.
func (qm *QuarantineManager) extract(ctx context.Context, root *os.Root, name, quarantinePath string, metadata *Metadata, force, export bool) error {
	plain, release, err := qm.openPlain(quarantinePath, metadata)
	if err != nil {
		return err
	}
	defer release()

	return replaceIn(ctx, root, name, plain,
		func(f *os.File) error {
			if !export {
				applyFileAttrs(f, metadata)
				return nil
			}

			if err := f.Chmod(0o600); err != nil {
				return fmt.Errorf("failed to set permissions on the exported file: %w", err)
			}

			return nil
		},
		func() error { return checkTarget(root, name, force) })
}

// replaceIn writes r to name inside root through an exclusive temp file beside
// it, so nothing planted at name is followed, then renames it into place. attrs
// sets owner and mode on the temp file; check runs just before the rename and
// can refuse it.
func replaceIn(ctx context.Context, root *os.Root, name string, r io.Reader, attrs func(*os.File) error, check func() error) error {
	dest := filepath.Join(root.Name(), name)

	tmp, tmpName, err := createTempIn(root)
	if err != nil {
		return fmt.Errorf("failed to create temp file beside %s: %w", dest, err)
	}

	fail := func(err error) error {
		tmp.Close()
		root.Remove(tmpName)

		return err
	}

	if _, err := io.Copy(tmp, ctxReader{ctx, r}); err != nil {
		return fail(fmt.Errorf("failed to write %s: %w", dest, err))
	}

	if err := attrs(tmp); err != nil {
		return fail(err)
	}

	if err := tmp.Sync(); err != nil {
		return fail(fmt.Errorf("failed to sync %s: %w", dest, err))
	}

	if err := tmp.Close(); err != nil {
		root.Remove(tmpName)
		return fmt.Errorf("failed to close %s: %w", dest, err)
	}

	if err := check(); err != nil {
		root.Remove(tmpName)
		return err
	}

	if err := root.Rename(tmpName, name); err != nil {
		root.Remove(tmpName)
		return fmt.Errorf("failed to move the new file to %s: %w", dest, err)
	}

	return nil
}

// createTempIn creates an exclusive temp file inside root.
func createTempIn(root *os.Root) (*os.File, string, error) {
	for range 100 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}

		name := ".lmd-restore-" + hex.EncodeToString(b[:]) + ".tmp"

		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}

		return f, name, err
	}

	return nil, "", errors.New("no free temp file name")
}

// pinRestoreDir creates the original folder if it is gone and pins it. The
// stored path has no symlinks, so a folder that now resolves elsewhere has
// been swapped since the file was quarantined.
func pinRestoreDir(dest string) (*os.Root, error) {
	parent := filepath.Dir(dest)

	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("failed to recreate parent directory for %s: %w", dest, err)
	}

	root, err := util.PinDir(parent)
	if err != nil {
		return nil, fmt.Errorf("failed to open parent directory of %s: %w", dest, err)
	}

	if !samePath(root.Name(), filepath.Clean(parent)) {
		real := root.Name()
		root.Close()

		return nil, fmt.Errorf("%w: %s resolves to %s", ErrUnsafeTarget, parent, real)
	}

	return root, nil
}

// checkTarget rejects symlinks and directories at name, and existing files unless force.
func checkTarget(root *os.Root, name string, force bool) error {
	dest := filepath.Join(root.Name(), name)

	info, err := root.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil

	case err != nil:
		return fmt.Errorf("failed to stat %s: %w", dest, err)

	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %s", ErrUnsafeTarget, dest)

	case info.IsDir():
		return fmt.Errorf("restore target %s is a directory", dest)

	case !force:
		return fmt.Errorf("%w: %s", ErrTargetExists, dest)
	}

	return nil
}

// ctxReader stops a long copy when the caller gives up.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}

	return c.r.Read(p)
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}

	return a == b
}

// canonicalPath returns an absolute path whose directory has no symlinks, so a
// later restore can tell a changed parent from the one that was quarantined.
func canonicalPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		log.Warn("Failed to resolve absolute path for quarantine metadata, using raw path", "file", path, "error", err)
		return path
	}

	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return abs
	}

	return filepath.Join(dir, filepath.Base(abs))
}

// readMetadata loads the quarantine metadata sidecar for the given quarantine file.
func readMetadata(quarantinePath string) (Metadata, error) {
	return decodeMetadata(quarantinePath + metadataSuffix)
}

func decodeMetadata(metadataFilePath string) (Metadata, error) {
	f, err := os.Open(metadataFilePath)
	if err != nil {
		return Metadata{}, fmt.Errorf("failed to open quarantine metadata file %s: %w", metadataFilePath, err)
	}
	defer f.Close()

	var metadata Metadata
	if err := json.NewDecoder(f).Decode(&metadata); err != nil {
		return Metadata{}, fmt.Errorf("failed to decode quarantine metadata %s: %w", metadataFilePath, err)
	}

	return metadata, nil
}

// entryID extracts the 32-hex ID from "<base>.<id>" once the suffix is trimmed.
func entryID(name, suffix string) string {
	base := strings.TrimSuffix(name, suffix)
	if idx := strings.LastIndex(base, "."); idx >= 0 {
		return base[idx+1:]
	}

	return ""
}

// List returns a summary of all quarantined files.
func (qm *QuarantineManager) List(ctx context.Context) ([]ListEntry, error) {
	entries, err := os.ReadDir(qm.cfg.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}

		return nil, fmt.Errorf("failed to read quarantine directory %s: %w", qm.cfg.Path, err)
	}

	var list []ListEntry
	for _, de := range entries {
		select {
		case <-ctx.Done():
			return list, ctx.Err()
		default:
		}

		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, quarantinedSuffix+metadataSuffix) {
			continue
		}

		meta, err := decodeMetadata(filepath.Join(qm.cfg.Path, name))
		if err != nil {
			log.Warn("Failed to read quarantine metadata, skipping", "error", err)
			continue
		}

		id := entryID(name, quarantinedSuffix+metadataSuffix)

		shortID := id
		if len(id) >= 8 {
			shortID = id[:8]
		}

		list = append(list, ListEntry{
			ID:              id,
			ShortID:         shortID,
			OriginalPath:    meta.OriginalPath,
			QuarantinePath:  meta.QuarantinePath,
			DetectionInfo:   meta.DetectionInfo,
			DetectionEngine: meta.DetectionEngine,
			Encrypted:       meta.encrypted(),
			Cleaned:         meta.Cleaned,
			FileMode:        meta.FileModeStr,
			Username:        meta.Username,
			GroupName:       meta.GroupName,
			QuarantinedAt:   meta.QuarantinedAt,
		})
	}

	return list, nil
}

// ResolveByID resolves a quarantine path from a path inside the quarantine
// directory, a full ID, or a short ID prefix.
func (qm *QuarantineManager) ResolveByID(id string) (string, error) {
	if filepath.IsAbs(id) {
		if _, err := os.Stat(id); err == nil {
			clean := filepath.Clean(id)
			if filepath.Dir(clean) != filepath.Clean(qm.cfg.Path) || !strings.HasSuffix(clean, quarantinedSuffix) {
				return "", fmt.Errorf("%s is not a quarantined file inside %s", id, qm.cfg.Path)
			}

			return clean, nil
		}
	}

	if len(id) < 4 {
		return "", fmt.Errorf("ID %q is too short; provide at least 4 characters", id)
	}

	entries, err := os.ReadDir(qm.cfg.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("quarantine directory %s does not exist", qm.cfg.Path)
		}

		return "", fmt.Errorf("failed to read quarantine directory: %w", err)
	}

	var matches []string
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, quarantinedSuffix) {
			continue
		}

		if strings.HasPrefix(entryID(name, quarantinedSuffix), id) {
			matches = append(matches, filepath.Join(qm.cfg.Path, name))
		}
	}

	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no quarantined file found matching ID %q", id)

	case 1:
		return matches[0], nil

	default:
		return "", fmt.Errorf("ambiguous ID %q matches %d entries; use more characters", id, len(matches))
	}
}

// Remove permanently deletes a quarantined file and its metadata sidecar.
func (qm *QuarantineManager) Remove(ctx context.Context, quarantinePath string) error {
	if _, err := os.Stat(quarantinePath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("quarantined file not found: %s", quarantinePath)
		}

		return fmt.Errorf("failed to stat quarantined file %s: %w", quarantinePath, err)
	}

	if err := os.Chmod(quarantinePath, 0o200); err != nil {
		return fmt.Errorf("failed to grant write permission on quarantined file before removal: %w", err)
	}

	if err := os.Remove(quarantinePath); err != nil {
		if chmodErr := os.Chmod(quarantinePath, filePerm); chmodErr != nil {
			log.Warn("Failed to re-lock quarantined file after removal error", "file", quarantinePath, "error", chmodErr)
		}

		return fmt.Errorf("failed to remove quarantined file %s: %w", quarantinePath, err)
	}

	if err := os.Remove(quarantinePath + metadataSuffix); err != nil && !os.IsNotExist(err) {
		log.Warn("Failed to remove quarantine metadata file", "file", quarantinePath+metadataSuffix, "error", err)
	}

	log.Info("Quarantined file permanently removed", "quarantine_path", quarantinePath)
	return nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	return gcm, nil
}

// newFileKey makes a fresh random file key and returns its cipher together
// with the key wrapped under masterKey.
func newFileKey(masterKey []byte) (aead cipher.AEAD, wrappedKey []byte, err error) {
	fileKey := make([]byte, 32)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, nil, fmt.Errorf("failed to generate file encryption key: %w", err)
	}

	aead, err = newGCM(fileKey)
	if err != nil {
		return nil, nil, err
	}

	masterGCM, err := newGCM(masterKey)
	if err != nil {
		return nil, nil, err
	}

	keyNonce := make([]byte, masterGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, keyNonce); err != nil {
		return nil, nil, fmt.Errorf("failed to generate nonce for master key encryption: %w", err)
	}

	return aead, masterGCM.Seal(keyNonce, keyNonce, fileKey, nil), nil
}

// unwrapKey recovers the cipher of a file key wrapped by newFileKey.
func unwrapKey(wrappedKey, masterKey []byte) (cipher.AEAD, error) {
	masterGCM, err := newGCM(masterKey)
	if err != nil {
		return nil, err
	}

	if len(wrappedKey) < masterGCM.NonceSize() {
		return nil, errors.New("encrypted key too short to contain nonce")
	}

	fileKey, err := masterGCM.Open(nil, wrappedKey[:masterGCM.NonceSize()], wrappedKey[masterGCM.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt file key with master key: %w", err)
	}

	return newGCM(fileKey)
}

// deriveMasterKey converts a passphrase to a 32-byte AES-256 key via SHA-256.
func deriveMasterKey(passphrase string) []byte {
	hash := sha256.Sum256([]byte(passphrase))
	return hash[:]
}
