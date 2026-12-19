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
)

// IsQuarantineArtifact reports whether path lies inside the quarantine
// directory, so the file system monitor ignores quarantine's own writes.
// Matching by location, not by name, keeps attacker-named files scannable.
func IsQuarantineArtifact(path, quarantineDir string) bool {
	if quarantineDir == "" {
		return false
	}

	dir := filepath.Clean(quarantineDir) + string(filepath.Separator)
	return strings.HasPrefix(filepath.Clean(path), dir)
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

	EncryptionKey []byte `json:"encryption_key,omitempty"`
	Nonce         []byte `json:"nonce,omitempty"`
}

func (m *Metadata) encrypted() bool {
	return len(m.EncryptionKey) > 0 && len(m.Nonce) > 0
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
	FileMode        string
	Username        string
	GroupName       string
	QuarantinedAt   time.Time
}

// Manager defines the interface for quarantine operations.
type Manager interface {
	Quarantine(ctx context.Context, filePath string, detectionInfo string, detectionEngine string) (string, error)
	Restore(ctx context.Context, quarantinePath string, force bool) (string, error)
	List(ctx context.Context) ([]ListEntry, error)
	ResolveByID(id string) (string, error)
	Remove(ctx context.Context, quarantinePath string) error
}

// QuarantineManager implements the Manager interface.
type QuarantineManager struct {
	cfg *config.QuarantineConfig

	warnKeyOnce, sweepOnce sync.Once

	// big admits one large encryption at a time: encryption holds the whole
	// file in memory, so a burst of big archives must not do it all at once.
	big chan struct{}
}

// bigFileThreshold is the size from which encrypting a file takes the big slot.
const bigFileThreshold = 16 << 20

// staleStaging is how old a leftover staging file must be before it is removed.
const staleStaging = time.Hour

// NewQuarantineManager creates a new QuarantineManager.
func NewQuarantineManager(cfg *config.QuarantineConfig) *QuarantineManager {
	return &QuarantineManager{cfg: cfg, big: make(chan struct{}, 1)}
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
		if e.IsDir() || !(strings.HasPrefix(name, "q-") || strings.HasPrefix(name, ".lmd-")) || !strings.HasSuffix(name, ".tmp") {
			continue
		}

		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > staleStaging {
			if err := os.Remove(filepath.Join(qm.cfg.Path, name)); err == nil {
				log.Info("Removed a leftover quarantine staging file", "file", name)
			}
		}
	}
}

// Quarantine moves a file to quarantine, captures its full POSIX metadata,
// sets restrictive permissions, and optionally encrypts it. Symlinks are
// resolved so the real file is quarantined, not just the link.
func (qm *QuarantineManager) Quarantine(ctx context.Context, filePath string, detectionInfo string, detectionEngine string) (string, error) {
	if err := os.MkdirAll(qm.cfg.Path, 0o700); err != nil {
		return "", fmt.Errorf("failed to create quarantine directory %s: %w", qm.cfg.Path, err)
	}

	// Tightens a directory created world-readable by an older version.
	if err := os.Chmod(qm.cfg.Path, 0o700); err != nil {
		log.Debug("Failed to restrict quarantine directory permissions", "path", qm.cfg.Path, "error", err)
	}

	qm.sweepOnce.Do(qm.sweepStaging)

	maxSize, err := qm.maxFileSize()
	if err != nil {
		return "", err
	}

	resolved, err := util.ResolveSymlink(filePath, 0)
	if err != nil {
		return "", fmt.Errorf("failed to resolve %s before quarantine: %w", filePath, err)
	}

	// The handle, not the path, is what gets size-checked, read and compared,
	// so a swap after this point cannot redirect the copy.
	src, info, err := util.OpenRegular(resolved)
	if err != nil {
		return "", fmt.Errorf("failed to open %s for quarantine: %w", resolved, err)
	}
	defer src.Close()

	if info.Size() > maxSize {
		return "", fmt.Errorf("file %s is %d bytes, exceeds quarantine max_file_size (%d): %w", resolved, info.Size(), maxSize, ErrFileTooLarge)
	}

	if qm.cfg.EnableEncryption && info.Size() > bigFileThreshold {
		select {
		case qm.big <- struct{}{}:
			defer func() { <-qm.big }()

		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	originalPath := canonicalPath(resolved)
	uid, gid, username, groupName := captureOwnership(info)

	metadata := Metadata{
		OriginalPath:    originalPath,
		DetectionInfo:   detectionInfo,
		DetectionEngine: detectionEngine,
		FileMode:        uint32(info.Mode()),
		FileModeStr:     info.Mode().String(),
		UID:             uid,
		GID:             gid,
		Username:        username,
		GroupName:       groupName,
		ModTime:         info.ModTime(),
		FileSize:        info.Size(),
		QuarantinedAt:   time.Now(),
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", fmt.Errorf("failed to generate unique quarantine ID: %w", err)
	}

	quarantinePath := filepath.Join(qm.cfg.Path, fmt.Sprintf("%s.%s%s",
		util.CutRunes(filepath.Base(originalPath), maxBaseNameLen), hex.EncodeToString(idBytes), quarantinedSuffix))
	metadata.QuarantinePath = quarantinePath

	stagedPath, err := qm.stage(src, maxSize, &metadata)
	if err != nil {
		return "", err
	}

	if err := os.Rename(stagedPath, quarantinePath); err != nil {
		os.Remove(stagedPath)
		return "", fmt.Errorf("failed to place quarantined file: %w", err)
	}

	metadataPath := quarantinePath + metadataSuffix
	rollback := func() {
		os.Remove(quarantinePath)
		os.Remove(metadataPath)
	}

	metadataBytes, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		rollback()
		return "", fmt.Errorf("failed to marshal quarantine metadata: %w", err)
	}

	if err := util.WriteFileAtomic(metadataPath, metadataBytes, 0o600); err != nil {
		rollback()
		return "", fmt.Errorf("failed to write quarantine metadata file: %w", err)
	}

	if err := os.Chmod(quarantinePath, filePerm); err != nil {
		log.Warn("Failed to set restrictive permissions on quarantined file", "file", quarantinePath, "error", err)
	}

	// The original goes last: every earlier failure leaves it untouched.
	if err := removeIfSame(resolved, info); err != nil {
		rollback()
		return "", err
	}

	log.Info("File quarantined",
		"original_path", originalPath,
		"quarantine_path", quarantinePath,
		"detection_info", detectionInfo,
		"detection_engine", detectionEngine,
		"mode", metadata.FileModeStr,
		"owner", fmt.Sprintf("%s(%d):%s(%d)", username, uid, groupName, gid),
		"encrypted", metadata.encrypted())

	return quarantinePath, nil
}

// stage writes src (encrypted when configured) to a fresh file inside the
// quarantine directory and returns its path. O_EXCL creation in the 0700
// directory means no planted symlink can be followed.
func (qm *QuarantineManager) stage(src io.Reader, maxSize int64, metadata *Metadata) (string, error) {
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

	limited := io.LimitReader(src, maxSize+1)

	if qm.cfg.EnableEncryption {
		if qm.cfg.EncryptionKey == "" {
			return fail(errors.New("quarantine encryption is enabled but encryption_key is empty in config"))
		}

		if qm.cfg.EncryptionKey == config.DefaultEncryptionKey {
			qm.warnKeyOnce.Do(func() {
				log.Warn("Quarantine encryption_key is the shipped default; set a private key")
			})
		}

		plaintext, err := io.ReadAll(limited)
		if err != nil {
			return fail(fmt.Errorf("failed to read file for quarantine: %w", err))
		}

		if int64(len(plaintext)) > maxSize {
			return fail(fmt.Errorf("file grew beyond quarantine max_file_size (%d): %w", maxSize, ErrFileTooLarge))
		}

		sealed, wrappedKey, nonce, sealErr := sealWithFreshKey(plaintext, deriveMasterKey(qm.cfg.EncryptionKey))
		if sealErr != nil {
			log.Error("Failed to encrypt file, quarantining unencrypted", "error", sealErr)
			sealed = plaintext
		} else {
			metadata.EncryptionKey = wrappedKey
			metadata.Nonce = nonce
		}

		if _, err := tmp.Write(sealed); err != nil {
			return fail(fmt.Errorf("failed to write quarantined data: %w", err))
		}
	} else {
		n, err := io.Copy(tmp, limited)
		if err != nil {
			return fail(fmt.Errorf("failed to copy file into quarantine: %w", err))
		}

		if n > maxSize {
			return fail(fmt.Errorf("file grew beyond quarantine max_file_size (%d): %w", maxSize, ErrFileTooLarge))
		}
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

// removeIfSame deletes path only if it is still the file that was quarantined.
func removeIfSame(path string, quarantined os.FileInfo) error {
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to stat original %s after quarantine copy: %w", path, err)
	}

	if !os.SameFile(quarantined, current) {
		return fmt.Errorf("original %s changed during quarantine, leaving it in place", path)
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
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

	if err := checkRestoreTarget(metadata.OriginalPath, force); err != nil {
		return "", err
	}

	if err := qm.extract(quarantinePath, &metadata, metadata.OriginalPath, force); err != nil {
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

	if err := checkTarget(destPath, force); err != nil {
		return "", err
	}

	if err := qm.extract(quarantinePath, &metadata, destPath, force); err != nil {
		return "", err
	}

	notePath := destPath + ".original-path.txt"
	if err := checkTarget(notePath, true); err != nil {
		log.Warn("Skipping original-path note", "file", notePath, "error", err)
	} else if err := os.WriteFile(notePath, []byte(metadata.OriginalPath+"\n"), 0o600); err != nil {
		log.Warn("Failed to write original-path note", "file", notePath, "error", err)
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
	maxSize, err := qm.maxFileSize()
	if err != nil {
		return nil, nil, err
	}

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

	info, err := src.Stat()
	if err != nil {
		return fail(fmt.Errorf("failed to stat quarantined file %s: %w", quarantinePath, err))
	}

	if info.Size() > maxSize+gcmTagSize {
		return fail(fmt.Errorf("quarantined file %s is %d bytes, exceeds quarantine max_file_size (%d): %w", quarantinePath, info.Size(), maxSize, ErrFileTooLarge))
	}

	// Decryption follows what the metadata says, not the current config: turning
	// encryption off must not turn existing ciphertext into "restored" garbage.
	if !metadata.encrypted() {
		return src, release, nil
	}

	if qm.cfg.EncryptionKey == "" {
		return fail(errors.New("quarantined file is encrypted but encryption_key is empty in config"))
	}

	ciphertext, err := io.ReadAll(io.LimitReader(src, maxSize+gcmTagSize+1))
	if err != nil {
		return fail(fmt.Errorf("failed to read ciphertext: %w", err))
	}

	opened, err := openWithWrappedKey(ciphertext, metadata.EncryptionKey, metadata.Nonce, deriveMasterKey(qm.cfg.EncryptionKey))
	if err != nil {
		return fail(fmt.Errorf("failed to decrypt quarantined file: %w", err))
	}

	return bytes.NewReader(opened), release, nil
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

// extract writes the plaintext of a quarantined file to dest through a temp
// file created beside it, then renames it into place. The temp file is
// created exclusively, so nothing planted at dest or the temp name is followed.
func (qm *QuarantineManager) extract(quarantinePath string, metadata *Metadata, dest string, force bool) error {
	plain, release, err := qm.openPlain(quarantinePath, metadata)
	if err != nil {
		return err
	}
	defer release()

	tmp, err := os.CreateTemp(filepath.Dir(dest), ".lmd-restore-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp file beside %s: %w", dest, err)
	}

	tmpPath := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}

	if _, err := io.Copy(tmp, plain); err != nil {
		return fail(fmt.Errorf("failed to write restored data: %w", err))
	}

	applyFileAttrs(tmp, metadata)

	if err := tmp.Sync(); err != nil {
		return fail(fmt.Errorf("failed to sync restored data: %w", err))
	}

	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to close restored file: %w", err)
	}

	// Check-then-rename is racy only against a local attacker who can already
	// write in dest's directory; os.Link would be no-clobber but not portable.
	if err := checkTarget(dest, force); err != nil {
		os.Remove(tmpPath)
		return err
	}

	if err := os.Rename(tmpPath, dest); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to move restored file to %s: %w", dest, err)
	}

	return nil
}

// checkRestoreTarget validates the original path of a restore: its parent must
// not have become a symlink since the file was quarantined (the stored path is
// symlink-free), and the target itself must be safe to replace.
func checkRestoreTarget(dest string, force bool) error {
	parent := filepath.Dir(dest)

	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("failed to recreate parent directory for %s: %w", dest, err)
	}

	real, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("failed to resolve parent directory of %s: %w", dest, err)
	}

	if !samePath(real, filepath.Clean(parent)) {
		return fmt.Errorf("%w: %s resolves to %s", ErrUnsafeTarget, parent, real)
	}

	return checkTarget(dest, force)
}

// checkTarget rejects symlinks and directories at dest, and existing files unless force.
func checkTarget(dest string, force bool) error {
	info, err := os.Lstat(dest)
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

// sealWithFreshKey encrypts plaintext under a new random file key and returns
// that key wrapped with masterKey.
func sealWithFreshKey(plaintext, masterKey []byte) (sealed, wrappedKey, nonce []byte, err error) {
	fileKey := make([]byte, 32)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate file encryption key: %w", err)
	}

	gcm, err := newGCM(fileKey)
	if err != nil {
		return nil, nil, nil, err
	}

	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	masterGCM, err := newGCM(masterKey)
	if err != nil {
		return nil, nil, nil, err
	}

	keyNonce := make([]byte, masterGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, keyNonce); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate nonce for master key encryption: %w", err)
	}

	return gcm.Seal(nil, nonce, plaintext, nil), masterGCM.Seal(keyNonce, keyNonce, fileKey, nil), nonce, nil
}

// openWithWrappedKey unwraps the file key with masterKey and decrypts ciphertext.
func openWithWrappedKey(ciphertext, wrappedKey, nonce, masterKey []byte) ([]byte, error) {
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

	gcm, err := newGCM(fileKey)
	if err != nil {
		return nil, err
	}

	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size: expected %d, got %d", gcm.NonceSize(), len(nonce))
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt file: %w", err)
	}

	return plaintext, nil
}

// deriveMasterKey converts a passphrase to a 32-byte AES-256 key via SHA-256.
func deriveMasterKey(passphrase string) []byte {
	hash := sha256.Sum256([]byte(passphrase))
	return hash[:]
}
