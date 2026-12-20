package quarantine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

type env struct {
	qm      *QuarantineManager
	qDir    string
	workDir string
}

func newEnv(t *testing.T, encrypt bool) *env {
	t.Helper()

	// EvalSymlinks keeps expected paths stable where the temp dir is itself a symlink.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.QuarantineConfig{
		Enabled:          true,
		Path:             filepath.Join(root, "q"),
		EnableEncryption: encrypt,
		EncryptionKey:    "test-key",
		MaxFileSize:      "1M",
	}

	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}

	return &env{qm: NewQuarantineManager(cfg), qDir: cfg.Path, workDir: work}
}

func (e *env) write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(e.workDir, name)
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestQuarantineRestoreRoundTrip(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		e := newEnv(t, encrypt)
		orig := e.write(t, "evil.php", "malicious content")

		qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig.Test", "LMD")
		if err != nil {
			t.Fatalf("encrypt=%v quarantine: %v", encrypt, err)
		}

		if _, err := os.Lstat(orig); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("encrypt=%v: original still present after quarantine", encrypt)
		}

		restored, err := e.qm.Restore(context.Background(), qPath, false)
		if err != nil {
			t.Fatalf("encrypt=%v restore: %v", encrypt, err)
		}

		got, err := os.ReadFile(restored)
		if err != nil || string(got) != "malicious content" {
			t.Fatalf("encrypt=%v restored content %q, %v", encrypt, got, err)
		}

		if info, _ := os.Stat(restored); info.Mode().Perm() != 0o640 {
			t.Errorf("encrypt=%v restored mode %v, want 0640", encrypt, info.Mode().Perm())
		}

		if _, err := os.Stat(qPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("encrypt=%v: quarantine file left behind", encrypt)
		}
	}
}

func TestQuarantineIgnoresPlantedTempSymlink(t *testing.T) {
	e := newEnv(t, true)
	orig := e.write(t, "evil.php", "payload")
	victim := e.write(t, "victim.txt", "do not touch")

	if err := os.Symlink(victim, orig+".enc.tmp"); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD"); err != nil {
		t.Fatalf("quarantine: %v", err)
	}

	got, _ := os.ReadFile(victim)
	if string(got) != "do not touch" {
		t.Fatalf("victim overwritten through planted symlink: %q", got)
	}
	if info, _ := os.Stat(victim); info.Mode().Perm() == 0 {
		t.Fatal("victim chmod'ed through planted symlink")
	}
}

func TestQuarantineLongFilename(t *testing.T) {
	e := newEnv(t, true)
	orig := e.write(t, strings.Repeat("a", 250), "payload")

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatalf("quarantine long name: %v", err)
	}

	if _, err := e.qm.Restore(context.Background(), qPath, false); err != nil {
		t.Fatalf("restore long name: %v", err)
	}
}

func TestQuarantineSymlinkQuarantinesTarget(t *testing.T) {
	e := newEnv(t, false)
	target := e.write(t, "real.php", "payload")
	link := filepath.Join(e.workDir, "link.php")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Quarantine(context.Background(), link, "Sig", "LMD"); err != nil {
		t.Fatalf("quarantine via symlink: %v", err)
	}

	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("symlink target (the real malware) left in place")
	}
}

func TestQuarantineFIFORejected(t *testing.T) {
	e := newEnv(t, false)
	fifo := filepath.Join(e.workDir, "fifo")
	if err := mkfifo(fifo); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}

	if _, err := e.qm.Quarantine(context.Background(), fifo, "Sig", "LMD"); err == nil {
		t.Fatal("expected FIFO to be rejected")
	}
}

func TestQuarantineTooLarge(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "big", strings.Repeat("x", 2<<20))

	_, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("err = %v, want ErrFileTooLarge", err)
	}
	if _, statErr := os.Stat(orig); statErr != nil {
		t.Fatal("oversized file must stay in place")
	}
}

func TestRestoreDecryptsWhenEncryptionLaterDisabled(t *testing.T) {
	e := newEnv(t, true)
	orig := e.write(t, "evil.php", "secret payload")

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	e.qm.cfg.EnableEncryption = false

	restored, err := e.qm.Restore(context.Background(), qPath, false)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}

	got, _ := os.ReadFile(restored)
	if string(got) != "secret payload" {
		t.Fatalf("restored ciphertext instead of plaintext: %q", got)
	}
}

func TestRestoreRefusesSymlinkAndExistingTarget(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "evil.php", "payload")
	victim := e.write(t, "victim.txt", "do not touch")

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(victim, orig); err != nil {
		t.Fatal(err)
	}
	if _, err := e.qm.Restore(context.Background(), qPath, true); err == nil {
		t.Fatal("restore must refuse a symlink at the original path, even with force")
	}
	if got, _ := os.ReadFile(victim); string(got) != "do not touch" {
		t.Fatalf("victim overwritten: %q", got)
	}

	os.Remove(orig)
	e.write(t, "evil.php", "clean replacement")

	if _, err := e.qm.Restore(context.Background(), qPath, false); !errors.Is(err, ErrTargetExists) {
		t.Fatalf("err = %v, want ErrTargetExists", err)
	}
	if got, _ := os.ReadFile(orig); string(got) != "clean replacement" {
		t.Fatal("existing file was clobbered without force")
	}
	if _, err := os.Stat(qPath); err != nil {
		t.Fatal("quarantine entry must survive a refused restore")
	}

	if _, err := e.qm.Restore(context.Background(), qPath, true); err != nil {
		t.Fatalf("restore with force: %v", err)
	}
	if got, _ := os.ReadFile(orig); string(got) != "payload" {
		t.Fatalf("forced restore content %q", got)
	}
}

func TestRestoreRefusesSymlinkedParent(t *testing.T) {
	e := newEnv(t, false)
	sub := filepath.Join(e.workDir, "sub")
	os.MkdirAll(sub, 0o755)
	orig := filepath.Join(sub, "evil.php")
	os.WriteFile(orig, []byte("payload"), 0o644)

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	elsewhere := filepath.Join(e.workDir, "elsewhere")
	os.MkdirAll(elsewhere, 0o755)
	os.Remove(sub)
	if err := os.Symlink(elsewhere, sub); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Restore(context.Background(), qPath, false); err == nil {
		t.Fatal("restore must refuse when the parent became a symlink")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("restore wrote through the symlinked parent: %v", entries)
	}
}

func TestExportToKeepsEntry(t *testing.T) {
	e := newEnv(t, true)
	orig := e.write(t, "evil.php", "payload")

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(e.workDir, "export", "sample.bin")
	if _, err := e.qm.ExportTo(context.Background(), qPath, dest, false); err != nil {
		t.Fatalf("export: %v", err)
	}

	if got, _ := os.ReadFile(dest); string(got) != "payload" {
		t.Fatalf("exported content %q", got)
	}
	if _, err := os.Stat(qPath); err != nil {
		t.Fatal("export must keep the quarantine entry")
	}
}

func TestResolveByIDRejectsPathsOutsideQuarantine(t *testing.T) {
	e := newEnv(t, false)
	outside := e.write(t, "passwd", "root:x")

	if _, err := e.qm.ResolveByID(outside); err == nil {
		t.Fatal("ResolveByID must reject an existing path outside the quarantine dir")
	}
}

func TestIsQuarantineArtifact(t *testing.T) {
	qDir := filepath.Join(string(filepath.Separator), "var", "lib", "q")

	cases := map[string]bool{
		filepath.Join(qDir, "a.php.abc.quarantined"):                         true,
		filepath.Join(qDir, "a.quarantined.metadata.json"):                   true,
		filepath.Join(qDir, "q-123.tmp"):                                     true,
		filepath.Join(qDir+"-other", "a.php"):                                false,
		filepath.Join("var", "www", "payload.quarantined"):                   false,
		filepath.Join(string(filepath.Separator), "var", "www", "x.enc.tmp"): false,
	}

	for path, want := range cases {
		if got := IsQuarantineArtifact(path, qDir); got != want {
			t.Errorf("IsQuarantineArtifact(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestList(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "evil.php", "payload")

	if _, err := e.qm.Quarantine(context.Background(), orig, "Sig.One", "LMD"); err != nil {
		t.Fatal(err)
	}

	entries, err := e.qm.List(context.Background())
	if err != nil || len(entries) != 1 {
		t.Fatalf("List = %v, %v", entries, err)
	}
	if entries[0].OriginalPath != orig || entries[0].DetectionInfo != "Sig.One" || len(entries[0].ShortID) != 8 {
		t.Fatalf("unexpected entry %+v", entries[0])
	}
}

func TestConcurrentLargeArchivesAreBothQuarantined(t *testing.T) {
	e := newEnv(t, true)
	e.qm.cfg.MaxFileSize = "100M"

	content := strings.Repeat("A", 5<<20)
	paths := []string{e.write(t, "one.zip", content), e.write(t, "two.zip", content)}

	var wg sync.WaitGroup
	errs := make([]error, len(paths))

	for i, p := range paths {
		wg.Add(1)

		go func() {
			defer wg.Done()
			_, errs[i] = e.qm.Quarantine(context.Background(), p, "Known.Bad (in archive: x.php)", "MD5")
		}()
	}

	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("archive %d: %v", i, err)
		}

		if _, statErr := os.Stat(paths[i]); !os.IsNotExist(statErr) {
			t.Errorf("original %s still present after quarantine", paths[i])
		}
	}

	entries, err := e.qm.List(context.Background())
	if err != nil || len(entries) != 2 {
		t.Fatalf("list = %d entries, err %v", len(entries), err)
	}
}

func TestDigestHashesThePlaintextFromQuarantine(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		e := newEnv(t, encrypt)
		orig := e.write(t, "evil.php", "payload bytes")

		qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
		if err != nil {
			t.Fatal(err)
		}

		d, err := e.qm.Digest(qPath)
		if err != nil {
			t.Fatalf("encrypt=%v: %v", encrypt, err)
		}

		sum := sha256.Sum256([]byte("payload bytes"))
		if d.SHA256 != hex.EncodeToString(sum[:]) || d.Size != 13 || d.OriginalPath != orig {
			t.Errorf("encrypt=%v: digest = %+v", encrypt, d)
		}

		if info, err := os.Stat(qPath); err != nil || info.Mode().Perm() != filePerm {
			t.Errorf("encrypt=%v: quarantined file not locked down again: %v %v", encrypt, info, err)
		}
	}
}

func TestLeftoverStagingFilesAreSweptButFreshOnesAreKept(t *testing.T) {
	e := newEnv(t, false)
	os.MkdirAll(e.qDir, 0o700)

	stale := filepath.Join(e.qDir, "q-123.tmp")
	staleMeta := filepath.Join(e.qDir, ".lmd-456.tmp")
	fresh := filepath.Join(e.qDir, "q-789.tmp")

	for _, p := range []string{stale, staleMeta, fresh} {
		os.WriteFile(p, []byte("plaintext malware"), 0o600)
	}

	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(stale, old, old)
	os.Chtimes(staleMeta, old, old)

	if _, err := e.qm.Quarantine(context.Background(), e.write(t, "a.php", "x"), "Sig", "LMD"); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{stale, staleMeta} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was not swept", filepath.Base(p))
		}
	}

	if _, err := os.Stat(fresh); err != nil {
		t.Error("a fresh staging file may belong to a quarantine in progress")
	}
}

func TestQuarantineRefusesAnUnsetSizeLimit(t *testing.T) {
	e := newEnv(t, false)
	e.qm.cfg.MaxFileSize = ""

	if _, err := e.qm.Quarantine(context.Background(), e.write(t, "a.php", "x"), "Sig", "LMD"); err == nil {
		t.Fatal("an empty max_file_size must be an error, not a silent default")
	}
}

func TestEncryptedFilesBeyondOldMemoryLimitsRoundTrip(t *testing.T) {
	e := newEnv(t, true)
	e.qm.cfg.MaxFileSize = "100M"

	content := bytes.Repeat([]byte("0123456789abcdef"), 6<<20/16+3)
	orig := e.write(t, "big.bin", string(content))

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	meta, err := readMetadata(qPath)
	if err != nil || meta.ChunkSize != chunkSize || len(meta.Nonce) != 0 || !meta.encrypted() {
		t.Fatalf("metadata = %+v, %v; want the streamed format", meta, err)
	}

	d, err := e.qm.Digest(qPath)
	if want := sha256.Sum256(content); err != nil || d.SHA256 != hex.EncodeToString(want[:]) || d.Size != int64(len(content)) {
		t.Fatalf("digest = %+v, %v", d, err)
	}

	restored, err := e.qm.Restore(context.Background(), qPath, false)
	if err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(restored); !bytes.Equal(got, content) {
		t.Fatal("restored content differs")
	}
}

func TestDamagedEncryptedEntryIsNotRestored(t *testing.T) {
	e := newEnv(t, true)
	orig := e.write(t, "evil.php", strings.Repeat("payload ", 40000))

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(qPath, 0o600); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(qPath)
	data[len(data)-20] ^= 1

	if err := os.WriteFile(qPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Restore(context.Background(), qPath, false); !errors.Is(err, errDamaged) {
		t.Fatalf("err = %v, want errDamaged", err)
	}

	if _, err := os.Stat(orig); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a half-decrypted file was left at the original path")
	}

	if entries, _ := os.ReadDir(e.workDir); len(entries) != 0 {
		t.Fatalf("restore left files behind: %v", entries)
	}

	if info, err := os.Stat(qPath); err != nil || info.Mode().Perm() != filePerm {
		t.Fatalf("the entry must stay, locked down: %v %v", info, err)
	}
}

func TestUnsupportedChunkSizeInMetadataIsRefused(t *testing.T) {
	e := newEnv(t, true)

	qPath, err := e.qm.Quarantine(context.Background(), e.write(t, "a.php", "x"), "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	meta, _ := readMetadata(qPath)
	meta.ChunkSize = 1 << 30

	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(qPath+metadataSuffix, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Digest(qPath); err == nil || !strings.Contains(err.Error(), "chunk size") {
		t.Fatalf("err = %v, want an unsupported chunk size error", err)
	}
}

// writeLegacy stores content the way versions before streaming did: one
// AES-GCM seal of the whole file.
func writeLegacy(t *testing.T, e *env, content string) string {
	t.Helper()

	aead, wrapped, err := newFileKey(deriveMasterKey(e.qm.cfg.EncryptionKey))
	if err != nil {
		t.Fatal(err)
	}

	nonce := randomBytes(aead.NonceSize())

	if err := os.MkdirAll(e.qDir, 0o700); err != nil {
		t.Fatal(err)
	}

	qPath := filepath.Join(e.qDir, "old.php.00112233445566778899aabbccddeeff"+quarantinedSuffix)
	if err := os.WriteFile(qPath, aead.Seal(nil, nonce, []byte(content), nil), 0o000); err != nil {
		t.Fatal(err)
	}

	meta := Metadata{
		OriginalPath: filepath.Join(e.workDir, "old.php"), QuarantinePath: qPath, FileMode: 0o640,
		FileSize: int64(len(content)), EncryptionKey: wrapped, Nonce: nonce,
	}

	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(qPath+metadataSuffix, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	return qPath
}

func TestEntriesFromBeforeStreamingStillRestore(t *testing.T) {
	e := newEnv(t, true)
	qPath := writeLegacy(t, e, "old malware")

	d, err := e.qm.Digest(qPath)
	if want := sha256.Sum256([]byte("old malware")); err != nil || d.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %+v, %v", d, err)
	}

	restored, err := e.qm.Restore(context.Background(), qPath, false)
	if err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(restored); string(got) != "old malware" {
		t.Fatalf("restored %q", got)
	}
}

func TestEntriesFromBeforeStreamingKeepTheirMemoryBound(t *testing.T) {
	e := newEnv(t, true)
	qPath := writeLegacy(t, e, strings.Repeat("A", 2<<20))

	if _, err := e.qm.Digest(qPath); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("err = %v, want ErrFileTooLarge for a whole-file entry over max_file_size", err)
	}
}

func TestExportDropsSetuidAndOpenPermissions(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "evil.bin", "payload")

	if err := os.Chmod(orig, 0o4755); err != nil {
		t.Fatal(err)
	}

	qPath, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(e.workDir, "export", "sample.bin")
	if _, err := e.qm.ExportTo(context.Background(), qPath, dest, false); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode() != 0o600 {
		t.Fatalf("exported mode = %v, want -rw-------", info.Mode())
	}
}

func TestQuarantineStopsWhenCancelled(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "evil.php", "payload")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := e.qm.Quarantine(ctx, orig, "Sig", "LMD"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}

	if _, err := os.Stat(orig); err != nil {
		t.Fatal("the original must stay when the copy was cancelled")
	}
}

func quarantineOne(t *testing.T, e *env, name, content string) string {
	t.Helper()

	qPath, err := e.qm.Quarantine(context.Background(), e.write(t, name, content), "Sig.Test", "LMD")
	if err != nil {
		t.Fatal(err)
	}

	return qPath
}

func TestRemoveDeletesTheEntryAndItsMetadata(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		e := newEnv(t, encrypt)
		qPath := quarantineOne(t, e, "evil.php", "payload")
		keep := quarantineOne(t, e, "other.php", "other")

		if err := e.qm.Remove(context.Background(), qPath); err != nil {
			t.Fatalf("encrypt=%v: %v", encrypt, err)
		}

		for _, p := range []string{qPath, qPath + metadataSuffix} {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("encrypt=%v: %s still exists (%v)", encrypt, p, err)
			}
		}

		list, err := e.qm.List(context.Background())
		if err != nil || len(list) != 1 || list[0].QuarantinePath != keep {
			t.Errorf("encrypt=%v: list after remove = %+v, %v; want only the other entry", encrypt, list, err)
		}
	}
}

func TestRemoveOfAnUnknownEntryFailsAndChangesNothing(t *testing.T) {
	e := newEnv(t, false)
	keep := quarantineOne(t, e, "evil.php", "payload")

	if err := e.qm.Remove(context.Background(), filepath.Join(e.qDir, "nothing.00112233445566778899aabbccddeeff"+quarantinedSuffix)); err == nil {
		t.Fatal("removing an entry that does not exist must be an error")
	}

	if _, err := os.Lstat(keep); err != nil {
		t.Fatalf("an unrelated entry was touched: %v", err)
	}
}

func TestRemoveToleratesAMissingMetadataFile(t *testing.T) {
	e := newEnv(t, false)
	qPath := quarantineOne(t, e, "evil.php", "payload")

	if err := os.Remove(qPath + metadataSuffix); err != nil {
		t.Fatal(err)
	}

	if err := e.qm.Remove(context.Background(), qPath); err != nil {
		t.Fatalf("a missing sidecar must not block removal: %v", err)
	}

	if _, err := os.Lstat(qPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the data file is still there")
	}
}

func TestResolveByID(t *testing.T) {
	e := newEnv(t, false)
	qPath := quarantineOne(t, e, "evil.php", "payload")

	list, err := e.qm.List(context.Background())
	if err != nil || len(list) != 1 {
		t.Fatalf("list %v %v", list, err)
	}

	id := list[0].ID
	if len(id) != 32 {
		t.Fatalf("id %q is not 32 hex characters", id)
	}

	for _, ok := range []string{id, id[:8], id[:4], qPath} {
		if got, err := e.qm.ResolveByID(ok); err != nil || got != qPath {
			t.Errorf("ResolveByID(%q) = %q, %v; want %q", ok, got, err, qPath)
		}
	}

	bad := map[string]string{
		"unknown":        "ffffffff",
		"too short":      id[:3],
		"empty":          "",
		"missing path":   filepath.Join(e.qDir, "gone.00112233445566778899aabbccddeeff"+quarantinedSuffix),
		"a sidecar path": qPath + metadataSuffix,
		"a directory":    e.qDir,
	}

	for name, in := range bad {
		if got, err := e.qm.ResolveByID(in); err == nil {
			t.Errorf("%s: ResolveByID(%q) = %q, want an error", name, in, got)
		}
	}
}

func TestResolveByIDRefusesAnAmbiguousShortID(t *testing.T) {
	e := newEnv(t, false)

	if err := os.MkdirAll(e.qDir, 0o700); err != nil {
		t.Fatal(err)
	}

	first := filepath.Join(e.qDir, "a.php.abcd1111222233334444555566667777"+quarantinedSuffix)
	second := filepath.Join(e.qDir, "b.php.abcd9999222233334444555566667777"+quarantinedSuffix)

	for _, p := range []string{first, second} {
		if err := os.WriteFile(p, nil, 0o000); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := e.qm.ResolveByID("abcd"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("err = %v, want an ambiguous ID error", err)
	}

	if got, err := e.qm.ResolveByID("abcd1"); err != nil || got != first {
		t.Fatalf("one more character must settle it: %q %v", got, err)
	}
}

func TestResolveByIDWithoutAQuarantineDirectory(t *testing.T) {
	e := newEnv(t, false)

	if _, err := e.qm.ResolveByID("abcdef12"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v, want a missing directory error", err)
	}

	if list, err := e.qm.List(context.Background()); err != nil || list != nil {
		t.Fatalf("an empty quarantine lists nothing: %v %v", list, err)
	}
}

func TestDamagedMetadataBlocksEveryUseAndKeepsTheData(t *testing.T) {
	e := newEnv(t, false)
	qPath := quarantineOne(t, e, "evil.php", "payload")

	if err := os.WriteFile(qPath+metadataSuffix, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	if _, err := e.qm.Restore(ctx, qPath, false); err == nil {
		t.Error("restore with damaged metadata must fail")
	}

	if _, err := e.qm.ExportTo(ctx, qPath, filepath.Join(e.workDir, "out.bin"), false); err == nil {
		t.Error("export with damaged metadata must fail")
	}

	if _, err := e.qm.Digest(qPath); err == nil {
		t.Error("digest with damaged metadata must fail")
	}

	if list, err := e.qm.List(ctx); err != nil || len(list) != 0 {
		t.Errorf("an unreadable entry is skipped by List: %v %v", list, err)
	}

	if _, err := os.Lstat(qPath); err != nil {
		t.Errorf("the data file must survive: %v", err)
	}

	if _, err := os.Lstat(filepath.Join(e.workDir, "out.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a failed export left a file")
	}
}

func TestMissingMetadataBlocksRestore(t *testing.T) {
	e := newEnv(t, false)
	qPath := quarantineOne(t, e, "evil.php", "payload")

	if err := os.Remove(qPath + metadataSuffix); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Restore(context.Background(), qPath, false); err == nil {
		t.Fatal("no metadata, no original path: restore must fail")
	}
}

func TestRestoreWithTheWrongKeyFailsAndKeepsTheEntry(t *testing.T) {
	e := newEnv(t, true)
	qPath := quarantineOne(t, e, "evil.php", "payload")

	for name, key := range map[string]string{"another key": "not-the-key", "no key": ""} {
		e.qm.cfg.EncryptionKey = key

		if _, err := e.qm.Restore(context.Background(), qPath, false); err == nil {
			t.Errorf("%s: restore must fail", name)
		}

		if _, err := e.qm.Digest(qPath); err == nil {
			t.Errorf("%s: digest must fail", name)
		}

		if _, err := e.qm.ExportTo(context.Background(), qPath, filepath.Join(e.workDir, "out.bin"), false); err == nil {
			t.Errorf("%s: export must fail", name)
		}
	}

	if entries, _ := os.ReadDir(e.workDir); len(entries) != 0 {
		t.Errorf("a failed restore left files behind: %v", entries)
	}

	if info, err := os.Stat(qPath); err != nil || info.Mode().Perm() != filePerm {
		t.Fatalf("the entry must stay, locked down: %v %v", info, err)
	}

	e.qm.cfg.EncryptionKey = "test-key"

	if _, err := e.qm.Restore(context.Background(), qPath, false); err != nil {
		t.Fatalf("the right key still restores it: %v", err)
	}
}

func TestExportToCustomPathNeedsForceToReplaceAFile(t *testing.T) {
	e := newEnv(t, true)
	qPath := quarantineOne(t, e, "evil.php", "payload")

	dest := filepath.Join(e.workDir, "analysis", "sample.bin")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(dest, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.ExportTo(context.Background(), qPath, dest, false); !errors.Is(err, ErrTargetExists) {
		t.Fatalf("err = %v, want ErrTargetExists", err)
	}

	if got, _ := os.ReadFile(dest); string(got) != "mine" {
		t.Fatalf("an existing file was replaced without force: %q", got)
	}

	if _, err := e.qm.ExportTo(context.Background(), qPath, dest, true); err != nil {
		t.Fatalf("force: %v", err)
	}

	if got, _ := os.ReadFile(dest); string(got) != "payload" {
		t.Fatalf("exported content %q", got)
	}

	note, err := os.ReadFile(dest + ".original-path.txt")
	if err != nil || strings.TrimSpace(string(note)) != filepath.Join(e.workDir, "evil.php") {
		t.Fatalf("original-path note %q, %v", note, err)
	}

	if _, err := os.Stat(qPath); err != nil {
		t.Fatal("an export keeps the entry")
	}

	if _, err := e.qm.ExportTo(context.Background(), qPath, e.workDir, true); err == nil {
		t.Error("exporting over a directory must fail")
	}
}

func TestRestoreWhereTheFolderCannotBeWrittenLeavesNothingBehind(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes anywhere")
	}

	e := newEnv(t, true)
	qPath := quarantineOne(t, e, "evil.php", strings.Repeat("payload ", 20000))

	if err := os.Chmod(e.workDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.workDir, 0o755) })

	if _, err := e.qm.Restore(context.Background(), qPath, false); err == nil {
		t.Fatal("restore into a read-only folder must fail")
	}

	os.Chmod(e.workDir, 0o755)

	if entries, _ := os.ReadDir(e.workDir); len(entries) != 0 {
		t.Fatalf("a failed restore left files behind: %v", entries)
	}

	if info, err := os.Stat(qPath); err != nil || info.Mode().Perm() != filePerm {
		t.Fatalf("the entry must stay, locked down: %v %v", info, err)
	}

	if _, err := e.qm.Restore(context.Background(), qPath, false); err != nil {
		t.Fatalf("restore after the folder is writable again: %v", err)
	}
}

func TestQuarantineFailsCleanlyWhenTheStoreCannotBeCreated(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "evil.php", "payload")

	if err := os.WriteFile(e.qDir, []byte("a file where the folder should be"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := e.qm.Quarantine(context.Background(), orig, "Sig", "LMD"); err == nil {
		t.Fatal("quarantine must fail when its folder cannot be made")
	}

	if got, err := os.ReadFile(orig); err != nil || string(got) != "payload" {
		t.Fatalf("the file must stay where it was: %q %v", got, err)
	}
}

func TestQuarantineRefusesWhatIsNotAFile(t *testing.T) {
	e := newEnv(t, false)

	if _, err := e.qm.Quarantine(context.Background(), filepath.Join(e.workDir, "missing"), "Sig", "LMD"); err == nil {
		t.Error("a missing file must be an error")
	}

	if _, err := e.qm.Quarantine(context.Background(), e.workDir, "Sig", "LMD"); err == nil {
		t.Error("a directory must be an error")
	}
}
