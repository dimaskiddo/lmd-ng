package updater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/disinfect"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
	"github.com/dimaskiddo/lmd-ng/pkg/clamav"
)

// Updater handles downloading and applying signature database updates.
// It supports both LMD native signatures and ClamAV CVD databases.
type Updater struct {
	cfg *config.Config

	// httpClient has an overall timeout and serves small requests (versions,
	// checksums). dlClient serves bulk downloads: only connection setup is
	// time-limited, and the caller's context bounds the transfer, since a total
	// timeout would cut off large databases such as main.cvd on slow links.
	httpClient *http.Client
	dlClient   *http.Client
}

// NewUpdater creates and initializes a new Updater.
func NewUpdater(cfg *config.Config) *Updater {
	timeout := cfg.Updater.Timeout()

	return &Updater{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: timeout},
		dlClient:   util.NewDownloadClient(timeout),
	}
}

// updateTimeout bounds one full update run.
const updateTimeout = 30 * time.Minute

// Update performs all configured signature updates (LMD and/or ClamAV). It
// reports whether any signatures changed, and joins the errors of every
// source that failed, so one broken source does not hide another's update.
func (u *Updater) Update(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	var changed bool
	var errs []error

	if u.cfg.Updater.AutoUpdateSignatures {
		log.Info("Checking for LMD signature updates")

		didUpdate, err := u.updateLMDSignatures(ctx)
		if err != nil {
			log.Error("LMD signature update failed", "error", err)
			errs = append(errs, fmt.Errorf("LMD signatures: %w", err))
		}

		changed = changed || didUpdate

		// A rule pack that cannot be fetched only disables cleaning.
		if err == nil && u.cfg.Quarantine.Clean && (didUpdate || !hasStockRules(u.cfg.CleanRulesDir())) {
			if cleanErr := u.updateCleanRules(ctx); cleanErr != nil {
				log.Warn("Cleaner rule update failed", "error", cleanErr)
			}
		}
	}

	if u.cfg.Updater.ClamAVUpdateEnabled && u.cfg.Scanner.ClamAVEnabled {
		log.Info("Checking for ClamAV database updates")

		didUpdate, err := u.updateClamAV(ctx)
		if err != nil {
			log.Error("ClamAV database update failed", "error", err)
			errs = append(errs, fmt.Errorf("ClamAV databases: %w", err))
		}

		changed = changed || didUpdate
	}

	log.Info("Update process completed", "signatures_changed", changed)
	return changed, errors.Join(errs...)
}

// updateLMDSignatures handles downloading, verifying, and extracting new LMD signatures.
// Returns true if signatures were actually updated.
func (u *Updater) updateLMDSignatures(ctx context.Context) (bool, error) {
	currentVer, err := u.CurrentLMDVersion()
	if err != nil {
		log.Warn("Could not determine current LMD signature version", "error", err)
		currentVer = "0" // Treat as no version if error
	}

	remoteVer, err := u.getRemoteVersion(ctx, u.cfg.Updater.SignatureVersionURL)
	if err != nil {
		return false, fmt.Errorf("failed to fetch remote signature version from %s: %w", u.cfg.Updater.SignatureVersionURL, err)
	}

	if remoteVer == currentVer {
		log.Info("LMD signatures are already up to date", "version", remoteVer)
		return false, nil
	}

	log.Info("New LMD signature version found", "current", currentVer, "remote", remoteVer)

	sigDirPath := u.cfg.App.SignaturesDir

	if err := os.MkdirAll(sigDirPath, 0755); err != nil {
		return false, fmt.Errorf("failed to create signatures directory %s: %w", sigDirPath, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.cfg.Updater.SignaturePackURL, nil)
	if err != nil {
		return false, fmt.Errorf("failed to create HTTP request for %s: %w", u.cfg.Updater.SignaturePackURL, err)
	}

	// A temp name of its own: `lmd-ng update` and the scheduled update can run
	// together, and must not truncate or delete each other's download.
	packagePath, err := u.fetchToTemp(req, sigDirPath, "sigpack-*.tmp", maxSigpackSize)
	if err != nil {
		return false, fmt.Errorf("failed to download signature package from %s: %w", u.cfg.Updater.SignaturePackURL, err)
	}
	defer os.Remove(packagePath)

	// Verify the signature pack against the CDN-published checksum. The checksum
	// URL is derived from signature_pack_url (a sibling .sha256/.md5 file), so no
	// manual configuration is required. An explicit signature_checksum_url, if
	// set, takes precedence.
	if err := u.verifyChecksum(ctx, u.cfg.Updater.SignaturePackURL, u.cfg.Updater.SignatureChecksumURL, packagePath); err != nil {
		return false, fmt.Errorf("signature pack checksum verification failed: %w", err)
	}
	log.Info("Signature pack checksum verified")

	if err := u.extractTarGz(packagePath, sigDirPath); err != nil {
		return false, fmt.Errorf("failed to extract signature package to %s: %w", sigDirPath, err)
	}

	versionFileName := filepath.Base(u.cfg.Updater.SignatureVersionURL)
	versionPath := filepath.Join(sigDirPath, versionFileName)

	if err := util.WriteFileAtomic(versionPath, []byte(remoteVer), 0o644); err != nil {
		return false, fmt.Errorf("failed to write signature version file: %w", err)
	}

	log.Info("LMD signatures updated successfully", "version", remoteVer)
	return true, nil
}

// updateClamAV downloads ClamAV CVD databases from the configured mirror.
// It uses HTTP If-Modified-Since to avoid redundant downloads.
// Returns true if any database was actually updated.
func (u *Updater) updateClamAV(ctx context.Context) (bool, error) {
	clamDBPath := u.cfg.App.ClamAVDir

	if err := os.MkdirAll(clamDBPath, 0755); err != nil {
		return false, fmt.Errorf("failed to create ClamAV database directory %s: %w", clamDBPath, err)
	}

	mirrorURL := strings.TrimRight(u.cfg.Updater.ClamAVMirrorURL, "/")

	databases := u.cfg.Updater.ClamAVDatabases

	var anyUpdated bool
	var errs []error

	clamAVVersion := u.getClamAVVersion(ctx)

	for _, dbName := range databases {
		select {
		case <-ctx.Done():
			return anyUpdated, ctx.Err()

		default:
		}

		downloadURL := mirrorURL + "/" + dbName
		localPath := filepath.Join(clamDBPath, dbName)

		didUpdate, err := u.downloadClamAVDatabase(ctx, downloadURL, localPath, clamAVVersion)
		if err != nil {
			log.Warn("Failed to update ClamAV database, skipping", "database", dbName, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", dbName, err))
			continue
		}

		if didUpdate {
			anyUpdated = true
			log.Info("ClamAV database updated", "database", dbName)
		} else {
			log.Info("ClamAV database is already up to date", "database", dbName)
		}
	}

	return anyUpdated, errors.Join(errs...)
}

// downloadClamAVDatabase downloads a single ClamAV database file if it has been
// modified since the local copy. Returns true if the file was downloaded/updated.
func (u *Updater) downloadClamAVDatabase(ctx context.Context, url, localPath, clamAVVersion string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return false, fmt.Errorf("failed to create HTTP request for %s: %w", url, err)
	}

	// Use a freshclam-compatible User-Agent so the official ClamAV CDN accepts our download requests
	// The CDN checks this header and rejects clients that don't identify as ClamAV/freshclam.
	osName := runtime.GOOS
	if len(osName) > 0 {
		osName = strings.ToUpper(osName[:1]) + osName[1:]
	}

	userAgent := fmt.Sprintf("ClamAV/%s (OS: %s, ARCH: %s, CPU: %s)",
		clamAVVersion,
		osName,
		runtime.GOARCH,
		runtime.GOARCH)

	req.Header.Set("User-Agent", userAgent)

	if info, statErr := os.Stat(localPath); statErr == nil {
		req.Header.Set("If-Modified-Since", info.ModTime().UTC().Format(http.TimeFormat))
	}

	tmpPath, err := u.fetchToTemp(req, filepath.Dir(localPath), filepath.Base(localPath)+".tmp.*", maxClamAVDatabaseSize)

	var status *util.HTTPStatusError
	if errors.As(err, &status) && status.Code == http.StatusNotModified {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	defer os.Remove(tmpPath)

	// A 200 response with an HTML error page, or a cut-off download, must not
	// replace a working database.
	if isCVD := strings.HasSuffix(localPath, ".cvd"); isCVD || strings.HasSuffix(localPath, ".cld") {
		if err := clamav.VerifyCVD(tmpPath, isCVD); err != nil {
			return false, fmt.Errorf("downloaded %s is not a valid ClamAV database: %w", url, err)
		}

		// A mirror can replay an older, validly signed database to hold back
		// the fixes in the newer one.
		if err := notOlder(tmpPath, localPath); err != nil {
			return false, fmt.Errorf("downloaded %s: %w", url, err)
		}
	}

	if err := os.Rename(tmpPath, localPath); err != nil {
		return false, fmt.Errorf("failed to rename temp file to %s: %w", localPath, err)
	}

	log.Info("Downloaded ClamAV database", "url", url, "path", localPath)
	return true, nil
}

// CurrentLMDVersion reads the local LMD signature version file.
func (u *Updater) CurrentLMDVersion() (string, error) {
	sigDirPath := u.cfg.App.SignaturesDir

	versionFilePath := filepath.Join(sigDirPath, filepath.Base(u.cfg.Updater.SignatureVersionURL))

	data, err := os.ReadFile(versionFilePath)
	if err != nil {
		return "", fmt.Errorf("failed to read local version file %s: %w", versionFilePath, err)
	}

	return strings.TrimSpace(string(data)), nil
}

// LastUpdateTime returns the modification time of the local version file.
// Returns zero time if the file does not exist.
func (u *Updater) LastUpdateTime() time.Time {
	sigDirPath := u.cfg.App.SignaturesDir
	versionFilePath := filepath.Join(sigDirPath, filepath.Base(u.cfg.Updater.SignatureVersionURL))

	info, err := os.Stat(versionFilePath)
	if err != nil {
		return time.Time{}
	}

	return info.ModTime()
}

// getRemoteVersion fetches the remote version string from a URL.
func (u *Updater) getRemoteVersion(ctx context.Context, url string) (string, error) {
	data, err := util.FetchText(ctx, u.httpClient, url)
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(data), nil
}

// Largest downloads accepted: a broken or hostile server must not fill the disk.
const (
	maxSigpackSize        = 256 << 20
	maxClamAVDatabaseSize = 1 << 30
)

// fetchToTemp downloads req into a new temp file in dir and returns its path.
// The file is gone again when it returns an error.
func (u *Updater) fetchToTemp(req *http.Request, dir, pattern string, limit int64) (string, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("failed to create temp file in %s: %w", dir, err)
	}

	path := tmp.Name()

	err = util.Download(u.dlClient, req, tmp, limit)
	if err == nil {
		err = tmp.Sync()
	}

	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		os.Remove(path)
		return "", err
	}

	log.Info("Downloaded file", "url", req.URL.String(), "path", path)

	return path, nil
}

// notOlder refuses a database whose version is below the one installed. A
// missing or unreadable installed copy is no reason to refuse.
func notOlder(downloaded, installed string) error {
	newHdr, err := clamav.ReadCVDHeader(downloaded)
	if err != nil {
		return nil
	}

	oldHdr, err := clamav.ReadCVDHeader(installed)
	if err != nil {
		return nil
	}

	if newHdr.Version < oldHdr.Version {
		return fmt.Errorf("version %d is older than the installed %d", newHdr.Version, oldHdr.Version)
	}

	return nil
}

// verifyChecksum verifies a downloaded pack against the CDN checksum.
func (u *Updater) verifyChecksum(ctx context.Context, packURL, explicitURL, packPath string) error {
	checksumURL, expected, err := u.fetchChecksum(ctx, packURL, explicitURL)
	if err != nil {
		return err
	}
	if expected == "" {
		return fmt.Errorf("no checksum found for %s at %s", filepath.Base(packPath), checksumURL)
	}
	log.Debug("Pack checksum located", "url", checksumURL, "hash", expected[:min(16, len(expected))]+"...")

	actual, err := util.FileDigest(packPath, len(expected))
	if err != nil {
		return fmt.Errorf("cannot hash %s: %w", filepath.Base(packPath), err)
	}

	if actual != expected {
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s", filepath.Base(packURL), expected, actual)
	}
	return nil
}

// fetchChecksum returns the checksum URL and expected hex digest for a pack,
// trying sources in priority order (explicit URL, derived suffix, .md5
// fallback). Returns an error when no reachable source lists the pack filename.
func (u *Updater) fetchChecksum(ctx context.Context, packURL, explicitURL string) (url, expected string, err error) {
	base := filepath.Base(packURL)

	var candidates []string
	if explicitURL != "" {
		candidates = append(candidates, explicitURL)
	}
	if s := u.cfg.Updater.SignatureChecksumSuffix; s != "" {
		candidates = append(candidates, packURL+s)
	}
	// MD5 only when the stronger .sha256 sibling does not exist.
	candidates = append(candidates, packURL+".md5")

	for _, cand := range candidates {
		if cand == "" {
			continue
		}

		data, err := util.FetchText(ctx, u.httpClient, cand)
		if err != nil {
			// Only a file that is not there is a reason to settle for a weaker
			// checksum. A server error or a timeout could be an attacker keeping
			// the strong one out of reach.
			var status *util.HTTPStatusError
			if errors.As(err, &status) && status.Code == http.StatusNotFound {
				continue
			}

			return "", "", fmt.Errorf("cannot read checksum %s: %w", cand, err)
		}

		hex, ok := util.ChecksumFor(data, base)
		if !ok {
			continue
		}
		// SHA-256 digests are 64 hex chars; MD5 are 32.
		switch len(hex) {
		case 64, 32:
			return cand, hex, nil
		}
	}

	return "", "", fmt.Errorf("no checksum source available for %s", base)
}

// Cleaner rule pack limits: the real pack is about 1 KiB.
const (
	maxCleanPackSize = 1 << 20
	maxCleanRuleSize = 64 << 10
)

// cleanRuleName is a stock rule file name; "custom." names belong to the
// operator and are never overwritten.
var cleanRuleName = regexp.MustCompile(`^clean/([A-Za-z0-9][A-Za-z0-9._-]*)$`)

// hasStockRules reports whether dir holds any rule other than the operator's.
func hasStockRules(dir string) bool {
	entries, _ := os.ReadDir(dir)

	for _, e := range entries {
		if e.Type().IsRegular() && !strings.HasPrefix(e.Name(), disinfect.CustomPrefix) {
			return true
		}
	}

	return false
}

// UpdateCleanRules fetches the cleaner rule pack alone, for a host that keeps
// no signatures of its own because its database server is remote.
func (u *Updater) UpdateCleanRules(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	return u.updateCleanRules(ctx)
}

// updateCleanRules downloads and installs the cleaner rule pack. Rules are
// data for the disinfect package; nothing in the pack is ever executed.
func (u *Updater) updateCleanRules(ctx context.Context) error {
	packURL := u.cfg.Updater.CleanPackURL
	if packURL == "" {
		return nil
	}

	dir := u.cfg.CleanRulesDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create %s: %w", dir, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, packURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create HTTP request for %s: %w", packURL, err)
	}

	packPath, err := u.fetchToTemp(req, u.cfg.App.SignaturesDir, "cleanpack-*.tmp", maxCleanPackSize)
	if err != nil {
		return fmt.Errorf("failed to download %s: %w", packURL, err)
	}
	defer os.Remove(packPath)

	if err := u.verifyChecksum(ctx, packURL, "", packPath); err != nil {
		return err
	}

	n, err := extractCleanRules(packPath, dir)
	if err != nil {
		return err
	}

	log.Info("Cleaner rules updated", "rules", n)

	return nil
}

// extractCleanRules installs the regular "clean/<name>" entries of a rule pack
// and returns how many it wrote. Files already in dir stay, as the original
// maldet update does.
func extractCleanRules(archivePath, dir string) (int, error) {
	file, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	gz, err := gzip.NewReader(file)
	if err != nil {
		return 0, fmt.Errorf("failed to read %s: %w", filepath.Base(archivePath), err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	written := 0

	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return written, nil
		}

		if err != nil {
			return written, fmt.Errorf("failed to read the rule pack: %w", err)
		}

		m := cleanRuleName.FindStringSubmatch(strings.TrimPrefix(header.Name, "./"))
		if header.Typeflag != tar.TypeReg || m == nil || strings.HasPrefix(m[1], disinfect.CustomPrefix) {
			continue
		}

		if header.Size > maxCleanRuleSize {
			log.Warn("Skipping oversized cleaner rule", "rule", m[1], "bytes", header.Size)
			continue
		}

		if err := writeExtractedFile(filepath.Join(dir, m[1]), tr); err != nil {
			return written, err
		}

		written++
	}
}

// extractTarGz extracts a .tar.gz archive to a destination directory.
func (u *Updater) extractTarGz(archivePath, destDir string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("failed to open archive %s: %w", archivePath, err)
	}
	defer file.Close()

	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader for %s: %w", archivePath, err)
	}
	defer gzipReader.Close()

	tarReader := tar.NewReader(gzipReader)

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break // End of archive
		}

		if err != nil {
			return fmt.Errorf("failed to read tar header from %s: %w", archivePath, err)
		}

		name := header.Name
		baseName := filepath.Base(name)
		if baseName == "maldet.sigs.ver" {
			name = baseName
		} else if baseName == "md5v2.dat" || baseName == "sha256v2.dat" || baseName == "hex.dat" {
			name = filepath.Join("dat", baseName)
		} else if strings.HasPrefix(baseName, "rfxn.") {
			name = filepath.Join("rfxn", baseName)
		} else {
			continue // Skip other files
		}

		targetPath := filepath.Join(destDir, name)

		// Only regular files are extracted: a link entry could redirect a later
		// write to an arbitrary path, and the daemon runs as root.
		if header.Typeflag != tar.TypeReg {
			log.Debug("Skipping non-regular tar entry", "type", header.Typeflag, "name", header.Name)
			continue
		}

		if err := writeExtractedFile(targetPath, tarReader); err != nil {
			return err
		}
	}

	log.Info("Extracted archive", "path", archivePath, "destination", destDir)
	return nil
}

// maxExtractedFileSize caps a single archive entry so a compression bomb
// cannot fill the disk.
const maxExtractedFileSize = 512 << 20

// writeExtractedFile writes r to targetPath through an exclusively created
// temp file in the same directory, then renames it into place.
func writeExtractedFile(targetPath string, r io.Reader) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create directory for %s: %w", targetPath, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(targetPath)+".*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp file for %s: %w", targetPath, err)
	}

	tmpPath := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}

	n, err := io.Copy(tmp, io.LimitReader(r, maxExtractedFileSize+1))
	if err != nil {
		return fail(fmt.Errorf("failed to write file content to %s: %w", tmpPath, err))
	}

	if n > maxExtractedFileSize {
		return fail(fmt.Errorf("archive entry for %s exceeds %d bytes", targetPath, int64(maxExtractedFileSize)))
	}

	if err := tmp.Chmod(0o644); err != nil {
		return fail(fmt.Errorf("failed to set permissions on %s: %w", tmpPath, err))
	}

	if err := tmp.Sync(); err != nil {
		return fail(fmt.Errorf("failed to sync %s: %w", tmpPath, err))
	}

	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to close %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to rename temp file to %s: %w", targetPath, err)
	}

	return nil
}

// getClamAVVersion fetches the latest ClamAV version, falling back to a default.
func (u *Updater) getClamAVVersion(ctx context.Context) string {
	defaultVersion := "1.5.2"

	// A short limit of its own: a slow GitHub API must not hold up the update.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/Cisco-Talos/clamav/releases/latest", nil)
	if err != nil {
		return defaultVersion
	}

	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := u.httpClient.Do(req)
	if err != nil {
		log.Debug("Failed to fetch ClamAV version from GitHub API, using fallback", "error", err)
		return defaultVersion
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Debug("GitHub API returned non-OK status, using fallback", "status", resp.StatusCode)
		return defaultVersion
	}

	var result struct {
		TagName string `json:"tag_name"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		log.Debug("Failed to decode GitHub API response, using fallback", "error", err)
		return defaultVersion
	}

	version := strings.TrimPrefix(result.TagName, "clamav-")
	version = strings.TrimPrefix(version, "v")

	if version == "" {
		return defaultVersion
	}

	log.Debug("Fetched latest ClamAV version from GitHub API", "version", version)
	return version
}
