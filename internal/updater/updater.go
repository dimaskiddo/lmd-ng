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
	"runtime"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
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
	timeout, err := time.ParseDuration(cfg.Updater.RemoteURITimeout)
	if err != nil || timeout <= 0 {
		log.Warn("Invalid remote URI timeout in config, using default 30s", "error", err)
		timeout = 30 * time.Second
	}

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

	// Download signature package to a temp file within the configured signatures directory
	packagePath := filepath.Join(u.cfg.App.SignaturesDir, filepath.Base(u.cfg.Updater.SignaturePackURL)+".tmp")
	if err := u.downloadFile(ctx, u.cfg.Updater.SignaturePackURL, packagePath); err != nil {
		return false, fmt.Errorf("failed to download signature package from %s: %w", u.cfg.Updater.SignaturePackURL, err)
	}
	defer os.Remove(packagePath)

	// Verify the signature pack against the CDN-published checksum. The checksum
	// URL is derived from signature_pack_url (a sibling .sha256/.md5 file), so no
	// manual configuration is required. An explicit signature_checksum_url, if
	// set, takes precedence.
	if err := u.verifySignaturePackChecksum(ctx, packagePath); err != nil {
		return false, fmt.Errorf("signature pack checksum verification failed: %w", err)
	}
	log.Info("Signature pack checksum verified")

	// Extract package into the signatures directory
	sigDirPath := u.cfg.App.SignaturesDir

	if err := os.MkdirAll(sigDirPath, 0755); err != nil {
		return false, fmt.Errorf("failed to create signatures directory %s: %w", sigDirPath, err)
	}

	if err := u.extractTarGz(packagePath, sigDirPath); err != nil {
		return false, fmt.Errorf("failed to extract signature package to %s: %w", sigDirPath, err)
	}

	// Write version file so we can skip re-downloads next time
	versionFileName := filepath.Base(u.cfg.Updater.SignatureVersionURL)
	versionPath := filepath.Join(sigDirPath, versionFileName)
	tmpVersionPath := versionPath + ".tmp"

	if err := os.WriteFile(tmpVersionPath, []byte(remoteVer), 0644); err != nil {
		return false, fmt.Errorf("failed to write signature version file: %w", err)
	}

	if err := os.Rename(tmpVersionPath, versionPath); err != nil {
		os.Remove(tmpVersionPath)
		return false, fmt.Errorf("failed to rename signature version file: %w", err)
	}

	log.Info("LMD signatures updated successfully", "version", remoteVer)
	return true, nil
}

// updateClamAV downloads ClamAV CVD databases from the configured mirror.
// It uses HTTP If-Modified-Since to avoid redundant downloads.
// Returns true if any database was actually updated.
func (u *Updater) updateClamAV(ctx context.Context) (bool, error) {
	clamDBPath := u.cfg.Scanner.ClamAVDBPath

	if clamDBPath == "" {
		clamDBPath = u.cfg.App.ClamAVDir
	}

	if err := os.MkdirAll(clamDBPath, 0755); err != nil {
		return false, fmt.Errorf("failed to create ClamAV database directory %s: %w", clamDBPath, err)
	}

	mirrorURL := strings.TrimRight(u.cfg.Updater.ClamAVMirrorURL, "/")

	databases := u.cfg.Updater.ClamAVDatabases
	if len(databases) == 0 {
		databases = []string{"daily.cvd", "main.cvd", "bytecode.cvd"}
	}

	var anyUpdated bool
	var errs []error

	// Retrieve dynamic ClamAV version from GitHub API for User-Agent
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

	// Set If-Modified-Since header based on the local file's modification time
	// so the server can return 304 Not Modified if the file hasn't changed.
	if info, statErr := os.Stat(localPath); statErr == nil {
		req.Header.Set("If-Modified-Since", info.ModTime().UTC().Format(http.TimeFormat))
	}

	resp, err := u.dlClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to perform HTTP request for %s: %w", url, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		// File hasn't changed on the server
		return false, nil
	case http.StatusOK:
		// New data available, download it
	default:
		return false, fmt.Errorf("remote server returned status %d for %s", resp.StatusCode, url)
	}

	// Download to a temp file first, then atomically rename to avoid
	// corrupting the database file if the download is interrupted.
	dir := filepath.Dir(localPath)
	tmpFile, err := os.CreateTemp(dir, filepath.Base(localPath)+".tmp.*")
	if err != nil {
		return false, fmt.Errorf("failed to create temp file in %s: %w", dir, err)
	}

	tmpPath := tmpFile.Name()

	// Ensure cleanup on error
	defer func() {
		tmpFile.Close()
		os.Remove(tmpPath)
	}()

	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		return false, fmt.Errorf("failed to download %s: %w", url, err)
	}

	// Sync to disk before rename for durability
	if err := tmpFile.Sync(); err != nil {
		return false, fmt.Errorf("failed to sync temp file %s: %w", tmpPath, err)
	}

	if err := tmpFile.Close(); err != nil {
		return false, fmt.Errorf("failed to close temp file %s: %w", tmpPath, err)
	}

	// Validate before replacing: a 200 response with an HTML error page must
	// not overwrite a working database.
	if strings.HasSuffix(localPath, ".cvd") || strings.HasSuffix(localPath, ".cld") {
		if err := u.verifyCVDStructure(tmpPath); err != nil {
			return false, fmt.Errorf("downloaded %s is not a valid ClamAV database: %w", url, err)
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
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create HTTP request for remote version %s: %w", url, err)
	}

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to perform HTTP request for remote version %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("remote server returned status %d for %s", resp.StatusCode, url)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response body for remote version %s: %w", url, err)
	}

	return strings.TrimSpace(string(data)), nil
}

// downloadFile downloads a file from a URL to a local path.
func (u *Updater) downloadFile(ctx context.Context, url, outputPath string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create HTTP request for download %s: %w", url, err)
	}

	resp, err := u.dlClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to perform HTTP request for download %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("remote server returned status %d for %s", resp.StatusCode, url)
	}

	out, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file %s: %w", outputPath, err)
	}

	if _, err := io.Copy(out, resp.Body); err != nil {
		out.Close()
		return fmt.Errorf("failed to save downloaded file to %s: %w", outputPath, err)
	}

	if err := out.Close(); err != nil {
		return fmt.Errorf("failed to finish writing %s: %w", outputPath, err)
	}

	log.Info("Downloaded file", "url", url, "path", outputPath)
	return nil
}

// verifySignaturePackChecksum verifies the downloaded pack against the CDN checksum.
func (u *Updater) verifySignaturePackChecksum(ctx context.Context, packPath string) error {
	checksumURL, expected, err := u.fetchSigpackChecksum(ctx)
	if err != nil {
		return err
	}
	if expected == "" {
		return fmt.Errorf("no checksum found for %s at %s", filepath.Base(packPath), checksumURL)
	}
	log.Debug("Sigpack checksum located", "url", checksumURL, "hash", expected[:min(16, len(expected))]+"...")

	actual, err := util.FileDigest(packPath, len(expected))
	if err != nil {
		return fmt.Errorf("cannot hash signature pack: %w", err)
	}

	if actual != expected {
		return fmt.Errorf("signature pack checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

// fetchSigpackChecksum returns the checksum URL and expected hex digest for the
// signature pack, trying sources in priority order (explicit URL, derived
// suffix, .md5 fallback). Returns an error when no reachable source lists the
// pack filename.
func (u *Updater) fetchSigpackChecksum(ctx context.Context) (url, expected string, err error) {
	base := filepath.Base(u.cfg.Updater.SignaturePackURL)

	var candidates []string
	if u.cfg.Updater.SignatureChecksumURL != "" {
		candidates = append(candidates, u.cfg.Updater.SignatureChecksumURL)
	}
	if s := u.cfg.Updater.SignatureChecksumSuffix; s != "" {
		candidates = append(candidates, u.cfg.Updater.SignaturePackURL+s)
	}
	// MD5 fallback when the stronger .sha256 sibling is unavailable.
	candidates = append(candidates, u.cfg.Updater.SignaturePackURL+".md5")

	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		data, err := util.FetchText(ctx, u.httpClient, cand)
		if err != nil {
			continue // try next candidate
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

// verifyCVDStructure performs a lightweight structural check on a ClamAV CVD
// file: the 512-byte header must carry the "ClamAV-VDB" magic. The full
// cryptographic integrity check is done by pkg/clamav when the database is
// loaded. This catches truncated or corrupt downloads early.
func (u *Updater) verifyCVDStructure(cvdPath string) error {
	f, err := os.Open(cvdPath)
	if err != nil {
		return fmt.Errorf("cannot open CVD file: %w", err)
	}
	defer f.Close()

	header := make([]byte, 512)
	n, err := io.ReadFull(f, header)
	if err != nil && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("cannot read CVD header: %w", err)
	}

	headerStr := strings.TrimRight(string(header[:n]), "\x00 \n\r\t")
	if !strings.HasPrefix(headerStr, "ClamAV-VDB") {
		return fmt.Errorf("CVD header missing ClamAV-VDB magic: %q", headerStr)
	}
	return nil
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
		// Tar entries always use forward slashes regardless of OS
		sigDirName := filepath.ToSlash(filepath.Base(u.cfg.App.SignaturesDir)) + "/"
		if after, ok := strings.CutPrefix(name, sigDirName); ok {
			name = after
		}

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

	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/Cisco-Talos/clamav/releases/latest", nil)
	if err != nil {
		return defaultVersion
	}

	req.Header.Set("Accept", "application/vnd.github.v3+json")

	// Set a shorter timeout specifically for the API call to avoid hanging
	// the whole update process if GitHub API is slow.
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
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

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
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
