package upgrade

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// maxBinarySize caps the extracted binary so a crafted archive cannot fill the disk.
const maxBinarySize = 512 << 20

// maxReleaseSize caps the downloaded archive, which holds that binary compressed.
const maxReleaseSize = 600 << 20

var versionNumbers = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)`)

// Older reports whether version a is below version b. A version that is not a
// release number (a development build) is never older, so it does not block.
func Older(a, b string) bool {
	x, y := versionNumbers.FindStringSubmatch(a), versionNumbers.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}

	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])

		if m != n {
			return m < n
		}
	}

	return false
}

const (
	githubRepoOwner = "dimaskiddo"
	githubRepoName  = "lmd-ng"
)

// Upgrader handles downloading and preparing the latest LMD-NG release binary.
type Upgrader struct {
	cfg *config.Config

	// httpClient has an overall timeout for API and checksum requests;
	// dlClient serves the archive download, bounded by the caller's context.
	httpClient *http.Client
	dlClient   *http.Client

	owner, repo string
}

// releaseResponse is the GitHub API response for /releases/latest.
type releaseResponse struct {
	TagName         string `json:"tag_name"`
	TargetCommitish string `json:"target_commitish"`
}

// commitResponse is the minimal GitHub Commits API response.
type commitResponse struct {
	SHA string `json:"sha"`
}

// NewUpgrader creates a new Upgrader with the given configuration.
func NewUpgrader(cfg *config.Config) *Upgrader {
	// Bound the HTTP client so a hung GitHub/CDN connection cannot hang an upgrade.
	timeout := cfg.Updater.Timeout()

	owner, repo := repoFromAPIURL(cfg.Updater.ReleaseAPIURL)

	return &Upgrader{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: timeout},
		dlClient:   util.NewDownloadClient(timeout),
		owner:      owner,
		repo:       repo,
	}
}

var repoInAPIURL = regexp.MustCompile(`/repos/([^/]+)/([^/]+)/`)

// repoFromAPIURL extracts owner and repository from the configured release API
// URL, so a fork or mirror downloads from its own releases. It falls back to
// the upstream project when the URL has no recognizable repo path.
func repoFromAPIURL(apiURL string) (owner, repo string) {
	if m := repoInAPIURL.FindStringSubmatch(apiURL); m != nil {
		return m[1], m[2]
	}

	return githubRepoOwner, githubRepoName
}

// LatestVersion queries the GitHub Releases API and returns the latest tag_name
// and target_commitish (e.g. "v0.2.0", "abc1234def...", nil) or an error.
func (u *Upgrader) LatestVersion(ctx context.Context) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u.cfg.Updater.ReleaseAPIURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("failed to create release API request: %w", err)
	}

	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("failed to query release API at %s: %w", u.cfg.Updater.ReleaseAPIURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("release API returned status %d", resp.StatusCode)
	}

	var rel releaseResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return "", "", fmt.Errorf("failed to decode release API response: %w", err)
	}

	if rel.TagName == "" {
		return "", "", fmt.Errorf("release API returned empty tag_name")
	}

	// Resolve tag to actual commit SHA — target_commitish is the branch name
	// (e.g. "master"), not the commit that built the release.
	commitSHA, resolveErr := u.resolveTagCommit(ctx, rel.TagName)
	if resolveErr != nil {
		log.Debug("Failed to resolve tag commit SHA, falling back to target_commitish",
			"tag", rel.TagName, "error", resolveErr)
		commitSHA = rel.TargetCommitish
	}

	return rel.TagName, commitSHA, nil
}

// resolveTagCommit resolves a Git tag to its underlying commit SHA via the
// GitHub Commits API. Accepts any tree-ish ref (tag, branch, commit SHA).
func (u *Upgrader) resolveTagCommit(ctx context.Context, tag string) (string, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/commits/%s", u.owner, u.repo, tag)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create commit API request: %w", err)
	}

	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to query commit API at %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("commit API returned status %d", resp.StatusCode)
	}

	var cr commitResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&cr); err != nil {
		return "", fmt.Errorf("failed to decode commit API response: %w", err)
	}

	if cr.SHA == "" {
		return "", fmt.Errorf("commit API returned empty SHA")
	}

	return cr.SHA, nil
}

// DownloadRelease downloads the release archive for the specified version and
// platform, extracts the lmd-ng binary, and returns the path to the extracted
// binary along with a cleanup function to remove temporary files.
//
// The goos and goarch parameters are runtime.GOOS and runtime.GOARCH from the
// caller — they specify which platform's binary to download.
func (u *Upgrader) DownloadRelease(ctx context.Context, version, goos, goarch string) (binaryPath string, cleanup func(), err error) {
	tmpDir := u.cfg.ScanTempDir()
	if mkdirErr := os.MkdirAll(tmpDir, 0o700); mkdirErr != nil {
		return "", nil, fmt.Errorf("failed to create tmp directory: %w", mkdirErr)
	}

	// Build asset filename using goreleaser naming conventions
	assetName := buildAssetName(version, goos, goarch)
	downloadURL := buildDownloadURL(u.owner, u.repo, version, assetName+".zip")

	// Download to temp file
	tmpFile, err := os.CreateTemp(tmpDir, "lmd-upgrade-*.zip")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create temp file for download: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		tmpFile.Close()
		os.Remove(tmpPath)
	}()

	log.Info("Downloading release", "url", downloadURL)

	req, err := http.NewRequestWithContext(ctx, "GET", downloadURL, nil)
	if err != nil {
		return "", nil, fmt.Errorf("failed to create download request: %w", err)
	}

	err = util.Download(u.dlClient, req, tmpFile, maxReleaseSize)
	if err == nil {
		err = tmpFile.Sync()
	}

	if closeErr := tmpFile.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		return "", nil, fmt.Errorf("failed to download release from %s: %w", downloadURL, err)
	}

	checksumURL := buildDownloadURL(u.owner, u.repo, version, "checksums.txt")
	checksumsData, err := util.FetchText(ctx, u.httpClient, checksumURL)
	if err != nil {
		return "", nil, fmt.Errorf("failed to download checksums.txt: %w", err)
	}

	zipAssetName := assetName + ".zip"
	expectedZIP, ok := util.ChecksumFor(checksumsData, zipAssetName)
	if !ok {
		return "", nil, fmt.Errorf("asset %s not found in checksums.txt", zipAssetName)
	}
	if err := verifyFileHash(tmpPath, expectedZIP); err != nil {
		return "", nil, fmt.Errorf("release archive checksum verification failed: %w", err)
	}
	log.Info("Release archive checksum verified", "asset", zipAssetName)

	extractedPath, extractErr := extractBinaryFromZip(tmpPath, tmpDir)
	if extractErr != nil {
		return "", nil, fmt.Errorf("failed to extract binary from archive: %w", extractErr)
	}

	// Optionally verify the extracted binary if a -binary entry is published.
	if expectedBin, ok := util.ChecksumFor(checksumsData, assetName+"-binary"); ok {
		if err := verifyFileHash(extractedPath, expectedBin); err != nil {
			os.Remove(extractedPath)
			return "", nil, fmt.Errorf("extracted binary checksum verification failed: %w", err)
		}
		log.Info("Extracted binary checksum verified")
	}

	cleanup = func() {
		os.Remove(extractedPath)
	}

	return extractedPath, cleanup, nil
}

// buildAssetName constructs the archive filename following goreleaser conventions.
func buildAssetName(version, goos, goarch string) string {
	// Strip leading 'v' from version for filename
	ver := strings.TrimPrefix(version, "v")

	// Map GOOS to goreleaser archive OS name
	archiveOS := goos
	switch goos {
	case "darwin":
		archiveOS = "macos"
	}

	// Map GOARCH to goreleaser archive arch name
	archiveArch := goarch
	switch goarch {
	case "386":
		archiveArch = "32-bit"
	case "amd64":
		archiveArch = "64-bit"
	case "arm64":
		archiveArch = "arm-64-bit"
	}

	return fmt.Sprintf("lmd-ng_%s_%s_%s", ver, archiveOS, archiveArch)
}

// buildDownloadURL constructs the GitHub release download URL for a full asset
// filename (caller supplies any extension, e.g. ".zip" or ".txt").
func buildDownloadURL(owner, repo, version, filename string) string {
	// version already includes 'v' prefix (from LatestVersion)
	return fmt.Sprintf("https://github.com/%s/%s/releases/download/%s/%s", owner, repo, version, filename)
}

// extractBinaryFromZip extracts the lmd-ng binary from a zip archive.
func extractBinaryFromZip(archivePath, destDir string) (string, error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", fmt.Errorf("failed to open zip archive %s: %w", archivePath, err)
	}
	defer r.Close()

	for _, f := range r.File {
		base := filepath.Base(f.Name)
		if base != "lmd-ng" && base != "lmd-ng.exe" {
			continue
		}

		// Extract binary to destDir
		binPath := filepath.Join(destDir, base)

		rc, err := f.Open()
		if err != nil {
			return "", fmt.Errorf("failed to open binary entry in zip: %w", err)
		}

		out, err := os.OpenFile(binPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o755)
		if err != nil {
			rc.Close()
			return "", fmt.Errorf("failed to create binary file %s: %w", binPath, err)
		}

		// One byte past the limit tells a binary that is too big from one that
		// fits; cutting it silently would install a truncated executable.
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxBinarySize+1))
		rc.Close()

		if copyErr == nil && n > maxBinarySize {
			copyErr = fmt.Errorf("binary is larger than %d bytes", maxBinarySize)
		}

		if copyErr == nil {
			copyErr = out.Sync()
		}

		if closeErr := out.Close(); copyErr == nil {
			copyErr = closeErr
		}

		if copyErr != nil {
			os.Remove(binPath)
			return "", fmt.Errorf("failed to extract binary: %w", copyErr)
		}

		return binPath, nil
	}

	return "", fmt.Errorf("lmd-ng binary not found in archive %s", archivePath)
}
