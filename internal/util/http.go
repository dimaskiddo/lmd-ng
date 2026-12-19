package util

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HTTPStatusError is a response with a status other than 200.
type HTTPStatusError struct {
	URL  string
	Code int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("fetch %s returned status %d", e.URL, e.Code)
}

// ErrDownloadTooLarge means a body was longer than the caller allows.
var ErrDownloadTooLarge = errors.New("download exceeds the size limit")

// Download sends req and copies the body to w. It refuses more than limit
// bytes, so a broken or hostile server cannot fill the disk, and returns an
// *HTTPStatusError for any status but 200 (a caller that sent If-Modified-Since
// treats 304 as "unchanged").
func Download(client *http.Client, req *http.Request, w io.Writer, limit int64) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch %s: %w", req.URL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &HTTPStatusError{URL: req.URL.String(), Code: resp.StatusCode}
	}

	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", req.URL, err)
	}

	if n > limit {
		return fmt.Errorf("%w (%d bytes): %s", ErrDownloadTooLarge, limit, req.URL)
	}

	return nil
}

// NewDownloadClient returns a client for large transfers. Only connection
// setup and the wait for response headers are time-limited; the transfer
// itself is bounded by the request context. A whole-request timeout would cut
// off big downloads (ClamAV main.cvd, release archives) on slow links.
func NewDownloadClient(setupTimeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = setupTimeout

	return &http.Client{Transport: transport}
}

// FetchText GETs a small text resource (checksum lists, version files).
func FetchText(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request for %s: %w", url, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to fetch %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", &HTTPStatusError{URL: url, Code: resp.StatusCode}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", url, err)
	}

	return string(data), nil
}
