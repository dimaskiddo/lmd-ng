package util

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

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
		return "", fmt.Errorf("fetch %s returned status %d", url, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", url, err)
	}

	return string(data), nil
}
