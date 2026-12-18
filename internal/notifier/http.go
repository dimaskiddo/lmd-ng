package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

// postJSON POSTs payload as JSON and fails unless the status is in okStatus.
// Webhook URLs and bot tokens are secrets, and net/http embeds the full URL in
// its errors, so any URL is stripped before an error leaves this function.
func postJSON(ctx context.Context, service, target string, payload any, okStatus ...int) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal %s payload: %w", service, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create %s request: %w", service, redactURL(err))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send %s request: %w", service, redactURL(err))
	}
	defer resp.Body.Close()

	if !slices.Contains(okStatus, resp.StatusCode) {
		return fmt.Errorf("%s returned status: %d", service, resp.StatusCode)
	}

	return nil
}

func redactURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}

	return err
}
