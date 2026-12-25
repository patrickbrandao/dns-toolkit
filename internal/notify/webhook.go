package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/version"
)

// WebhookConfig is an HTTP endpoint that receives each event as a JSON POST.
type WebhookConfig struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"` // e.g. Authorization
}

const (
	webhookTimeout  = 10 * time.Second
	webhookAttempts = 3
)

// Webhook posts events, retrying network errors, HTTP 429 and HTTP 5xx.
type Webhook struct {
	cfg     WebhookConfig
	client  *http.Client
	backoff time.Duration // doubled after each attempt
}

func NewWebhook(c WebhookConfig) (*Webhook, error) {
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("webhook: url must be an http:// or https:// address")
	}
	return &Webhook{cfg: c, client: &http.Client{Timeout: webhookTimeout, CheckRedirect: keepPost}, backoff: time.Second}, nil
}

// keepPost follows only the redirects that repeat the POST (307 and 308). After
// the others Go sends a GET without the event, and its answer would look like a
// delivery.
func keepPost(req *http.Request, via []*http.Request) error {
	if req.Method != http.MethodPost {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

func (w *Webhook) Name() string { return "webhook" }

func (w *Webhook) Notify(ctx context.Context, ev monitor.Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	wait := w.backoff
	for attempt := 1; ; attempt++ {
		retry, err := w.post(ctx, body)
		if err == nil {
			return nil
		}
		if !retry || attempt == webhookAttempts {
			return fmt.Errorf("attempt %d: %w", attempt, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("attempt %d: %w", attempt, err)
		case <-time.After(wait):
		}
		wait *= 2
	}
}

func (w *Webhook) post(ctx context.Context, body []byte) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "dns-toolkit/"+version.Version)
	for k, v := range w.cfg.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		// url.Error repeats the URL, which often carries a secret token.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 {
		return false, nil
	}
	return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500,
		fmt.Errorf("HTTP %s", resp.Status)
}
