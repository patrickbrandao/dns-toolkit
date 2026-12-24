package monitorapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrUnauthorized means that the monitor refused the token.
	ErrUnauthorized = errors.New("the monitor refused the token")
	// ErrNotMonitor means that something else answered at the address.
	ErrNotMonitor = errors.New("the address answered, but is not a dnsmonitor API")
)

const (
	clientTimeout = 10 * time.Second
	maxStatus     = 16 << 20
)

// Client reads the status of a monitor.
type Client struct {
	url   string
	token string
	http  *http.Client
}

// ParseURL completes a typed address: https is assumed when there is no scheme.
// A path is kept, for monitors behind a reverse proxy.
func ParseURL(address string) (string, error) {
	address = strings.TrimSpace(address)
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid address")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// NewClient returns a client for the monitor at address.
func NewClient(address, token string) (*Client, error) {
	base, err := ParseURL(address)
	if err != nil {
		return nil, err
	}
	return &Client{url: base + statusPath, token: token, http: &http.Client{
		Timeout: clientTimeout,
		// The token must not follow a redirect, for example from https to http.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Status asks the monitor for its current situation.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without repeating the address
		}
		return st, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return st, ErrUnauthorized
	case resp.StatusCode >= 500:
		return st, fmt.Errorf("HTTP %s", resp.Status)
	case resp.StatusCode != http.StatusOK:
		return st, ErrNotMonitor
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStatus))
	if err != nil {
		return st, err
	}
	// Unknown fields are accepted: the monitor may be newer than the client.
	if err := json.Unmarshal(body, &st); err != nil || st.Version == "" {
		return Status{}, ErrNotMonitor
	}
	return st, nil
}
