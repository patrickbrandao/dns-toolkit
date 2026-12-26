// Package netinfo asks public services about names and addresses: registration (RDAP
// and WHOIS), routing (RIPEstat, Team Cymru), certificate logs and Globalping.
package netinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/client"
)

// Client makes the requests. What a remote party can choose, such as the target of a
// redirection or the host of a policy, never leads to a private address.
type Client struct {
	Denied  func(netip.Addr) bool // addresses that the operator closed; may be nil
	Trusted []string              // host:port that the operator chose, wherever they are
	Timeout time.Duration
	Lookup  func(ctx context.Context, name string) ([]string, error) // TXT, for Team Cymru
}

const agent = "Mozilla/5.0 (compatible; dns-diagnostics)"

// special are the networks, beyond those that netip knows, that are not the Internet.
var special = prefixes("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2002::/16", "fec0::/10", "3fff::/20")

func prefixes(list ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Public reports whether an address is one of the Internet.
func Public(a netip.Addr) bool {
	a = a.WithZone("").Unmap()                                         // no prefix contains an address with a zone
	if nat := netip.MustParsePrefix("64:ff9b::/96"); nat.Contains(a) { // an IPv4 address inside
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Dial connects to a host, after its address is known and before anything is sent.
func (c *Client) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	trusted := false
	for _, t := range c.Trusted {
		trusted = trusted || strings.EqualFold(t, addr)
	}
	d := net.Dialer{Timeout: 8 * time.Second, Control: func(_, at string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(at)
		if err != nil {
			return err
		}
		if trusted {
			return nil
		}
		if !Public(ap.Addr()) || c.Denied != nil && c.Denied(ap.Addr()) {
			return fmt.Errorf("%s is not an address of the Internet, or is closed by the operator", ap.Addr())
		}
		return nil
	}}
	return d.DialContext(ctx, network, addr)
}

// Status is the error of an answer other than 200.
type Status int

func (s Status) Error() string {
	switch s {
	case 404:
		return "not found (404)"
	case 429:
		return "the service limits how often it can be asked (429); try later"
	}
	return fmt.Sprintf("the service answered %d", int(s))
}

func (c *Client) do(ctx context.Context, method, address, body string, max int64, redirects int) ([]byte, http.Header, error) {
	limit := c.Timeout
	if limit == 0 {
		limit = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Accept", "application/rdap+json, application/json, text/plain;q=0.9, */*;q=0.1")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	h := http.Client{
		Transport: &http.Transport{DialContext: c.Dial, DisableKeepAlives: true, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 8 * time.Second},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > redirects {
				return errors.New("too many redirections, or one that is not allowed here")
			}
			if r.URL.Scheme != "https" && via[0].URL.Scheme == "https" {
				return errors.New("a redirection leaves HTTPS")
			}
			return nil
		},
	}
	res, err := h.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return nil, nil, fmt.Errorf("%s: %s", req.URL.Host, client.DescribeErr(err))
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, res.Header, fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return data, res.Header, Status(res.StatusCode)
	}
	if int64(len(data)) > max {
		return nil, res.Header, fmt.Errorf("%s: the answer has more than %d KB", req.URL.Host, max>>10)
	}
	return data, res.Header, nil
}

func (c *Client) json(ctx context.Context, address string, into any) error {
	data, _, err := c.do(ctx, http.MethodGet, address, "", 16<<20, 5)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return errors.New("the service did not answer with JSON")
	}
	return nil
}

// Policy gets the policy of MTA-STS, following RFC 8461 section 3.3: no redirection
// and only plain text.
func (c *Client) Policy(ctx context.Context, address string) (string, error) {
	data, h, err := c.do(ctx, http.MethodGet, address, "", 64<<10, 0)
	if err != nil {
		return "", err
	}
	if t := h.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(t), "text/plain") {
		return "", fmt.Errorf("the policy must be text/plain, not %q", client.Clean(t))
	}
	return string(data), nil
}
