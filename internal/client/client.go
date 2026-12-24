// Package client performs DNS exchanges over UDP, TCP, DNS-over-TLS and
// DNS-over-HTTPS. It knows nothing about checks or reports, so every tool of
// the toolkit can share it.
package client

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Client performs DNS queries over the four supported transports.
type Client struct {
	Server        string // IP or hostname of the DNS server
	Port          int    // UDP/TCP port, default 53
	TLSPort       int    // DoT port, default 853
	DoHURL        string // full DoH endpoint (https://host/dns-query)
	TLSServerName string // SNI and certificate name for DoT
	DoHServerName string // SNI for DoH when the URL host is an IP
	Insecure      bool   // skip TLS certificate verification
	Timeout       time.Duration

	// UDPRetries is how many times ExchangeUDP repeats a query that got no
	// answer in time, because UDP may lose packets (RFC 1035 §4.2.1). Resent
	// counts them. A Client with UDPRetries must not be used concurrently.
	UDPRetries int
	Resent     int

	keepAlive *http.Client // set by KeepDoHAlive
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 3 * time.Second
	}
	return c.Timeout
}

func (c *Client) port() int {
	if c.Port == 0 {
		return 53
	}
	return c.Port
}

func (c *Client) tlsPort() int {
	if c.TLSPort == 0 {
		return 853
	}
	return c.TLSPort
}

func (c *Client) addr() string {
	return net.JoinHostPort(c.Server, fmt.Sprint(c.port()))
}

// TLSAddr returns the DoT host:port.
func (c *Client) TLSAddr() string {
	return net.JoinHostPort(c.Server, fmt.Sprint(c.tlsPort()))
}

// tlsConfig builds a TLS config; serverName is used for SNI and verification.
func (c *Client) tlsConfig(serverName string, alpn ...string) *tls.Config {
	cfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: c.Insecure, //nolint:gosec // explicitly requested by --insecure
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS12,
	}
	if c.Insecure {
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return nil
		}
	}
	return cfg
}

var udpBuffers = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// QueryUDP sends raw over UDP and returns the raw response.
func (c *Client) QueryUDP(raw []byte) ([]byte, time.Duration, error) {
	start := time.Now()
	conn, err := net.DialTimeout("udp", c.addr(), c.timeout())
	if err != nil {
		return nil, time.Since(start), err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	if _, err := conn.Write(raw); err != nil {
		return nil, time.Since(start), err
	}
	buf := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(buf)
	n, err := conn.Read(*buf)
	if err != nil {
		return nil, time.Since(start), err
	}
	return append([]byte(nil), (*buf)[:n]...), time.Since(start), nil
}

// TCPConn is a DNS-over-TCP connection that can carry multiple messages,
// which lets callers exercise RFC 7766 connection reuse.
type TCPConn struct {
	conn    net.Conn
	timeout time.Duration // per exchange
}

// DialTCP opens a DNS-over-TCP connection.
func (c *Client) DialTCP() (*TCPConn, time.Duration, error) {
	start := time.Now()
	d := net.Dialer{Timeout: c.timeout()}
	conn, err := d.Dial("tcp", c.addr())
	if err != nil {
		return nil, time.Since(start), err
	}
	return &TCPConn{conn: conn, timeout: c.timeout()}, time.Since(start), nil
}

// DialTLS opens a DNS-over-TLS connection (RFC 7858).
func (c *Client) DialTLS() (*TCPConn, error) {
	serverName := c.TLSServerName
	if serverName == "" {
		serverName = c.Server
	}
	d := &net.Dialer{Timeout: c.timeout()}
	conn, err := tls.DialWithDialer(d, "tcp", c.TLSAddr(), c.tlsConfig(serverName, "dot"))
	if err != nil {
		return nil, err
	}
	return &TCPConn{conn: conn, timeout: c.timeout()}, nil
}

// Exchange writes one length-prefixed query and reads one response.
func (t *TCPConn) Exchange(raw []byte) ([]byte, error) {
	if len(raw) > 65535 {
		return nil, dnsmsg.ErrTooLarge
	}
	buf := make([]byte, 2+len(raw))
	buf[0] = byte(len(raw) >> 8)
	buf[1] = byte(len(raw))
	copy(buf[2:], raw)
	_ = t.conn.SetDeadline(time.Now().Add(t.timeout))
	if _, err := t.conn.Write(buf); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(t.conn, l[:]); err != nil {
		return nil, err
	}
	n := int(l[0])<<8 | int(l[1])
	resp := make([]byte, n)
	if _, err := io.ReadFull(t.conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// Close closes the TCP connection.
func (t *TCPConn) Close() error { return t.conn.Close() }

// QueryTCP sends raw over a fresh TCP connection.
func (c *Client) QueryTCP(raw []byte) ([]byte, time.Duration, error) {
	start := time.Now()
	tc, _, err := c.DialTCP()
	if err != nil {
		return nil, time.Since(start), err
	}
	defer tc.Close()
	resp, err := tc.Exchange(raw)
	return resp, time.Since(start), err
}

// TLSSession captures the outcome of a DoT exchange.
type TLSSession struct {
	Response       []byte
	Latency        time.Duration
	Version        uint16
	CipherSuite    uint16
	NegotiatedALPN string
	Cert           *x509.Certificate
	VerifyErr      error
}

// QueryTLS sends raw over DNS-over-TLS (RFC 7858).
func (c *Client) QueryTLS(raw []byte) (*TLSSession, error) {
	sess := &TLSSession{}
	start := time.Now()
	tc, err := c.DialTLS()
	if err != nil {
		sess.Latency = time.Since(start)
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			sess.VerifyErr = err
		}
		return sess, err
	}
	defer tc.Close()
	state := tc.conn.(*tls.Conn).ConnectionState()
	sess.Version = state.Version
	sess.CipherSuite = state.CipherSuite
	sess.NegotiatedALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		sess.Cert = state.PeerCertificates[0]
	}
	resp, err := tc.Exchange(raw)
	sess.Latency = time.Since(start)
	if err != nil {
		return sess, err
	}
	sess.Response = resp
	return sess, nil
}

// DoHResult captures the outcome of a DoH exchange.
type DoHResult struct {
	Response    []byte
	Latency     time.Duration
	Status      int
	ContentType string
	Method      string
}

// dohClient returns an HTTP client trusting c's TLS configuration.
func (c *Client) dohClient(serverName string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     c.tlsConfig(serverName, "http/1.1"),
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 2,
	}
	return &http.Client{Timeout: c.timeout(), Transport: tr}
}

// KeepDoHAlive makes DoH queries share connections, keeping up to n idle, and
// stop following redirects, which could send many queries to another server.
// The returned function closes the connections.
func (c *Client) KeepDoHAlive(n int) (stop func()) {
	hc := c.dohClient(c.dohServerName())
	hc.Transport.(*http.Transport).MaxIdleConnsPerHost = n
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.keepAlive = hc
	return func() {
		c.keepAlive = nil
		hc.CloseIdleConnections()
	}
}

// dohServerName derives the SNI name for the DoH endpoint.
func (c *Client) dohServerName() string {
	if c.DoHServerName != "" {
		return c.DoHServerName
	}
	if c.DoHURL == "" {
		return c.Server
	}
	if u, err := url.Parse(c.DoHURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return c.Server
}

// QueryDoHPost performs an RFC 8484 POST exchange.
func (c *Client) QueryDoHPost(raw []byte) (*DoHResult, error) {
	return c.queryDoH(raw, true)
}

// QueryDoHGet performs an RFC 8484 GET exchange (base64url-encoded dns param).
func (c *Client) QueryDoHGet(raw []byte) (*DoHResult, error) {
	return c.queryDoH(raw, false)
}

func (c *Client) queryDoH(raw []byte, post bool) (*DoHResult, error) {
	res := &DoHResult{Method: "POST"}
	url := c.DoHURL
	var body io.Reader
	if post {
		body = bytes.NewReader(raw)
	} else {
		res.Method = "GET"
		enc := base64.RawURLEncoding.EncodeToString(raw)
		sep := "?"
		if strings.Contains(url, "?") {
			sep = "&"
		}
		url = url + sep + "dns=" + enc
	}
	req, err := http.NewRequest(res.Method, url, body)
	if err != nil {
		return res, err
	}
	req.Header.Set("Accept", "application/dns-message")
	if post {
		req.Header.Set("Content-Type", "application/dns-message")
	}
	hc := c.keepAlive
	if hc == nil {
		hc = c.dohClient(c.dohServerName())
		defer hc.CloseIdleConnections()
	}
	start := time.Now()
	resp, err := hc.Do(req)
	res.Latency = time.Since(start)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode
	res.ContentType = resp.Header.Get("Content-Type")
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return res, err
	}
	res.Response = data
	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("DoH returned HTTP %s", resp.Status)
	}
	return res, nil
}
