// Package client performs DNS exchanges over UDP, TCP, DNS-over-TLS and
// DNS-over-HTTPS. It knows nothing about checks or reports, so every tool of
// the toolkit can share it.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Client performs DNS queries over the four supported transports.
type Client struct {
	Server        string         // IP or hostname of the DNS server
	Port          int            // UDP/TCP port, default 53
	TLSPort       int            // DoT port, default 853
	DoHURL        string         // full DoH endpoint (https://host/dns-query)
	TLSServerName string         // SNI and certificate name for DoT
	DoHServerName string         // SNI for DoH when the URL host is an IP
	DoHAddr       string         // address to connect to for DoH, instead of the ones of the URL host
	Insecure      bool           // skip TLS certificate verification
	MinTLS        uint16         // lowest version of TLS; default 1.2
	RootCAs       *x509.CertPool // default: the system's
	// Pin is the SHA-256 of the public key the server must present (RFC 7858
	// section 4.2). It is checked in addition to the certificate, or instead of
	// it with Insecure.
	Pin     []byte
	Source  netip.Addr // local address; default: chosen by the system
	Family  string     // "4" or "6" to use only that when Server is a name
	Timeout time.Duration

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
		RootCAs:            c.RootCAs,
	}
	if c.MinTLS != 0 {
		cfg.MinVersion = c.MinTLS
	}
	if c.Pin != nil {
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if got := KeyPin(state.PeerCertificates[0]); !bytes.Equal(got, c.Pin) {
				return fmt.Errorf("the public key of the server has the pin %s, not the expected one", base64.StdEncoding.EncodeToString(got))
			}
			return nil
		}
	}
	return cfg
}

// KeyPin is the SHA-256 of a certificate's public key.
func KeyPin(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return sum[:]
}

// Refuse, when it is set, is asked about each address before anything is sent to it.
// An error closes the address to the whole process, whatever name led to it. It must
// be set before the first query.
var Refuse func(netip.Addr) error

// Control is what a net.Dialer needs to respect Refuse.
func Control(_, address string, _ syscall.RawConn) error {
	if Refuse == nil {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	return Refuse(ap.Addr().Unmap())
}

func (c *Client) dialer(network string) *net.Dialer {
	d := &net.Dialer{Timeout: c.timeout(), Control: Control}
	if c.Source.IsValid() {
		if network == "udp" {
			d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Source, 0))
		} else {
			d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.Source, 0))
		}
	}
	return d
}

var udpBuffers = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// QueryUDP sends raw over UDP and returns the raw response.
func (c *Client) QueryUDP(raw []byte) ([]byte, time.Duration, error) {
	start := time.Now()
	conn, err := c.dialer("udp").Dial("udp"+c.Family, c.addr())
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
	conn, err := c.dialer("tcp").Dial("tcp"+c.Family, c.addr())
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
	conn, err := tls.DialWithDialer(c.dialer("tcp"), "tcp"+c.Family, c.TLSAddr(), c.tlsConfig(serverName, "dot"))
	if err != nil {
		return nil, err
	}
	return &TCPConn{conn: conn, timeout: c.timeout()}, nil
}

// Exchange writes one length-prefixed query and reads one response.
func (t *TCPConn) Exchange(raw []byte) ([]byte, error) {
	if err := t.Send(raw); err != nil {
		return nil, err
	}
	return t.Receive()
}

// Send writes one length-prefixed message.
func (t *TCPConn) Send(raw []byte) error {
	if len(raw) > 65535 {
		return dnsmsg.ErrTooLarge
	}
	buf := make([]byte, 2+len(raw))
	buf[0] = byte(len(raw) >> 8)
	buf[1] = byte(len(raw))
	copy(buf[2:], raw)
	_ = t.conn.SetDeadline(time.Now().Add(t.timeout))
	_, err := t.conn.Write(buf)
	return err
}

// Receive reads one length-prefixed message.
func (t *TCPConn) Receive() ([]byte, error) {
	_ = t.conn.SetDeadline(time.Now().Add(t.timeout))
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

// TLSState describes the TLS session, or is nil on plain TCP.
func (t *TCPConn) TLSState() *tls.ConnectionState {
	if c, ok := t.conn.(*tls.Conn); ok {
		state := c.ConnectionState()
		return &state
	}
	return nil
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
	Proto       string // HTTP version
	TLS         *tls.ConnectionState
}

// dohClient returns an HTTP client trusting c's TLS configuration.
func (c *Client) dohClient(serverName string) *http.Client {
	d := c.dialer("tcp")
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if c.DoHAddr != "" {
				if _, port, err := net.SplitHostPort(addr); err == nil {
					addr = net.JoinHostPort(c.DoHAddr, port)
				}
			}
			return d.DialContext(ctx, network+c.Family, addr)
		},
		TLSClientConfig:     c.tlsConfig(serverName, "http/1.1"),
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 2,
	}
	return &http.Client{Timeout: c.timeout(), Transport: tr, CheckRedirect: onlyTLS}
}

// onlyTLS follows redirects as net/http does, but never to an address without
// TLS: DNS over HTTPS is only for https (RFC 8484 section 5).
func onlyTLS(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errors.New("redirected to an address without TLS")
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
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
	res.Proto, res.TLS = resp.Proto, resp.TLS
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
