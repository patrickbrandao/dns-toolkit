package validate

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/textproto"
	"strings"
	"time"

	"dnstoolkit/internal/client"
)

// Dane is a TLS service to compare with its TLSA records (RFC 6698, RFC 7671).
type Dane struct {
	Host     string
	Port     int
	StartTLS string         // "", or "smtp"
	Roots    *x509.CertPool // default: the system's
	Dial     func(network, addr string, timeout time.Duration) (net.Conn, error)
	Timeout  time.Duration
}

// Owner is the name of the TLSA records.
func (d Dane) Owner() string { return fmt.Sprintf("_%d._tcp.%s", d.Port, d.Host) }

// certificates connects to addr and returns what the server sends.
func (d Dane) certificates(addr netip.Addr) ([]*x509.Certificate, error) {
	dial := d.Dial
	if dial == nil {
		dial = func(network, address string, timeout time.Duration) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout, Control: client.Control}
			return d.Dial(network, address)
		}
	}
	conn, err := dial("tcp", netip.AddrPortFrom(addr, uint16(d.Port)).String(), d.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(d.Timeout))
	if d.StartTLS == "smtp" {
		if err := startSMTP(conn); err != nil {
			return nil, fmt.Errorf("STARTTLS: %w", err)
		}
	}
	// What proves the certificate is the TLSA record, checked by the caller.
	t := tls.Client(conn, &tls.Config{ServerName: d.Host, InsecureSkipVerify: true}) //nolint:gosec // see above
	if err := t.Handshake(); err != nil {
		return nil, err
	}
	certs := t.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("the server sent no certificate")
	}
	return certs, nil
}

// errNoSTARTTLS says something about the server, unlike the errors of the connection.
var errNoSTARTTLS = errors.New("the server does not offer it")

func startSMTP(conn net.Conn) error {
	// The reader may not buffer past the answer to STARTTLS: servers wait for
	// the handshake before they send anything else.
	t := textproto.NewConn(conn)
	if _, _, err := t.ReadResponse(220); err != nil {
		return err
	}
	if err := t.PrintfLine("EHLO localhost"); err != nil {
		return err
	}
	_, text, err := t.ReadResponse(250)
	if err != nil {
		return err
	}
	if !strings.Contains(strings.ToUpper(text), "STARTTLS") {
		return errNoSTARTTLS
	}
	if err := t.PrintfLine("STARTTLS"); err != nil {
		return err
	}
	_, _, err = t.ReadResponse(220)
	return err
}

// tlsaMatches compares the association data with a certificate.
func tlsaMatches(rdata []byte, cert *x509.Certificate) bool {
	data := cert.Raw
	if rdata[1] == 1 {
		data = cert.RawSubjectPublicKeyInfo
	} else if rdata[1] != 0 {
		return false
	}
	switch rdata[2] {
	case 0:
	case 1:
		h := sha256.Sum256(data)
		data = h[:]
	case 2:
		h := sha512.Sum512(data)
		data = h[:]
	default:
		return false
	}
	return bytes.Equal(rdata[3:], data)
}

// check applies one TLSA record to the certificates of the server.
func (d Dane) check(rdata []byte, certs []*x509.Certificate) error {
	if len(rdata) < 4 || rdata[0] > 3 || rdata[1] > 1 || rdata[2] > 2 {
		return errors.New("it has values that are not in use (RFC 6698 section 7)")
	}
	others := x509.NewCertPool()
	for _, c := range certs[1:] {
		others.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: d.Host, Intermediates: others, Roots: d.Roots}
	switch rdata[0] {
	case 3: // this certificate, whatever its name and dates (RFC 7671 section 5.1)
		if !tlsaMatches(rdata, certs[0]) {
			return errors.New("it does not match the server's certificate")
		}
		return nil
	case 2: // this authority
		opts.Roots = x509.NewCertPool()
		found := false
		for _, c := range certs {
			if tlsaMatches(rdata, c) {
				opts.Roots.AddCert(c)
				found = true
			}
		}
		if rdata[2] == 0 && rdata[1] == 0 && !found {
			if c, err := x509.ParseCertificate(rdata[3:]); err == nil {
				opts.Roots.AddCert(c)
				found = true
			}
		}
		if !found {
			return errors.New("the server does not send the authority it names (RFC 7671 section 5.2.2)")
		}
		_, err := certs[0].Verify(opts)
		return err
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return err
	}
	if rdata[0] == 1 {
		if !tlsaMatches(rdata, certs[0]) {
			return errors.New("it does not match the server's certificate")
		}
		return nil
	}
	for _, chain := range chains {
		for _, c := range chain[1:] {
			if tlsaMatches(rdata, c) {
				return nil
			}
		}
	}
	return errors.New("no authority of the certificate matches it")
}
