package netinfo

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"dnstoolkit/internal/client"
)

// TLSResult is what a server shows in a handshake.
type TLSResult struct {
	Address  string   `json:"address"`
	Error    string   `json:"error,omitempty"`
	Banner   string   `json:"banner,omitempty"`
	Offers   []string `json:"extensions,omitempty"` // of SMTP
	Version  string   `json:"version,omitempty"`
	Cipher   string   `json:"cipher,omitempty"`
	ALPN     string   `json:"alpn,omitempty"`
	Subject  string   `json:"subject,omitempty"`
	Issuer   string   `json:"issuer,omitempty"`
	Names    []string `json:"names,omitempty"`
	From     string   `json:"not_before,omitempty"`
	To       string   `json:"not_after,omitempty"`
	DaysLeft int      `json:"days_left,omitempty"`
	Chain    int      `json:"chain_length,omitempty"`
	Trusted  bool     `json:"trusted"`
	Problem  string   `json:"problem,omitempty"`
}

// TLS makes a handshake with an address, as a client that wants to reach host would.
// With smtp it goes through STARTTLS first.
func TLS(ctx context.Context, host string, at netip.AddrPort, smtp bool) TLSResult {
	r := TLSResult{Address: at.String()}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 5 * time.Second, Control: client.Control}
	conn, err := d.DialContext(ctx, "tcp", at.String())
	if err != nil {
		r.Error = client.DescribeErr(err)
		return r
	}
	defer conn.Close()
	t, _ := ctx.Deadline()
	_ = conn.SetDeadline(t)
	if smtp {
		if err := r.startTLS(conn); err != nil {
			r.Error = client.DescribeErr(err)
			return r
		}
	}
	// It has to be seen even when it is wrong; what is wrong is found right below.
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	if !smtp {
		cfg.NextProtos = map[uint16][]string{443: {"h2", "http/1.1"}, 853: {"dot"}}[at.Port()]
	}
	c := tls.Client(conn, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		r.Error = "the handshake failed: " + client.DescribeErr(err)
		return r
	}
	s := c.ConnectionState()
	r.Version, r.Cipher, r.ALPN = tls.VersionName(s.Version), tls.CipherSuiteName(s.CipherSuite), s.NegotiatedProtocol
	leaf := s.PeerCertificates[0]
	r.Subject, r.Issuer = client.Clean(leaf.Subject.String()), client.Clean(leaf.Issuer.String())
	for _, n := range leaf.DNSNames {
		r.Names = append(r.Names, client.Clean(n))
	}
	for _, ip := range leaf.IPAddresses {
		r.Names = append(r.Names, ip.String())
	}
	r.From, r.To = leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339)
	r.DaysLeft, r.Chain = int(time.Until(leaf.NotAfter).Hours()/24), len(s.PeerCertificates)
	pool := x509.NewCertPool()
	for _, x := range s.PeerCertificates[1:] {
		pool.AddCert(x)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool}); err != nil {
		r.Problem = why(err, len(s.PeerCertificates))
	} else {
		r.Trusted = true
	}
	return r
}

func why(err error, chain int) string {
	var name x509.HostnameError
	var bad x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &name):
		return "the certificate is for other names"
	case errors.As(err, &bad) && bad.Reason == x509.Expired:
		return "the certificate expired, or is not valid yet"
	case errors.As(err, &unknown) && chain == 1:
		return "the authority is not known: self-signed, or the server does not send the intermediate certificate"
	}
	return client.Clean(err.Error())
}

func (r *TLSResult) startTLS(conn net.Conn) error {
	br := bufio.NewReaderSize(conn, 4096)
	read := func() (code string, lines []string, err error) {
		for len(lines) < 100 {
			line, err := br.ReadSlice('\n')
			if err != nil {
				return "", nil, err
			}
			l := strings.TrimRight(string(line), "\r\n")
			if len(l) < 3 {
				return "", nil, errors.New("the server does not speak SMTP")
			}
			lines = append(lines, client.Clean(l[min(4, len(l)):]))
			if len(l) == 3 || l[3] != '-' {
				return l[:3], lines, nil
			}
		}
		return "", nil, errors.New("the server does not stop talking")
	}
	code, lines, err := read()
	if err != nil {
		return err
	}
	r.Banner = strings.Join(lines, " ")
	if code != "220" {
		return fmt.Errorf("the server refuses connections: %s %s", code, r.Banner)
	}
	name := "localhost"
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok { // RFC 5321 section 4.1.3, without giving the name of this computer
		if name = "[" + a.IP.String() + "]"; a.IP.To4() == nil {
			name = "[IPv6:" + a.IP.String() + "]"
		}
	}
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", name); err != nil {
		return err
	}
	if code, lines, err = read(); err != nil {
		return err
	}
	if code != "250" {
		return fmt.Errorf("EHLO was refused: %s %s", code, strings.Join(lines, " "))
	}
	offers := false
	for _, l := range lines[1:] {
		r.Offers = append(r.Offers, l)
		offers = offers || strings.EqualFold(strings.TrimSpace(l), "STARTTLS")
	}
	if !offers {
		return errors.New("the server does not offer STARTTLS: mail to it goes without encryption")
	}
	if _, err := fmt.Fprint(conn, "STARTTLS\r\n"); err != nil {
		return err
	}
	if code, lines, err = read(); err != nil {
		return err
	}
	if code != "220" {
		return fmt.Errorf("STARTTLS was refused: %s %s", code, strings.Join(lines, " "))
	}
	if br.Buffered() > 0 {
		return errors.New("the server sent data after accepting STARTTLS and before the handshake")
	}
	return nil
}
