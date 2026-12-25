package validate

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

// tlsService accepts TLS connections, after STARTTLS when smtp is set.
func tlsService(t *testing.T, cert tls.Certificate, smtp bool) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if smtp {
					r := bufio.NewReader(c)
					fmt.Fprint(c, "220-hello\r\n220 there\r\n")
					_, _ = r.ReadString('\n')
					fmt.Fprint(c, "250-mail\r\n250 STARTTLS\r\n")
					_, _ = r.ReadString('\n')
					fmt.Fprint(c, "220 go\r\n")
				}
				_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestDane(t *testing.T) {
	s, err := mockdns.Start(mockdns.Options{DoT: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	cert, err := tls.X509KeyPair(s.CertPEM, s.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(s.CertPEM)
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	plain, mail := tlsService(t, cert, false), tlsService(t, cert, true)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	signer := dnssec.NewSigner("dane", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	for name, tc := range map[string]struct {
		port     int
		starttls string
		tlsa     string
		want     report.Status
		detail   string
	}{
		"this key":         {plain, "", fmt.Sprintf("3 1 1 %X", spki), report.StatusPass, "matches 3 1 1"},
		"after STARTTLS":   {mail, "smtp", fmt.Sprintf("3 1 1 %X", spki), report.StatusPass, "matches"},
		"whole":            {plain, "", fmt.Sprintf("3 0 0 %X", parsed.Raw), report.StatusPass, "matches"},
		"another key":      {plain, "", "3 1 1 " + strings.Repeat("00", 32), report.StatusFail, "does not match"},
		"another CA":       {plain, "", "2 1 1 " + strings.Repeat("00", 32), report.StatusFail, "authority"},
		"unknown use":      {plain, "", "9 1 1 " + strings.Repeat("00", 32), report.StatusFail, "not in use"},
		"PKIX and the key": {plain, "", fmt.Sprintf("1 1 1 %X", spki), report.StatusPass, "matches"},
	} {
		a, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Signer: signer, Records: fmt.Sprintf(
			"@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root\nlocalhost A 127.0.0.1\n_%d._tcp.localhost TLSA %s", tc.port, tc.tlsa)})
		if err != nil {
			t.Fatal(err)
		}
		v := &Validator{Anchors: []Anchor{{Zone: ".", Keys: []dnssec.Key{signer.Key}}}, Ask: func(_, n string, typ uint16) (*dnsmsg.Message, error) {
			m, _, err := a.Exchange(client.QuerySpec{Name: n, Type: typ, EDNS: true, DO: true})
			return m, err
		}}
		r, _ := runChecked(t, Config{Validator: v, Dane: []Dane{{Host: "localhost", Port: tc.port, StartTLS: tc.starttls, Timeout: 5 * time.Second, Roots: pool}}})
		c := r.Find("dane.certificate")
		if c == nil || c.Status != tc.want || !strings.Contains(c.Detail, tc.detail) || r.Find("dane.tlsa").Status != report.StatusPass {
			t.Errorf("%s: %+v", name, c)
		}
	}
}
