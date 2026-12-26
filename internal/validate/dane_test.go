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
	"syscall"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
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

// Without a certificate to compare there is no conclusion about the service, unless it
// is the server that does not offer TLS.
func TestDaneNotCompared(t *testing.T) {
	key := dnssec.NewSigner("k", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	tlsa := " TLSA 3 1 1 " + strings.Repeat("ab", 32) + "\n"
	signed, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Signer: key, Records: "@ SOA ns.x.test h.x.test 1 2 1 9 60\n@ NS ns.x.test\nns.x.test A 192.0.2.1\n" +
		"mail.x.test A 127.0.0.1\n_25._tcp.mail.x.test" + tlsa + "two.x.test A 127.0.0.1\ntwo.x.test A 127.0.0.2\n_25._tcp.two.x.test" + tlsa + "_25._tcp.empty.x.test" + tlsa + "none.x.test A 127.0.0.1\nfree.x.test NS ns.free.x.test\nns.free.x.test A 192.0.2.1\n"})
	if err != nil {
		t.Fatal(err)
	}
	free, err := mockdns.NewAuthority(mockdns.Zone{Name: "free.x.test", Records: "@ SOA ns.free.x.test h.free.x.test 1 2 1 9 60\n@ NS ns.free.x.test\nns.free.x.test A 192.0.2.1\nmail.free.x.test A 127.0.0.1\n_25._tcp.mail.free.x.test" + tlsa})
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := ParseAnchors(dsText(key.Key, 2, true))
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{DoT: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	cert, err := tls.X509KeyPair(s.CertPEM, s.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	other := fmt.Sprintf("127.0.0.1:%d", tlsService(t, cert, false))
	refused := func(string, string, time.Duration) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	first := func(network, addr string, timeout time.Duration) (net.Conn, error) {
		if strings.HasPrefix(addr, "127.0.0.1:") {
			return net.DialTimeout(network, other, timeout)
		}
		return refused(network, addr, timeout)
	}
	// plain is an SMTP server without STARTTLS, and cut closes after the greeting.
	smtp := func(answer string) func(string, string, time.Duration) (net.Conn, error) {
		return func(string, string, time.Duration) (net.Conn, error) {
			c, srv := net.Pipe()
			go func() {
				defer srv.Close()
				fmt.Fprint(srv, "220 there\r\n")
				_, _ = bufio.NewReader(srv).ReadString('\n')
				fmt.Fprint(srv, answer)
			}()
			return c, nil
		}
	}
	plain, cut := smtp("250-mail\r\n250 SIZE 1000\r\n"), smtp("")
	service := func(host, starttls string, dial func(string, string, time.Duration) (net.Conn, error)) Dane {
		return Dane{Host: host + ".x.test", Port: 25, StartTLS: starttls, Dial: dial, Timeout: 5 * time.Second}
	}
	www := []answer.Question{{Name: "ns.x.test", Type: "A"}}
	const open = "no certificate was compared with the TLSA records of "
	for name, tc := range map[string]struct {
		questions    []answer.Question
		danes        []Dane
		noDS         bool // no answer about that of free.x.test
		inconclusive string
		partial      bool
		certificates string // the status of each dane.certificate
	}{
		"refused":               {danes: []Dane{service("mail", "", refused)}, inconclusive: open + "mail.x.test:25", certificates: "SKIP"},
		"closed in SMTP":        {danes: []Dane{service("mail", "smtp", cut)}, inconclusive: open + "mail.x.test:25", certificates: "SKIP"},
		"no address":            {danes: []Dane{service("empty", "", refused)}, inconclusive: open + "empty.x.test:25", certificates: "SKIP"},
		"no STARTTLS":           {danes: []Dane{service("mail", "smtp", plain)}, certificates: "FAIL"},
		"one address of two":    {danes: []Dane{service("two", "", first)}, certificates: "FAIL SKIP"},
		"no TLSA":               {danes: []Dane{service("none", "", refused)}},
		"no TLSA and refused":   {danes: []Dane{service("none", "", refused), service("mail", "", refused)}, certificates: "SKIP"},
		"two refused":           {danes: []Dane{service("mail", "", refused), service("two", "", refused)}, inconclusive: open + "mail.x.test:25, two.x.test:25", certificates: "SKIP SKIP SKIP"},
		"with a question":       {questions: www, danes: []Dane{service("mail", "", refused)}, inconclusive: open + "mail.x.test:25", partial: true, certificates: "SKIP"},
		"insecure":              {danes: []Dane{service("mail.free", "", refused)}, certificates: "SKIP"},
		"insecure, no STARTTLS": {danes: []Dane{service("mail.free", "smtp", plain)}, certificates: "SKIP"},
		"indeterminate":         {questions: www, danes: []Dane{service("mail.free", "", first)}, noDS: true, inconclusive: open + "mail.free.x.test:25", partial: true},
	} {
		v := &Validator{Anchors: anchors, Ask: func(_, n string, typ uint16) (*dnsmsg.Message, error) {
			if tc.noDS && typ == dnsmsg.TypeDS && n == "free.x.test" {
				return nil, syscall.ETIMEDOUT
			}
			from := signed
			if strings.HasSuffix(n, "free.x.test") && typ != dnsmsg.TypeDS {
				from = free
			}
			m, _, err := from.Exchange(client.QuerySpec{Name: n, Type: typ, EDNS: true, DO: true})
			return m, err
		}}
		r, _ := runChecked(t, Config{Validator: v, Questions: tc.questions, Dane: tc.danes})
		var got []string
		for _, x := range r.Results {
			if x.ID == chkCert.ID {
				got = append(got, string(x.Status))
			}
		}
		if r.Inconclusive != tc.inconclusive || r.Partial != tc.partial || strings.Join(got, " ") != tc.certificates {
			t.Errorf("%s: %q, partial=%v, %q", name, r.Inconclusive, r.Partial, got)
		}
		if tc.inconclusive != "" && r.Summary.Fail+r.Summary.Warn != 0 {
			t.Errorf("%s: %+v", name, r.Summary)
		}
	}
}
