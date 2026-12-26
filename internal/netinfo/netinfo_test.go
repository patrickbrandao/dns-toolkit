package netinfo

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1": true, "10.0.0.1": false, "127.0.0.1": false, "169.254.169.254": false, "100.64.1.1": false,
		"::1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "::ffff:127.0.0.1": false, "64:ff9b::a00:1": false, "64:ff9b::808:808": true, "2002:a00:1::": false, "0.0.0.0": false,
		"255.255.255.255": false, "224.0.0.1": false, "192.0.2.1": false, "2001:db8::1%lo0": false, "64:ff9b::7f00:1%lo0": false} {
		if got := Public(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// web serves fixed answers, and returns a client that may reach only it.
func web(t *testing.T, pages map[string]string) (*Client, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := pages[r.Method+" "+r.URL.RequestURI()]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if to, ok := strings.CutPrefix(p, "-> "); ok {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		if p == "502" {
			w.WriteHeader(502)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, p)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return &Client{Trusted: []string{u.Host}, Timeout: 5 * time.Second}, srv.URL
}

func TestPrivateAddressesAreClosed(t *testing.T) {
	secret, address := web(t, map[string]string{"GET /secret": "metadata"})
	c, base := web(t, map[string]string{"GET /hop": "-> " + address + "/secret", "GET /ok": "x"})
	if _, _, err := c.do(context.Background(), "GET", base+"/hop", "", 100, 5); err == nil || !strings.Contains(err.Error(), "not an address of the Internet") {
		t.Errorf("a redirection to a private address: %v", err)
	}
	if _, err := c.Policy(context.Background(), base+"/hop"); err == nil {
		t.Error("a policy may not be a redirection")
	}
	if s, err := c.Policy(context.Background(), base+"/ok"); err != nil || s != "x" {
		t.Errorf("%q %v", s, err)
	}
	if _, _, err := (&Client{}).do(context.Background(), "GET", address+"/secret", "", 100, 0); err == nil {
		t.Error("localhost must be closed")
	}
	if _, _, err := secret.do(context.Background(), "GET", address+"/secret", "", 3, 0); err == nil {
		t.Error("an answer that is too large")
	}
	closed := &Client{Denied: func(a netip.Addr) bool { return a.String() == "8.8.8.8" }}
	if _, err := closed.Dial(context.Background(), "tcp", "8.8.8.8:53"); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("an address closed by the operator: %v", err)
	}
}

func TestRDAP(t *testing.T) {
	c, base := web(t, map[string]string{
		"GET /domain/ex.org": "-> /real",
		"GET /real": `{"objectClassName":"domain","ldhName":"EX.org","status":["active"],"nameservers":[{"ldhName":"NS1.ex.org"}],
			"secureDNS":{"delegationSigned":true,"dsData":[{"keyTag":5,"algorithm":13,"digest":"AB","digestType":2}]},
			"events":[{"eventAction":"expiration","eventDate":"2099-01-01T00:00:00Z"}],
			"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Reg Inc."]]],"entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text",""],["email",{},"text","abuse@reg.example"]]]}]},
			{"roles":["administrative"],"vcardArray":["vcard",[["fn",{},"text","Some Person"],["email",{},"text","person@example"]]]}]}`,
		"GET /ip/192.0.2.0/24": `{"startAddress":"192.0.2.0","endAddress":"192.0.2.255","handle":"H","country":"BR"}`,
		"GET /autnum/64500":    `{"startAutnum":64500,"endAutnum":64510,"name":"DOC"}`,
	})
	r, err := c.RDAP(context.Background(), base+"/", "domain", "ex.org")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Registered || r.Name != "ex.org" || r.Registrar != "Reg Inc." || r.Abuse != "abuse@reg.example" || r.Signed == nil || !*r.Signed || r.DS[0] != "5 13 2 AB" || r.ExpiresIn == nil || *r.ExpiresIn < 1000 || r.Nameservers[0] != "ns1.ex.org" {
		t.Errorf("%+v", r)
	}
	if s := fmt.Sprintf("%+v", r); strings.Contains(s, "erson") {
		t.Errorf("data of a person: %s", s)
	}
	if r, err := c.RDAP(context.Background(), base, "domain", "free.org"); err != nil || r.Registered {
		t.Errorf("not registered: %+v %v", r, err)
	}
	if r, err := c.RDAP(context.Background(), base, "ip", "192.0.2.0/24"); err != nil || r.Range != "192.0.2.0 - 192.0.2.255" {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := c.RDAP(context.Background(), base, "autnum", "64500"); err != nil || r.Range != "AS64500 - AS64510" {
		t.Errorf("%+v %v", r, err)
	}
}

func TestRoute(t *testing.T) {
	c, base := web(t, map[string]string{
		"GET /data/prefix-overview/data.json?resource=8.8.8.8":                   "{\"status\":\"ok\",\"data\":{\"announced\":true,\"resource\":\"8.8.8.0/24\",\"asns\":[{\"asn\":15169,\"holder\":\"GOOGLE\"}]}}",
		"GET /data/rpki-validation/data.json?resource=15169&prefix=8.8.8.0%2F24": `{"data":{"status":"valid"}}`,
		"GET /data/prefix-overview/data.json?resource=9.9.9.9":                   "502",
	})
	r, err := c.Route(context.Background(), base, netip.MustParseAddr("8.8.8.8"))
	if err != nil || r.RPKI != "valid" || r.ASNs[0] != "AS15169" || r.Prefix != "8.8.8.0/24" {
		t.Errorf("%+v %v", r, err)
	}
	c.Lookup = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "9.9.9.9.origin.asn.cymru.com":
			return []string{"19281 | 9.9.9.0/24 | US | arin | 2017-09-13"}, nil
		case "AS19281.asn.cymru.com":
			return []string{"19281 | US | arin | 2001 | QUAD9-AS-1, CH"}, nil
		}
		return nil, errors.New("no")
	}
	if r, err = c.Route(context.Background(), base, netip.MustParseAddr("9.9.9.9")); err != nil || r.Source != "Team Cymru" || r.Holder != "QUAD9-AS-1, CH" {
		t.Errorf("%+v %v", r, err)
	}
	if _, err = c.Route(context.Background(), base, netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Error("a private address has no route")
	}
}

func TestCertificates(t *testing.T) {
	c, base := web(t, map[string]string{
		"GET /json?q=ex.org&exclude=expired&deduplicate=Y":                                         `[{"issuer_name":"A","name_value":"ex.org\n*.ex.org","not_before":"2026-01-01","not_after":"2026-04-01"},{"issuer_name":"B","name_value":"b.ex.org","not_before":"2026-02-01","not_after":"2026-05-01"}]`,
		"GET /v1/issuances?domain=down.org&include_subdomains=true&expand=dns_names&expand=issuer": `[{"dns_names":["down.org"],"issuer":{"name":"C"},"not_before":"1","not_after":"2"}]`,
	})
	list, _, err := c.Certificates(context.Background(), base, "ex.org")
	if err != nil || len(list) != 2 || list[0].Issuer != "B" || len(list[1].Names) != 2 {
		t.Errorf("%+v %v", list, err)
	}
	old := CertSpotter
	CertSpotter = base
	defer func() { CertSpotter = old }()
	if list, source, err := c.Certificates(context.Background(), base, "down.org"); err != nil || len(list) != 1 || source != base {
		t.Errorf("%+v %v", list, err)
	}
	if _, _, err := c.Certificates(context.Background(), base, "none.org"); err == nil {
		t.Error("both sources failed")
	}
}

func TestGlobal(t *testing.T) {
	c, base := web(t, map[string]string{"POST /v1/measurements": `{"id":"m1"}`,
		"GET /v1/measurements/m1": `{"status":"finished","results":[{"probe":{"country":"BR","city":"Recife","asn":1,"network":"N"},"result":{"status":"finished","statusCodeName":"NOERROR","answers":[{"type":"A","ttl":9,"value":"192.0.2.2"},{"type":"A","ttl":5,"value":"192.0.2.1"}],"timings":{"total":3}}},{"probe":{"country":"DE","city":"Bonn"},"result":{"status":"failed"}}]}`})
	seen, err := c.Global(context.Background(), base, GlobalQuery{Name: "ex.org", Type: "A", Probes: 2, From: []string{"BR"}})
	if err != nil || len(seen) != 2 || seen[0].TTL != 5 || seen[0].Answers[0] != "A 192.0.2.1" || seen[1].Rcode != "no answer" {
		t.Errorf("%+v %v", seen, err)
	}
}

// listen answers each connection with serve.
func listen(t *testing.T, serve func(net.Conn)) netip.AddrPort {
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
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

func TestWhois(t *testing.T) {
	at := listen(t, func(c net.Conn) {
		q, _ := bufio.NewReader(c).ReadString('\n')
		if strings.TrimSpace(q) == "ex.org" {
			fmt.Fprint(c, "domain: EX\r\nrefer: 127.0.0.1\r\n")
		}
	})
	c := &Client{Trusted: []string{at.String()}}
	server, text, err := c.Whois(context.Background(), at.String(), "ex.org")
	if err != nil || server != "127.0.0.1:43" || !strings.Contains(text, "domain: EX") || !strings.Contains(text, "not an address of the Internet") {
		t.Errorf("%s %q %v", server, text, err)
	}
	for _, bad := range []string{"a\r\nb", "-x"} {
		if _, _, err := c.Whois(context.Background(), at.String(), bad); err == nil {
			t.Errorf("%q", bad)
		}
	}
}

func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	r := TLS(context.Background(), "example.com", ap, false)
	if r.Error != "" || r.Trusted || r.Problem == "" || r.Version != "TLS 1.3" {
		t.Errorf("%+v", r)
	}
	talk := func(offer string) netip.AddrPort {
		return listen(t, func(c net.Conn) {
			fmt.Fprint(c, "220 mx.example ESMTP\r\n")
			br := bufio.NewReader(c)
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(l, "EHLO") {
					fmt.Fprintf(c, "250-mx.example\r\n250-SIZE 1000\r\n250 %s\r\n", offer)
				} else {
					fmt.Fprint(c, "220 go\r\n")
					_ = tls.Server(c, srv.TLS).Handshake()
					return
				}
			}
		})
	}
	if r = TLS(context.Background(), "example.com", talk("STARTTLS"), true); r.Error != "" || len(r.Offers) != 2 || r.Version == "" || !strings.HasPrefix(r.Banner, "mx.example") {
		t.Errorf("%+v", r)
	}
	if r = TLS(context.Background(), "example.com", talk("HELP"), true); !strings.Contains(r.Error, "does not offer STARTTLS") {
		t.Errorf("%+v", r)
	}
	if r = TLS(context.Background(), "x", listen(t, func(c net.Conn) { fmt.Fprint(c, "554 go away\r\n") }), true); !strings.Contains(r.Error, "refuses") {
		t.Errorf("%+v", r)
	}
}
