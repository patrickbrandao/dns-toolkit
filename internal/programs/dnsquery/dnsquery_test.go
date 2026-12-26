package dnsquery

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/tsig"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"@127.0.0.1"}, {"@a", "@b", "x.test"}, {"@127.0.0.1", "bad..name"}, {"@127.0.0.1", "x.test", "NOPE"},
		{"@127.0.0.1", "x.test", "IXFR"}, {"@127.0.0.1", "x.test", "A=1"}, {"@127.0.0.1", "x.test", "A", "AXFR"},
		{"-opcode", "nope", "@127.0.0.1", "x.test"}, {"-opcode", "update", "@127.0.0.1", "x.test"},
		{"-class", "XX", "@127.0.0.1", "x.test"}, {"-noedns", "-nsid", "@127.0.0.1", "x.test"},
		{"-cookie", "0102", "@127.0.0.1", "x.test"}, {"-subnet", "x", "@127.0.0.1", "x.test"}, {"-opt", "x", "@127.0.0.1", "x.test"},
		{"-tsig", "nosecret", "@127.0.0.1", "x.test"}, {"-pin", "AA==", "@127.0.0.1", "x.test"}, {"-4", "-6", "@127.0.0.1", "x.test"},
		{"-timeout", "0s", "@127.0.0.1", "x.test"}, {"-tries", "0", "@127.0.0.1", "x.test"}, {"-parallel", "0", "@127.0.0.1", "x.test"},
		{"-file", "/nonexistent", "@127.0.0.1"}, {"-nope"},
		{"-check", "-short", "@127.0.0.1", "x.test"}, {"-strict", "@127.0.0.1", "x.test"}, {"-check", "@127.0.0.1", "x.test", "AXFR"},
	} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if code, out, _ := exec("-version"); code != 0 || !strings.HasPrefix(out, prog) {
		t.Errorf("-version = %d %q", code, out)
	}
}

func TestQueries(t *testing.T) {
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, DoT: true, DoH: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	names := filepath.Join(t.TempDir(), "names")
	if err := os.WriteFile(ca, s.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(names, []byte("# comment\nexample.test A, TXT\n\nexample.test MX # end\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	udp, tcp, dot := "@"+s.UDPAddr, "@tcp://"+s.TCPAddr, "@dot://"+s.DoTAddr
	doh := "@https://" + s.DoHAddr + "/dns-query"
	for _, tc := range []struct {
		args []string
		code int
		want string // in stdout, or in stderr when the code is not 0
	}{
		{[]string{udp, "example.test"}, 0, "IN A"},
		{[]string{"-short", tcp, "example.test"}, 0, "192.0.2."},
		{[]string{"-dnssec", "-nsid", "-cookie", "new", "-ad", "-cd", udp, "example.test", "SOA"}, 0, "IN SOA"},
		{[]string{"-ca", ca, "-tls-server-name", "localhost", dot, "example.test"}, 0, "TLS"},
		{[]string{dot, "example.test"}, 1, "certificate"},
		{[]string{"-insecure", doh, "example.test"}, 0, "HTTP"},
		{[]string{"-insecure", "-doh-get", doh, "example.test"}, 0, "GET"},
		{[]string{"-pin", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "-insecure", dot, "example.test"}, 1, "key"},
		{[]string{"-file", names, udp}, 0, "IN MX"},
		{[]string{"-pipeline", "-file", names, tcp}, 0, "3 answers over one connection"},
		{[]string{"-0x20", udp, "example.test"}, 0, "IN A"},
		{[]string{"-expect-rcode", "NOERROR", udp, "nxdomain.example.test"}, 1, "NXDOMAIN"},
		{[]string{"-expect-rcode", "NXDOMAIN", udp, "nxdomain.example.test"}, 0, "NXDOMAIN"},
		{[]string{"-edns", "1", udp, "example.test"}, 0, "BADVERS"},
		{[]string{"-timeout", "200ms", "-tries", "1", "@127.0.0.1:1", "example.test"}, 1, "error"},
	} {
		code, out, errOut := exec(tc.args...)
		text := out
		if tc.code != 0 {
			text = errOut
		}
		if code != tc.code || !strings.Contains(text, tc.want) {
			t.Errorf("%q = %d, want %d and %q\n%s%s", tc.args, code, tc.code, tc.want, out, errOut)
		}
	}
	code, out, _ := exec("-json", "-hex", udp, "example.test", "A", "AAAA")
	var res struct {
		Failed  int
		Results []struct {
			Rcode, Hex string
			Answer     []string
		}
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || len(res.Results) != 2 || len(res.Results[0].Answer) == 0 || res.Results[0].Hex == "" {
		t.Errorf("JSON: %v\n%s", err, out)
	}
	if qs, err := parse([]string{"192.0.2.1"}); err != nil || qs[0].name != "1.2.0.192.in-addr.arpa" {
		t.Errorf("reverse: %+v, %v", qs, err)
	}
}

func TestCheck(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Records: "@ SOA ns.x.test h.x.test 7 2 1 9 1\n@ NS ns.x.test\nns.x.test A 192.0.2.1\n" +
		"@ TXT v=spf1 +all\n@ TXT other\n_dmarc.x.test TXT v=DMARC1; p=foo\n@ MX 10 ns.x.test\nlo.x.test A 127.0.0.1\nh.x.test HINFO a b\nin.x.test A 10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	at := "@" + s.UDPAddr
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-check", at, "x.test", "TXT"}, 0, "content of the records: 1 of 2 with 100 points"},
		{[]string{"-check", at, "x.test", "TXT"}, 0, "FAIL -60 SPF: +all lets anyone"},
		{[]string{"-check", "-strict", at, "x.test", "TXT"}, 1, " 40 x.test. TXT"},
		{[]string{"-check", "-strict", at, "x.test", "MX"}, 0, "1 of 1 with 100"},
		{[]string{"-check", "-strict", at, "lo.x.test"}, 1, " 90 lo.x.test. A 127.0.0.1"},
		{[]string{"-check", "-strict", at, "in.x.test"}, 0, "INFO 10.0.0.1 is private"},
		{[]string{"-check", at, "h.x.test", "HINFO"}, 0, "only the format was checked of HINFO"},
	} {
		if code, out, errOut := exec(tc.args...); code != tc.code || !strings.Contains(out, tc.want) {
			t.Errorf("%q = %d\n%s%s", tc.args, code, out, errOut)
		}
	}
	if _, out, _ := exec(at, "x.test", "TXT"); strings.Contains(out, "100") {
		t.Errorf("checked without being asked:\n%s", out)
	}
	_, out, _ := exec("-json", "-check", at, "_dmarc.x.test", "TXT")
	var res struct {
		Results []struct {
			Checks []struct {
				Name, Data string
				Score      int
				Problems   []struct {
					Status, RFC, Level string
					Weight             int
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Results[0].Checks) != 1 || res.Results[0].Checks[0].Score != 40 || res.Results[0].Checks[0].Problems[0].Level != "MUST" || res.Results[0].Checks[0].Problems[0].Weight != 60 {
		t.Errorf("JSON: %v\n%s", err, out)
	}
}

func TestTransfer(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Records: "@ SOA ns.x.test h.x.test 7 2 1 9 1\n@ NS ns.x.test\nns.x.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	a.Transfer = true
	key, _ := tsig.ParseKey("k.test:c2VjcmV0")
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle, TSIG: key})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if code, out, errOut := exec("-tsig", "k.test:c2VjcmV0", "@"+s.TCPAddr, "x.test", "AXFR"); code != 0 ||
		!strings.Contains(out, "ns.x.test. 300 IN A 192.0.2.1") || !strings.Contains(out, "full transfer, serial 7: 4 records") || !strings.Contains(out, "TSIG verified") {
		t.Errorf("AXFR = %d\n%s%s", code, out, errOut)
	}
	if code, _, errOut := exec("@"+s.TCPAddr, "x.test", "AXFR"); code != 1 || !strings.Contains(errOut, "NOTAUTH") {
		t.Errorf("without the key = %d %s", code, errOut)
	}
	if code, _, errOut := exec("-tsig", "k.test:b3RoZXI=", "@"+s.UDPAddr, "x.test", "SOA"); code != 1 {
		t.Errorf("with a wrong key = %d %s", code, errOut)
	}
}
