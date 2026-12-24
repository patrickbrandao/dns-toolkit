package checker

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/mockdns"
)

func newQueryForTest(name string) (*dnsmsg.Message, error) {
	return dnsmsg.NewQuery(1, name, dnsmsg.TypeA)
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	return host, port
}

// TestRunAgainstMock runs the full compliance suite against the in-process
// mock server, which implements EDNS, BADVERS, cookies, truncation, DoT and
// DoH. It asserts the mandatory checks pass and the key features are detected.
func TestRunAgainstMock(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{})
	if err != nil {
		t.Fatalf("start mock: %v", err)
	}
	defer srv.Stop()

	host, udpPort := splitHostPort(t, srv.UDPAddr)
	_, tlsPort := splitHostPort(t, srv.DoTAddr)
	_, dohPort := splitHostPort(t, srv.DoHAddr)
	dohURL := "https://" + net.JoinHostPort(host, itoa(dohPort)) + "/dns-query"

	cfg := Config{
		Server:   host,
		Port:     udpPort,
		TLSPort:  tlsPort,
		DoHURL:   dohURL,
		Insecure: true,
		Timeout:  3 * time.Second,
		Names:    []string{"example.test"},
		Samples:  2,
	}
	rep := Run(cfg)
	if rep.Summary.RequiredFailure != 0 {
		for _, r := range rep.Results {
			if r.Required && r.Status == StatusFail {
				t.Errorf("required check failed: %s / %s: %s", r.Group, r.Check, r.Detail)
			}
		}
	}
	if got := rep.ExitCode(false); got != 0 {
		t.Errorf("ExitCode = %d, want 0", got)
	}
	if got := rep.ExitCode(true); got != 0 {
		// The mock run uses --insecure, which intentionally raises a warning.
		t.Logf("strict exit code = %d (warnings: %d)", got, rep.Summary.Warn)
	}

	want := []struct {
		group, check string
		status       Status
	}{
		{"Transports", "UDP query (A)", StatusPass},
		{"Transports", "TCP query (A)", StatusPass},
		{"Transports", "Response header (QR/opcode/question/RCODE)", StatusPass},
		{"Transports", "TCP connection reuse (2 queries, 1 conn)", StatusPass},
		{"Transports", "DNS-over-TLS (853)", StatusPass},
		{"Transports", "DoT ALPN \"dot\"", StatusPass},
		{"Transports", "DoH POST (RFC 8484)", StatusPass},
		{"Transports", "DoH GET (RFC 8484)", StatusPass},
		{"Protocol", "UDP truncation (TC at 512B)", StatusPass},
		{"Protocol", "ANY query (RFC 8482)", StatusPass},
		{"EDNS0", "EDNS0 support (OPT record)", StatusPass},
		{"EDNS0", "EDNS version negotiation (BADVERS)", StatusPass},
		{"EDNS0", "Unknown EDNS option ignored", StatusPass},
		{"EDNS0", "NSID (server identifier)", StatusPass},
		{"EDNS0", "DNS Cookies (RFC 7873)", StatusPass},
		{"Record Types", "A", StatusPass},
		{"Record Types", "TXT", StatusPass},
		{"Record Types", "MX", StatusPass},
		{"Record Types", "HTTPS", StatusPass},
		{"Negative Responses", "NXDOMAIN for nonexistent name", StatusPass},
		{"Negative Responses", "NXDOMAIN carries SOA/NSEC", StatusPass},
		{"Negative Responses", "NODATA response (NAPTR)", StatusPass},
		{"Security", "Zone transfer refused (AXFR/TCP)", StatusPass},
		{"DNSSEC", "DO bit in response OPT", StatusPass},
	}
	for _, w := range want {
		res := findResult(rep, w.group, w.check)
		if res == nil {
			t.Errorf("missing result %s / %s", w.group, w.check)
			continue
		}
		if res.Status != w.status {
			t.Errorf("%s / %s = %s (%s), want %s", w.group, w.check,
				res.Status, res.Detail, w.status)
		}
	}

	stats := rep.Stats()
	gotTransports := map[string]bool{}
	for _, s := range stats {
		gotTransports[s.Transport] = true
		if s.Count == 0 {
			t.Errorf("no latency samples for %s", s.Transport)
		}
	}
	for _, tr := range []string{"UDP", "TCP", "DoT", "DoH"} {
		if !gotTransports[tr] {
			t.Errorf("missing latency stats for %s", tr)
		}
	}

	data, err := rep.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("JSON decode: %v", err)
	}
	if decoded["server"] == "" || decoded["summary"] == nil {
		t.Errorf("incomplete JSON report: %s", string(data[:min(len(data), 200)]))
	}
}

func findResult(rep *Report, group, check string) *Result {
	for i := range rep.Results {
		if rep.Results[i].Group == group && rep.Results[i].Check == check {
			return &rep.Results[i]
		}
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestValidateResponseRejectsBadHeaders(t *testing.T) {
	// A query has QR=0; validating it as a response must fail.
	m, err := newQueryForTest("example.com")
	if err != nil {
		t.Fatal(err)
	}
	issues := validateResponse(m, "example.com", 1)
	if len(issues) == 0 {
		t.Fatal("expected issues for a non-response")
	}
	joined := strings.Join(issues, ";")
	if !strings.Contains(joined, "QR") {
		t.Errorf("issues do not mention QR: %s", joined)
	}
}
