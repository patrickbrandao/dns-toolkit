package dnsvalidate

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/mockdns"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"bad..name"}, {"x.test", "NOPE"}, {"x.test", "AXFR"}, {"-dane", "x.test"}, {"-dane", "x.test:0"},
		{"-starttls", "x", "x.test"}, {"-anchor", "/nonexistent", "x.test"}, {"-expires", "x", "x.test"}, {"-port", "0", "x.test"},
		{"-root", "x", "x.test"}, {"-root", "127.0.0.1", "-server", "127.0.0.1", "x.test"}, {"-timeout", "0s", "x.test"}, {"-max-time", "0s", "x.test"}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

// The chain is tested in internal/validate; here a signed root is enough.
func TestValidate(t *testing.T) {
	signer := dnssec.NewSigner("x", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Signer: signer, Records: "@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root\nwww A 192.0.2.80\nsala\\0322 A 192.0.2.81"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	anchor := filepath.Join(t.TempDir(), "anchor")
	if err := os.WriteFile(anchor, []byte(". DNSKEY "+dnsmsg.RDATAText(dnsmsg.TypeDNSKEY, signer.Key.Raw)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(s.UDPAddr)
	lab := []string{"-root", "127.0.0.1", "-port", port, "-anchor", anchor}
	if code, out, errOut := exec(append(lab, "-strict", "www", "A", "MX")...); code != 0 || !strings.Contains(out, "www. 300 IN A 192.0.2.80") {
		t.Errorf("secure = %d\n%s%s", code, out, errOut)
	}
	// The name typed with a space is the one with \032 in the answer.
	if code, out, errOut := exec(append(lab, "-strict", "sala 2")...); code != 0 || !strings.Contains(out, "192.0.2.81") {
		t.Errorf("name with a space = %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec(append(lab, "-strict", "-expires", "7d", "www")...); code != 1 || !strings.Contains(out, "WARN") {
		t.Errorf("-expires = %d\n%s", code, out)
	}
	// The anchor of the Internet does not vouch for this root.
	if code, out, _ := exec("-root", "127.0.0.1", "-port", port, "www"); code != 0 || !strings.Contains(out, "no key of the zone matches the trust anchor") {
		t.Errorf("bogus = %d\n%s", code, out)
	}
	code, out, _ := exec("-json", "-anchor", anchor, "-server", s.UDPAddr, "www")
	var res struct {
		Verdict string
		Answers []struct {
			Status string
			Hops   []struct{ Records []string }
		}
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || len(res.Answers) != 1 || res.Answers[0].Status != "secure" || len(res.Answers[0].Hops[0].Records) != 1 {
		t.Errorf("-json = %d, %v\n%s", code, err, out)
	}
	if code, _, _ := exec("-server", "127.0.0.1:1", "-timeout", "200ms", "www"); code != 1 {
		t.Errorf("no server = %d", code)
	}
}

// The deadline also ends the search for the servers of the zones, where one question
// of the validation is many queries.
func TestMaxTime(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	_, port, _ := net.SplitHostPort(silent.LocalAddr().String())
	queries := func(maxTime string) (n int) {
		t.Helper()
		code, out, _ := exec("-root", "127.0.0.1", "-port", port, "-timeout", "50ms", "-max-time", maxTime, "x.test")
		if code != 1 || strings.Contains(out, "bogus") {
			t.Errorf("-max-time %s = %d\n%s", maxTime, code, out)
		}
		for buf := make([]byte, 512); ; n++ {
			_ = silent.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, _, err := silent.ReadFrom(buf); err != nil {
				return n
			}
		}
	}
	all, few := queries("1m"), queries("60ms")
	if few == 0 || few >= all {
		t.Errorf("%d queries before the deadline, %d without it", few, all)
	}
}
