package dnskeys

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
	for _, args := range [][]string{{}, {"a.test", "b.test"}, {"bad..name"}, {"-digests", "9", "x.test"}, {"-file", "/nonexistent"},
		{"-file", "x", "x.test"}, {"-dir", "/nonexistent", "x.test"}, {"-offline", "x.test"}, {"-period", "x", "x.test"},
		{"-anchor", "/nonexistent", "x.test"}, {"-port", "0", "x.test"}, {"-max-time", "0s", "x.test"}, {"-root", "127.0.0.1", "-server", "127.0.0.1", "x.test"},
		{"-nsec3hash", "aabb", "x.test"}, {"-nsec3hash", "zz 1", "x.test"}, {"-nsec3hash", "- 99999", "x.test"}, {"-nsec3hash", "- 1"}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestOffline(t *testing.T) {
	// The example of RFC 5155 appendix A.
	if code, out, _ := exec("-nsec3hash", "AABBCCDD 12", "example"); code != 0 || out != "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM example.\n" {
		t.Errorf("-nsec3hash = %d %q", code, out)
	}
	// The example of RFC 4034 section 5.4.
	file := filepath.Join(t.TempDir(), "Kdskey.example.com.+005+60485.key")
	key := "dskey.example.com. 86400 IN DNSKEY 256 3 5 ( AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw== )\n"
	if err := os.WriteFile(file, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := exec("-digests", "1", "-file", file); code != 0 || !strings.Contains(out, "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118") {
		t.Errorf("-file = %d\n%s", code, out)
	}
	if code, out, _ := exec("-offline", "-dir", filepath.Dir(file), "dskey.example.com"); code != 0 || !strings.Contains(out, "without dates") {
		t.Errorf("-offline = %d\n%s", code, out)
	}
}

func TestRoot(t *testing.T) {
	signer := dnssec.NewSigner("x", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Signer: signer, Records: "@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root"})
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
	lab := []string{"-root", "127.0.0.1", "-port", port}
	if code, out, errOut := exec(append(lab, "-strict", "-anchor", anchor, ".")...); code != 0 || !strings.Contains(out, "signs the key set") {
		t.Errorf("with its anchor = %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec(append(lab, "-max-time", "1ns", ".")...); code != 1 || !strings.Contains(out, "INCONCLUSIVE") || !strings.Contains(out, "time limit") {
		t.Errorf("-max-time = %d\n%s", code, out)
	}
	if code, out, _ := exec(append(lab, "-strict", ".")...); code != 1 || !strings.Contains(out, "update it") {
		t.Errorf("with IANA's anchor = %d\n%s", code, out)
	}
	code, out, _ := exec("-json", "-anchor", anchor, "-server", s.UDPAddr, ".")
	var res struct {
		Results []struct{ ID string }
		Keys    []struct{ Tag uint16 }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || len(res.Keys) != 1 || res.Keys[0].Tag != signer.Key.Tag {
		t.Errorf("-json = %d, %v\n%s", code, err, out)
	}
}
