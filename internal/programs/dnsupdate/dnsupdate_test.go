package dnsupdate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstoolkit/internal/mockdns"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"127.0.0.1"}, {"127.0.0.1", "bad..zone"}, {"https://x/dns-query", "x.test"},
		{"-add", "www A 1.2.3.4", "127.0.0.1", "x.test"}, {"-add", "www.x.test A nope", "127.0.0.1", "x.test"},
		{"-delete", "x.other", "127.0.0.1", "x.test"}, {"-require", "!www.x.test A 1.2.3.4", "127.0.0.1", "x.test"},
		{"-test", "-delete", "www.x.test", "127.0.0.1", "x.test"}, {"-file", "/nonexistent", "127.0.0.1", "x.test"},
		{"-add", "x.test TXT v=DMARC1; p=reject", "127.0.0.1", "x.test"}, {"-tsig", "x", "127.0.0.1", "x.test"}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestUpdates(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Records: "@ SOA ns.x.test h.x.test 7 2 1 9 1\n@ NS ns.x.test\nwww.x.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	a.Update = true
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	file := filepath.Join(t.TempDir(), "changes")
	if err := os.WriteFile(file, []byte("prereq nxdomain www.x.test\nadd www.x.test A 192.0.2.3\nsend\ndel www.x.test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := exec(s.UDPAddr, "x.test"); code != 0 || !strings.Contains(out, "Server accepts updates") {
		t.Errorf("probe = %d\n%s", code, out)
	}
	if code, out, _ := exec("-test", s.UDPAddr, "x.test"); code != 0 || !strings.Contains(out, "no longer served") {
		t.Errorf("-test = %d\n%s", code, out)
	}
	if code, out, _ := exec("-add", "new.x.test A 192.0.2.2", "-require", "www.x.test", s.UDPAddr, "x.test"); code != 0 || !strings.Contains(out, "NOERROR") {
		t.Errorf("-add = %d\n%s", code, out)
	}
	code, out, errOut := exec("-json", "-file", file, s.UDPAddr, "x.test")
	var res struct {
		Messages int
		Results  []outcome
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 1 || res.Messages != 2 || len(res.Results) != 1 || res.Results[0].Rcode != "YXDOMAIN" || !strings.Contains(errOut, "not sent") {
		t.Errorf("-file = %d, %v\n%s%s", code, err, out, errOut)
	}
}
