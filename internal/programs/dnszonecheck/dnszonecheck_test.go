package dnszonecheck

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

const zone = `$TTL 3600
@ SOA ns1 hostmaster 7 7200 3600 1209600 3600
@ NS ns1
@ NS ns2
ns1 A 192.0.2.1
ns2 A 192.0.2.2
`

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"x.test"}, {"bad..name", "file"}, {"x.test", "/nonexistent"}, {"-expires", "x", "x.test", "-"},
		{"-axfr", "127.0.0.1"}, {"-axfr", "127.0.0.1", "-tsig", "x", "x.test"}, {"-record", "a A 1.2.3.4", "x"}, {"-live", "-root", "x", "x.test", "-"}, {"-live", "-max-time", "0s", "x.test", "-"}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := write("good", zone)
	if code, out, errOut := exec("-strict", "x.test", file); code != 0 || !strings.Contains(out, "ZONE OK") {
		t.Errorf("good = %d\n%s%s", code, out, errOut)
	}
	// Port 9 is never reached: the time ends before.
	if code, out, _ := exec("-live", "-root", "127.0.0.1", "-port", "9", "-max-time", "1ns", "x.test", file); code != 0 || strings.Count(out, "the time limit of the whole run is over") != 3 {
		t.Errorf("-max-time = %d\n%s", code, out)
	}
	code, out, errOut := exec("-print", "x.test", file)
	if code != 0 || !strings.HasPrefix(out, "x.test. 3600 IN SOA ns1.x.test. hostmaster.x.test. 7 ") || strings.Count(out, "\n") != 5 || !strings.Contains(errOut, "ZONE OK") {
		t.Errorf("-print = %d\n%s%s", code, out, errOut)
	}
	// What it prints must be a zone that means the same.
	if code, again, _ := exec("-print", "x.test", write("again", out)); code != 0 || again != out {
		t.Errorf("printed again = %d\n%s", code, again)
	}
	broken := write("broken", zone+"www A 1.2.3\n$INCLUDE more\n")
	if code, out, _ := exec("x.test", broken); code != 1 || !strings.Contains(out, "broken:7:") || !strings.Contains(out, "broken:8:") {
		t.Errorf("broken = %d\n%s", code, out)
	}
	if code, out, _ := exec("-print", "x.test", broken); code != 1 || out != "" {
		t.Errorf("-print of a broken zone = %d\n%s", code, out)
	}
	code, out, _ = exec("-json", "x.test", file)
	var res struct{ Results []struct{ ID string } }
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || len(res.Results) < 10 {
		t.Errorf("-json = %d, %v\n%s", code, err, out)
	}
}

func TestRecord(t *testing.T) {
	if code, out, _ := exec("-record", "WWW.x.test. 60 in a 192.0.2.1"); code != 0 || !strings.Contains(out, `60 CLASS1 TYPE1 \# 4 C0000201`) {
		t.Errorf("good = %d %s", code, out)
	}
	for _, tc := range []struct {
		code int
		word string
		args []string
	}{
		{0, "SPF: ?all says nothing", []string{"-record", `x.test. TXT "v=spf1 ?all"`}},
		{1, "SPF: ?all says nothing", []string{"-strict", "-record", `x.test. TXT "v=spf1 ?all"`}},
		{0, `"status": "WARN"`, []string{"-json", "-record", `x.test. TXT "v=spf1 ?all"`}},
		{1, `"level": "MUST"`, []string{"-json", "-record", "x.test. HTTPS 1 . mandatory=port"}},
		{0, `"problems": []`, []string{"-json", "-strict", "-record", "x.test. MX 10 a.test."}},
	} {
		if code, out, _ := exec(tc.args...); code != tc.code || !strings.Contains(out, tc.word) {
			t.Errorf("%v: %d\n%s", tc.args, code, out)
		}
	}
	if code, out, errOut := exec("-record", "www.x.test. A 192.0.2"); code != 1 || out != "" || errOut == "" {
		t.Errorf("bad = %d %s %s", code, out, errOut)
	}
}

func TestTransfer(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Records: "@ SOA ns1.x.test h.x.test 7 7200 3600 1209600 3600\n@ NS ns1.x.test\nns1.x.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	a.Transfer = true
	s, err := mockdns.Start(mockdns.Options{TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if code, out, errOut := exec("-axfr", s.TCPAddr, "x.test"); code != 0 || !strings.Contains(out, "3 records") {
		t.Errorf("-axfr = %d\n%s%s", code, out, errOut)
	}
	if code, _, errOut := exec("-axfr", s.TCPAddr, "other.test"); code != 1 || !strings.Contains(errOut, "REFUSED") {
		t.Errorf("refused = %d %s", code, errOut)
	}
}
