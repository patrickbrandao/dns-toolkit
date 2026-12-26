package dnscompare

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

// start serves www.a.test with the given address.
func start(t *testing.T, ip string) string {
	t.Helper()
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test",
		Records: "@ SOA ns.a.test h.a.test 1 2 1 9 1\n@ NS ns.a.test\nwww.a.test A " + ip + "\nwww.a.test TXT hello"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s.UDPAddr
}

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCompareServers(t *testing.T) {
	old, same, changed := start(t, "192.0.2.1"), start(t, "192.0.2.1"), start(t, "192.0.2.2")
	if code, out, _ := exec("-servers", old+","+same, "www.a.test", "a.test SOA"); code != 0 || !strings.Contains(out, "7 answer(s) compared, all equal") {
		t.Errorf("equal servers: %d\n%s", code, out)
	}
	code, out, _ := exec("-types", "A,TXT", "-servers", old+","+same+","+changed, "www.a.test")
	if code != 1 || !strings.Contains(out, "1 of 4 answer(s) differ") || !strings.Contains(out, "extra   www.a.test A 192.0.2.2") {
		t.Errorf("changed server: %d\n%s", code, out)
	}
	code, out, _ = exec("-json", "-types", "A", "-servers", old+",tcp://127.0.0.1:1", "www.a.test")
	var doc struct {
		Different int
		Results   []result
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 1 || doc.Different != 1 || doc.Results[0].Got.Error == "" {
		t.Errorf("dead server: %d %v\n%s", code, err, out)
	}
}

// Two servers that refuse EDNS are not equal because of that.
func TestCompareWithoutEDNS(t *testing.T) {
	refuses := func(ip string) string {
		t.Helper()
		a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test", Records: "@ SOA ns.a.test h.a.test 1 2 1 9 1\n@ NS ns.a.test\nwww.a.test A " + ip})
		if err != nil {
			t.Fatal(err)
		}
		s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			if _, edns := req.OPT(); edns {
				return &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.RcodeFormErr, Questions: req.Questions}
			}
			return a.Handle(req)
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Stop)
		return s.UDPAddr
	}
	old, same, changed := refuses("192.0.2.1"), refuses("192.0.2.1"), refuses("192.0.2.2")
	if code, out, _ := exec("-types", "A", "-servers", old+","+same, "www.a.test"); code != 0 {
		t.Errorf("equal servers: %d\n%s", code, out)
	}
	code, out, _ := exec("-json", "-types", "A", "-servers", old+","+changed, "www.a.test")
	if code != 1 || !strings.Contains(out, "extra   www.a.test A 192.0.2.2") || !strings.Contains(out, `"no_edns": true`) {
		t.Errorf("changed server: %d\n%s", code, out)
	}
}

func TestSnapshotBeforeAndAfter(t *testing.T) {
	dir := t.TempDir()
	snap, names := filepath.Join(dir, "before.json"), filepath.Join(dir, "names.txt")
	if err := os.WriteFile(names, []byte("# zone\nwww.a.test A,TXT\nmissing.a.test A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, changed := start(t, "192.0.2.1"), start(t, "192.0.2.2")
	if code, _, errOut := exec("-servers", old, "-save", snap, "-file", names); code != 0 {
		t.Fatalf("save: %d %s", code, errOut)
	}
	if code, out, _ := exec("-servers", old, "-baseline", snap, "-ttl", "-flags"); code != 0 {
		t.Errorf("unchanged server differs: %s", out)
	}
	if code, out, _ := exec("-servers", changed, "-baseline", snap); code != 1 || !strings.Contains(out, "1 of 3 answer(s) differ") {
		t.Errorf("changed server: %d\n%s", code, out)
	}
	// A server that does not answer must not produce a snapshot.
	bad := filepath.Join(dir, "bad.json")
	if code, _, _ := exec("-servers", "tcp://127.0.0.1:1", "-save", bad, "a.test"); code != 1 {
		t.Errorf("save from a dead server: exit %d", code)
	}
	if _, err := os.Stat(bad); err == nil {
		t.Error("snapshot of a dead server was saved")
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a.test"}, {"-servers", "1.1.1.1", "a.test"}, {"-servers", "1.1.1.1,8.8.8.8"},
		{"-servers", "1.1.1.1,8.8.8.8", "-save", "x", "a.test"}, {"-servers", "1.1.1.1", "-save", "x", "-baseline", "y"},
		{"-servers", "1.1.1.1", "-baseline", "/nonexistent"}, {"-servers", "x://y,z", "a.test"},
		{"-servers", "1.1.1.1,8.8.8.8", "-types", "NOPE", "a.test"}, {"-servers", "1.1.1.1,8.8.8.8", "-parallel", "0", "a.test"},
	} {
		if code, out, errOut := exec(args...); code != 2 || out != "" || errOut == "" {
			t.Errorf("run(%q) = %d %q %q", args, code, out, errOut)
		}
	}
}

// The answer about a delegated name is in the authority section.
func TestCompareDelegations(t *testing.T) {
	old, same := serve(t, replayZone), serve(t, replayZone)
	changed := serve(t, strings.Replace(replayZone, "sub.a.test NS ns.sub.a.test", "sub.a.test NS ns9.sub.a.test", 1))
	names := []string{"sub.a.test NS", "host.sub.a.test A", "same.a.test MX"} // the last one is NODATA
	if code, out, _ := exec(append([]string{"-norecurse", "-servers", old + "," + same}, names...)...); code != 0 {
		t.Errorf("same delegation: %d\n%s", code, out)
	}
	code, out, _ := exec(append([]string{"-norecurse", "-servers", old + "," + changed}, names...)...)
	if code != 1 || !strings.Contains(out, "2 of 3 answer(s) differ") || !strings.Contains(out, "missing sub.a.test NS ns.sub.a.test") || !strings.Contains(out, "extra   sub.a.test NS ns9.sub.a.test") {
		t.Errorf("changed delegation: %d\n%s", code, out)
	}

	snap := filepath.Join(t.TempDir(), "before.json")
	if code, _, errOut := exec(append([]string{"-norecurse", "-servers", old, "-save", snap}, names...)...); code != 0 {
		t.Fatalf("save: %d %s", code, errOut)
	}
	if code, out, errOut := exec("-norecurse", "-servers", old, "-baseline", snap); code != 0 || errOut != "" {
		t.Errorf("same snapshot: %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec("-norecurse", "-servers", changed, "-baseline", snap); code != 1 || !strings.Contains(out, "2 of 3 answer(s) differ") {
		t.Errorf("changed since the snapshot: %d\n%s", code, out)
	}

	// Version 1 did not save the delegations, which are not a change. The rest is compared.
	v1 := func(www string) string {
		path := filepath.Join(t.TempDir(), "v1.json")
		if err := os.WriteFile(path, []byte(`{"version": 1, "time": "2026-01-01T00:00:00Z", "server": "x", "entries": [
			{"name": "sub.a.test", "type": "NS", "answer": {"rcode": "NOERROR"}},
			{"name": "ttl.a.test", "type": "A", "answer": {"rcode": "NOERROR", "flags": ["AA"], "records": [{"name": "ttl.a.test", "type": "A", "ttl": 300, "data": "`+www+`"}]}}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if code, out, errOut := exec("-norecurse", "-servers", old, "-baseline", v1("192.0.2.3")); code != 0 || !strings.Contains(errOut, "saved by an older version") {
		t.Errorf("version 1: %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec("-norecurse", "-servers", old, "-baseline", v1("192.0.2.9")); code != 1 || !strings.Contains(out, "1 of 2 answer(s) differ") {
		t.Errorf("version 1, changed: %d\n%s", code, out)
	}
	newer := filepath.Join(t.TempDir(), "v3.json")
	if err := os.WriteFile(newer, []byte(`{"version": 3, "entries": [{"name": "a.test", "type": "A"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := exec("-servers", old, "-baseline", newer); code != 2 || !strings.Contains(errOut, "of version 2 or older") {
		t.Errorf("version 3: %d %s", code, errOut)
	}
}
