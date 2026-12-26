package dnscompare

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/capture/capturetest"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

const replayZone = `@ SOA ns.a.test h.a.test 1 2 1 9 1
@ NS ns.a.test
www.a.test 300 A 192.0.2.1
www.a.test 300 A 192.0.2.2
ttl.a.test 300 A 192.0.2.3
gone.a.test 300 A 192.0.2.4
same.a.test 300 TXT hello
alias.a.test 300 CNAME www.a.test
sub.a.test NS ns.sub.a.test
ns.sub.a.test A 192.0.2.5`

func serve(t *testing.T, records string) string {
	t.Helper()
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test", Records: records})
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

// record asks the server and writes a capture of it.
func record(t *testing.T, server string) string {
	t.Helper()
	host, port, err := client.ParseServer(server, 53)
	if err != nil {
		t.Fatal(err)
	}
	c := client.Client{Server: host, Port: port, Timeout: 3 * time.Second}
	var packets []capturetest.Packet
	for _, q := range []struct {
		name string
		typ  uint16
	}{{"www.a.test", dnsmsg.TypeA}, {"ttl.a.test", dnsmsg.TypeA}, {"gone.a.test", dnsmsg.TypeA}, {"same.a.test", dnsmsg.TypeTXT},
		{"alias.a.test", dnsmsg.TypeA}, {"host.sub.a.test", dnsmsg.TypeA}, {"missing.a.test", dnsmsg.TypeA}, {"other.example", dnsmsg.TypeA}} {
		m, raw, _, err := c.ExchangeUDP(client.QuerySpec{Name: q.name, Type: q.typ, EDNS: true})
		if err != nil {
			t.Fatal(err)
		}
		query, err := dnsmsg.NewQuery(m.ID, q.name, q.typ)
		if err != nil {
			t.Fatal(err)
		}
		query.Flags &^= dnsmsg.FlagRD
		query.AddOPT(1232, false, 0, 0, nil)
		sent, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		packets = capturetest.Ask(packets, sent, raw)
	}
	path := filepath.Join(t.TempDir(), "traffic.pcap")
	if err := os.WriteFile(path, capturetest.Pcap(time.Now(), packets...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The same server shows no difference, and a changed one shows what was changed and
// nothing else.
func TestReplay(t *testing.T) {
	old := serve(t, replayZone)
	file := record(t, old)
	code, out, errOut := exec("-replay", file, "-servers", old, "-replay-qps", "500")
	if code != 0 || !strings.Contains(out, "8 answer(s) compared, all equal") {
		t.Errorf("same server: %d\n%s%s", code, out, errOut)
	}

	changed := serve(t, strings.NewReplacer("192.0.2.2", "192.0.2.22", "ttl.a.test 300", "ttl.a.test 60", "gone.a.test", "new.a.test",
		"sub.a.test NS ns.sub.a.test", "sub.a.test NS ns9.sub.a.test").Replace(replayZone))
	want := map[string]string{
		"www.a.test A":      "missing www.a.test A 192.0.2.2|extra   www.a.test A 192.0.2.22",
		"alias.a.test A":    "missing www.a.test A 192.0.2.2|extra   www.a.test A 192.0.2.22",
		"ttl.a.test A":      "ttl 60, expected 300: ttl.a.test A 192.0.2.3",
		"gone.a.test A":     "rcode NXDOMAIN, expected NOERROR|missing gone.a.test A 192.0.2.4",
		"host.sub.a.test A": "missing sub.a.test NS ns.sub.a.test|extra   sub.a.test NS ns9.sub.a.test",
	}
	// The recorded answers and those of the old server are the same reference.
	for _, servers := range []string{changed, old + "," + changed} {
		code, out, _ = exec("-replay", file, "-servers", servers, "-replay-qps", "500", "-json")
		var doc struct {
			Compared, Different int
			Replay              replayed
			Results             []result
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 1 || doc.Compared != 8 || doc.Different != len(want) || doc.Replay.Sent != 8 {
			t.Fatalf("%s: %d %v\n%s", servers, code, err, out)
		}
		for _, r := range doc.Results {
			if got := strings.Join(r.Differences, "|"); got != want[r.Question.String()] {
				t.Errorf("%s: %s: %q, want %q", servers, r.Question, got, want[r.Question.String()])
			}
		}
	}

	if code, out, _ = exec("-replay", file, "-servers", changed, "-replay-qps", "500", "-ttl-tolerance", "4m"); code != 1 || strings.Contains(out, "ttl 60") {
		t.Errorf("tolerance: %d\n%s", code, out)
	}
	if code, out, _ = exec("-replay", file, "-servers", old, "-replay-qps", "500", "-replay-max", "3"); code != 0 || !strings.Contains(out, "5 different queries were not sent (-replay-max)") {
		t.Errorf("limit: %d\n%s", code, out)
	}
}

// Ctrl-C leaves queries that were not compared, so the result is not that all is
// equal. The time limit does too, but the user chose it.
func TestReplayStoppedBefore(t *testing.T) {
	file := record(t, serve(t, replayZone))
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test", Records: replayZone})
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		signal   bool
		duration string
		code     int
	}{"Ctrl-C": {true, "20s", 1}, "-replay-duration": {false, "300ms", 0}} {
		s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			if tc.signal {
				_ = self.Signal(os.Interrupt) // the program is sending, so it handles the signal
			}
			return a.Handle(req)
		}})
		if err != nil {
			t.Fatal(err)
		}
		code, out, errOut := exec("-replay", file, "-servers", s.UDPAddr, "-replay-qps", "5", "-replay-duration", tc.duration, "-json")
		s.Stop()
		var doc struct {
			Different int
			Replay    replayed
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != tc.code || doc.Different != 0 || !doc.Replay.Interrupted || doc.Replay.Sent == 0 {
			t.Errorf("%s: %d, want %d, %v\n%s%s", name, code, tc.code, err, out, errOut)
		}
	}
}

func TestReplayUsage(t *testing.T) {
	server := serve(t, replayZone)
	file := record(t, server)
	empty := filepath.Join(t.TempDir(), "empty.pcap")
	if err := os.WriteFile(empty, capturetest.Pcap(time.Now()), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"public server":     {[]string{"-replay", file, "-servers", "192.0.2.53"}, "repeat with -yes"},
		"second is public":  {[]string{"-replay", file, "-servers", server + ",192.0.2.53"}, "repeat with -yes"},
		"no server":         {[]string{"-replay", file}, "needs a server"},
		"names":             {[]string{"-replay", file, "-servers", server, "a.test"}, "names come from the capture"},
		"types":             {[]string{"-replay", file, "-servers", server, "-types", "A"}, "-types does not go"},
		"rate":              {[]string{"-replay", file, "-servers", server, "-replay-qps", "1001"}, "between 1 and 1000"},
		"nothing to send":   {[]string{"-replay", empty, "-servers", server}, "nothing to send again"},
		"no file":           {[]string{"-replay", file + "x", "-servers", server}, "no such file"},
		"port":              {[]string{"-replay", file, "-servers", server, "-replay-ports", "x"}, "invalid port"},
		"capture's address": {[]string{"-replay", file, "-servers", server, "-replay-server", "x"}, "-replay-server"},
		"without -replay":   {[]string{"-yes", "-servers", server + "," + server, "a.test"}, "only works with -replay"},
	} {
		if code, out, errOut := exec(tc.args...); code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: %d %s%s", name, code, out, errOut)
		}
	}
}
