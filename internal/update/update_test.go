package update

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/tsig"
)

func start(t *testing.T, accept bool, key *tsig.Key) answer.Server {
	t.Helper()
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "u.test", Records: "@ SOA ns.u.test h.u.test 1 2 1 9 1\n@ NS ns.u.test\nwww.u.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	a.Update = accept
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle, TSIG: key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	srv, err := answer.ParseServer(s.UDPAddr, 2*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// A wildcard answers for the random name of the test too, before and after it is
// removed, and that is not the record that was added.
func TestZoneWithWildcard(t *testing.T) {
	for name, tc := range map[string]struct{ ignore, want string }{
		"works":             {"", "accepted=PASS add=PASS visible=PASS prerequisite=PASS delete=PASS gone=PASS"},
		"keeps the record":  {"delete", "accepted=PASS add=PASS visible=PASS prerequisite=PASS delete=PASS gone=FAIL"},
		"only the wildcard": {"add", "accepted=PASS add=PASS visible=FAIL prerequisite=FAIL delete=PASS gone=PASS"},
	} {
		a, err := mockdns.NewAuthority(mockdns.Zone{Name: "u.test", Records: "@ SOA ns.u.test h.u.test 1 2 1 9 1\n@ NS ns.u.test\n*.u.test TXT other"})
		if err != nil {
			t.Fatal(err)
		}
		a.Update = true
		s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			if req.Opcode() == dnsmsg.OpcodeUpdate && len(req.Authorities) > 0 {
				adds := req.Authorities[0].Class == dnsmsg.ClassIN
				if tc.ignore == "add" && adds || tc.ignore == "delete" && !adds && len(req.Answers) == 0 {
					return &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.OpcodeUpdate<<11, Questions: req.Questions}
				}
			}
			return a.Handle(req)
		}})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := answer.ParseServer(s.UDPAddr, 2*time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := statuses(t, Test(srv, "u.test", nil, true)); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
		s.Stop()
	}
}

func TestRootZone(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Records: "@ SOA ns.test h.test 1 2 1 9 1\n@ NS ns.test"})
	if err != nil {
		t.Fatal(err)
	}
	a.Update = true
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	srv, err := answer.ParseServer(s.UDPAddr, 2*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	want := "accepted=PASS add=PASS visible=PASS prerequisite=PASS delete=PASS gone=PASS"
	if got := statuses(t, Test(srv, ".", nil, true)); got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func statuses(t *testing.T, r *report.Report) string {
	t.Helper()
	reporttest.Results(t, r.Results)
	var out []string
	for _, x := range r.Results {
		out = append(out, strings.TrimPrefix(x.ID, "update.")+"="+string(x.Status))
	}
	return strings.Join(out, " ")
}

func TestServerTest(t *testing.T) {
	key, _ := tsig.ParseKey("k.test:c2VjcmV0")
	other, _ := tsig.ParseKey("k.test:b3RoZXI=")
	for _, tc := range []struct {
		name            string
		accept          bool
		server, client  *tsig.Key
		write           bool
		want            string
		requiredFailure bool
	}{
		{"open", true, nil, nil, true, "accepted=PASS add=PASS visible=PASS prerequisite=PASS delete=PASS gone=PASS", false},
		{"probe only", true, nil, nil, false, "accepted=PASS", false},
		{"refused", false, nil, nil, true, "accepted=FAIL", true},
		{"signed", true, key, key, true, "unsigned=PASS accepted=PASS add=PASS visible=PASS prerequisite=PASS delete=PASS gone=PASS", false},
		{"wrong key", true, key, other, true, "unsigned=PASS accepted=FAIL", true},
	} {
		r := Test(start(t, tc.accept, tc.server), "u.test", tc.client, tc.write)
		if got := statuses(t, r); got != tc.want || (r.ExitCode(false) != 0) != tc.requiredFailure {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestScript(t *testing.T) {
	srv := start(t, true, nil)
	msgs, err := Script("u.test", strings.Split(`; comment
ttl 60
prereq yxrrset www.u.test A 192.0.2.1
prereq nxdomain new.u.test.
update add new.u.test A 192.0.2.7
update add new.u.test. 5 IN TXT "two words"
send
update delete new.u.test 0 IN TXT "two words"
del www.u.test A`, "\n"), 300)
	if err != nil || len(msgs) != 2 || msgs[0].Changes[0].TTL != 60 || msgs[0].Changes[1].TTL != 5 {
		t.Fatalf("%+v, %v", msgs, err)
	}
	for i, want := range []string{"NOERROR", "NOERROR"} {
		if rc, _, err := Send(srv, msgs[i], nil); rc != want || err != nil {
			t.Errorf("message %d: %s, %v", i, rc, err)
		}
	}
	// The first message again: its prerequisites no longer hold.
	if rc, _, err := Send(srv, msgs[0], nil); rc != "NXRRSET" || err != nil {
		t.Errorf("repeated: %s, %v", rc, err)
	}
	for q, want := range map[string]int{"new.u.test A": 1, "new.u.test TXT": 0, "www.u.test A": 0} {
		f := strings.Fields(q)
		if a := srv.Ask(answer.Question{Name: f[0], Type: f[1]}); a.Error != "" || len(a.Records) != want {
			t.Errorf("%s: %+v", q, a)
		}
	}
	for _, good := range []string{"prereq nxdomain www.u.test", "prereq yxdomain www.u.test 0 IN", "prereq yxrrset www.u.test IN A", "prereq yxrrset www.u.test A 192.0.2.1", "prereq nxrrset www.u.test A"} {
		if msgs, err := Script("u.test", []string{good}, 1); err != nil || len(msgs) != 1 || len(msgs[0].Requires) != 1 {
			t.Errorf("%q: %+v, %v", good, msgs, err)
		}
	}
	for _, bad := range []string{"prereq nxdomain www.u.test A", "prereq yxdomain www.u.test A", "prereq yxrrset www.u.test", "prereq nxrrset www.u.test IN",
		"prereq nxdomain", "prereq", "prereq other www.u.test", "add www A 192.0.2.1", "add x.other.test A 192.0.2.1", "zone x", "nope", "add x.u.test A 1", "prereq nxrrset www.u.test A 192.0.2.1", "delete"} {
		if _, err := Script("u.test", []string{bad}, 1); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// nsupdate keeps the blanks between quotes, sends at an empty line and allows
// the class in prerequisites.
func TestScriptIsReadAsNsupdateDoes(t *testing.T) {
	script := "\n\nprereq yxrrset www.u.test IN A\nprereq nxrrset new.u.test IN TXT\n" +
		"update\tadd new.u.test 60 TXT \"a  b\"\nadd new.u.test 60 TXT \"a b\"\nadd new.u.test 60 TXT \"c\td\"\n\n\n" +
		"; the first message is already sent\nprereq yxrrset new.u.test TXT\n" +
		"delete\tnew.u.test\t0\tIN\tTXT\t\"a  b\"\ndelete new.u.test TXT \"c\td\"\n\n"
	msgs, err := Script("u.test", strings.Split(script, "\n"), 300)
	if err != nil || len(msgs) != 2 || len(msgs[0].Requires) != 2 || len(msgs[0].Changes) != 3 || len(msgs[1].Changes) != 2 {
		t.Fatalf("%+v, %v", msgs, err)
	}
	srv := start(t, true, nil)
	for i, m := range msgs {
		if rc, _, err := Send(srv, m, nil); rc != "NOERROR" || err != nil {
			t.Fatalf("message %d: %s, %v", i, rc, err)
		}
	}
	if a := srv.Ask(answer.Question{Name: "new.u.test", Type: "TXT"}); len(a.Records) != 1 || !strings.Contains(fmt.Sprint(a.Records), `"a b"`) {
		t.Errorf("left: %+v", a)
	}
}

// In a zone file ";" starts a comment. Here it would cut the data without a word.
func TestSemicolon(t *testing.T) {
	const cut = `n.u.test 60 TXT v=DMARC1; p=reject`
	m := &Message{Zone: "u.test"}
	_, script := Script("u.test", []string{"add " + cut}, 1)
	_, prereq := Script("u.test", []string{"prereq yxrrset n.u.test TXT v=DMARC1; p=reject"}, 1)
	for name, err := range map[string]error{"add": m.Add(cut, 1), "delete": m.Delete("n.u.test TXT v=DMARC1; p=reject"),
		"require": m.Require("n.u.test TXT v=DMARC1; p=reject"), "add in a script": script, "prereq in a script": prereq,
		"after quotes": m.Add(`n.u.test TXT "a;b" ;c`, 1)} {
		if !errors.Is(err, errComment) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !m.Empty() {
		t.Errorf("something would be sent: %+v", m)
	}
	srv := start(t, true, nil)
	for _, text := range []string{`n.u.test 60 TXT "v=DMARC1; p=reject"`, `n.u.test 60 TXT a\;b`, `n.u.test 60 TXT "q\";r"`} {
		if err := m.Add(text, 1); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
	if rc, _, err := Send(srv, m, nil); rc != "NOERROR" || err != nil {
		t.Fatalf("%s, %v", rc, err)
	}
	a := srv.Ask(answer.Question{Name: "n.u.test", Type: "TXT"})
	if got := fmt.Sprint(a.Records); len(a.Records) != 3 || !strings.Contains(got, `"v=DMARC1; p=reject"`) || !strings.Contains(got, "a;b") {
		t.Errorf("stored: %s", got)
	}
	if msgs, err := Script("u.test", []string{"; add x", "  # a;b", "del n.u.test TXT"}, 1); err != nil || len(msgs) != 1 {
		t.Errorf("comments: %+v, %v", msgs, err)
	}
}

func TestCheckIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range checks {
		reporttest.Check(t, c.id, c.ref)
		if seen[c.id] || !strings.HasPrefix(c.id, "update.") {
			t.Errorf("bad check %+v", c)
		}
		seen[c.id] = true
	}
}

// A server may let a key change only some names, which an update without
// changes does not show.
func TestPolicyByName(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "u.test", Records: "@ SOA ns.u.test h.u.test 1 2 1 9 1\n@ NS ns.u.test"})
	if err != nil {
		t.Fatal(err)
	}
	a.Update, a.Updatable = true, []string{"only.u.test"}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	srv, err := answer.ParseServer(s.UDPAddr, 2*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	r := Test(srv, "u.test", nil, false)
	if got := statuses(t, r); got != "accepted=WARN" || r.ExitCode(false) != 0 || r.ExitCode(true) != 1 {
		t.Errorf("%s: %+v", got, r.Results)
	}
	if got := statuses(t, Test(srv, "u.test", nil, true)); got != "accepted=PASS add=FAIL" {
		t.Error(got)
	}
}
