package validate

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

func lab(t *testing.T) *Validator {
	t.Helper()
	anchors, err := ParseAnchors(mockdns.LabAnchor())
	if err != nil {
		t.Fatal(err)
	}
	return &Validator{Anchors: anchors, Ask: Authoritative(&iterate.Walker{Exchange: mockdns.LabExchange(),
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}})}
}

func TestLab(t *testing.T) {
	v := lab(t)
	for _, tc := range []struct {
		name   string
		typ    uint16
		status Status
		reason string
	}{
		{"www.good.test", dnsmsg.TypeA, Secure, "signed by key ED25519"},
		{"good.test", dnsmsg.TypeDNSKEY, Secure, "signed by key"},
		{"good.test", dnsmsg.TypeDS, Secure, "signed by key"},
		{".", dnsmsg.TypeSOA, Secure, "signed by key"},
		{"none.good.test", dnsmsg.TypeA, Secure, "does not exist"},
		{"a.b.none.good.test", dnsmsg.TypeA, Secure, "does not exist"},
		{"www.good.test", dnsmsg.TypeMX, Secure, "no such records"},
		{"x.wild.good.test", dnsmsg.TypeTXT, Secure, "from the wildcard *.wild.good.test"},
		{"x.wild.good.test", dnsmsg.TypeA, Secure, "no such records"},
		{"alias.good.test", dnsmsg.TypeA, Insecure, "there is no DS"},
		{"none.test", dnsmsg.TypeA, Secure, "does not exist"},
		{"www.plain.test", dnsmsg.TypeA, Insecure, "there is no DS"},
		{"plain.test", dnsmsg.TypeDS, Secure, "no such records"},
		{"none.plain.test", dnsmsg.TypeA, Insecure, "there is no DS"},
		{"www.badds.test", dnsmsg.TypeA, Bogus, "no key of the zone matches the DS"},
		{"www.expired.test", dnsmsg.TypeA, Bogus, "expired"},
		{"www.forged.test", dnsmsg.TypeA, Bogus, "does not match the data"},
		{"ns1.forged.test", dnsmsg.TypeA, Secure, "signed by key"},
		{"www.loop.test", dnsmsg.TypeA, Indeterminate, "no answer"},
	} {
		a := v.Validate(tc.name, tc.typ)
		if a.Status != tc.status || !strings.Contains(a.Reason, tc.reason) {
			t.Errorf("%s %s: %s, %s; want %s, %s", tc.name, dnsmsg.TypeName(tc.typ), a.Status, a.Reason, tc.status, tc.reason)
		}
	}
	if a := v.Validate("alias.good.test", dnsmsg.TypeA); len(a.Hops) != 3 || a.Hops[0].Status != Secure {
		t.Errorf("alias: %+v", a.Hops)
	}
}

// An attacker without the keys must not be able to turn a signed answer into
// an insecure one.
func TestStripping(t *testing.T) {
	for name, strip := range map[string]func(zone, name string, typ uint16, m *dnsmsg.Message){
		"no signatures": func(_, name string, typ uint16, m *dnsmsg.Message) {
			if typ == dnsmsg.TypeA {
				m.Answers = without(m.Answers, dnsmsg.TypeRRSIG)
			}
		},
		"no DS": func(_, _ string, typ uint16, m *dnsmsg.Message) {
			if typ == dnsmsg.TypeDS {
				m.Answers = nil
			}
		},
		"no DS and no proof": func(_, name string, typ uint16, m *dnsmsg.Message) {
			if typ == dnsmsg.TypeDS && name == "good.test" {
				m.Answers, m.Authorities = nil, nil
			}
		},
		"NXDOMAIN": func(_, _ string, typ uint16, m *dnsmsg.Message) {
			if typ == dnsmsg.TypeA {
				m.Answers = nil
				m.SetRcode(dnsmsg.RcodeNXDomain)
			}
		},
		"no DNSKEY": func(zone, _ string, typ uint16, m *dnsmsg.Message) {
			if typ == dnsmsg.TypeDNSKEY && zone == "good.test" {
				m.Answers = nil
			}
		},
	} {
		v := lab(t)
		ask := v.Ask
		v.Ask = func(zone, name string, typ uint16) (*dnsmsg.Message, error) {
			m, err := ask(zone, name, typ)
			if err == nil {
				strip(zone, name, typ, m)
			}
			return m, err
		}
		if a := v.Validate("www.good.test", dnsmsg.TypeA); a.Status != Bogus {
			t.Errorf("%s: %s, %s", name, a.Status, a.Reason)
		}
	}
}

func without(rrs []dnsmsg.RR, typ uint16) []dnsmsg.RR {
	var out []dnsmsg.RR
	for _, rr := range rrs {
		if rr.Type != typ {
			out = append(out, rr)
		}
	}
	return out
}

func TestAnchors(t *testing.T) {
	if got := RootAnchor().Tags(); len(got) != 2 || got[0] != 20326 || got[1] != 38696 {
		t.Errorf("root anchor: %v", got)
	}
	bind := `trust-anchors {
		# comment
		. initial-key 257 3 15 "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="; // comment
		example.test static-ds 1 15 2 "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D";
	};`
	a, err := ParseAnchors(bind)
	if err != nil || len(a) != 2 || len(a[0].Keys) != 1 || a[1].Zone != "example.test" || len(a[1].DS) != 1 {
		t.Errorf("BIND: %+v, %v", a, err)
	}
	xml := `<?xml version="1.0"?><TrustAnchor id="x"><Zone>.</Zone>
		<KeyDigest id="old" validFrom="2010-07-15T00:00:00+00:00" validUntil="2019-01-11T00:00:00+00:00"><KeyTag>19036</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>49AA</Digest></KeyDigest>
		<KeyDigest id="new" validFrom="2017-02-02T00:00:00+00:00"><KeyTag>20326</KeyTag><Algorithm>8</Algorithm><DigestType>2</DigestType><Digest>E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D</Digest></KeyDigest></TrustAnchor>`
	if a, err = ParseAnchors(xml); err != nil || len(a) != 1 || len(a[0].DS) != 1 || a[0].Tags()[0] != 20326 {
		t.Errorf("XML: %+v, %v", a, err)
	}
	for _, bad := range []string{"", ". A 1.2.3.4", "trust-anchors { . nope 1 2 3 x; };", "<TrustAnchor>"} {
		if _, err := ParseAnchors(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	v := &Validator{Anchors: []Anchor{{Zone: "example.test"}}, Ask: lab(t).Ask}
	if a := v.Validate("www.other.test", dnsmsg.TypeA); a.Status != Indeterminate {
		t.Errorf("without anchor: %+v", a)
	}
}

func TestReport(t *testing.T) {
	r, out := Run(Config{Validator: lab(t), Expires: 365 * 24 * time.Hour, Questions: []answer.Question{
		{Name: "www.good.test", Type: "A"}, {Name: "www.forged.test", Type: "A"}, {Name: "www.plain.test", Type: "A"}}})
	if len(out) != 3 || r.ExitCode(false) != 0 || r.ExitCode(true) != 1 || r.Inconclusive != "" {
		t.Errorf("%+v", r.Summary)
	}
	if e := r.Find("answer.expires"); e == nil || e.Status != report.StatusWarn {
		t.Errorf("expires: %+v", e)
	}
	v := &Validator{Anchors: []Anchor{RootAnchor()}, Ask: func(string, string, uint16) (*dnsmsg.Message, error) { return nil, os.ErrDeadlineExceeded }}
	if r, _ := Run(Config{Validator: v, Questions: []answer.Question{{Name: "x.test", Type: "A"}}}); r.Inconclusive == "" {
		t.Error("no answer at all must be inconclusive")
	}
	seen := map[string]bool{}
	for _, c := range checks {
		if seen[c.ID] || c.RFC == "" {
			t.Errorf("bad check %+v", c)
		}
		seen[c.ID] = true
	}
}
