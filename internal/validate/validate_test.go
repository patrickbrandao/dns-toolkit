package validate

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/zonefile"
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
		{"www.badnsec.test", dnsmsg.TypeA, Secure, "signed by key"},
		{"none.badnsec.test", dnsmsg.TypeA, Bogus, "NSEC/NSEC3 records do not prove it"},
		{"www.badnsec.test", dnsmsg.TypeMX, Bogus, "NSEC/NSEC3 records do not prove it"},
		{"badnsec.test", dnsmsg.TypeTXT, Bogus, "NSEC/NSEC3 records do not prove it"},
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

// The same zone is good without the defect, and the signatures are good with it.
func TestWrongProof(t *testing.T) {
	key := dnssec.NewSigner("k", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	zone := mockdns.Zone{Name: "x.test", Signer: key, Records: `@ SOA ns.x.test h.x.test 1 2 1 9 60
		@ NS ns.x.test
		ns.x.test A 192.0.2.1
		sub.x.test NS ns.sub.x.test
		ns.sub.x.test A 192.0.2.2
		www.x.test A 192.0.2.80
		*.wild.x.test TXT any`}
	for _, wrong := range []bool{false, true} {
		zone.WrongProof = wrong
		a, err := mockdns.NewAuthority(zone)
		if err != nil {
			t.Fatal(err)
		}
		anchors, err := ParseAnchors(dsText(key.Key, 2, true))
		if err != nil {
			t.Fatal(err)
		}
		v := &Validator{Anchors: anchors, Ask: func(_, name string, typ uint16) (*dnsmsg.Message, error) {
			m, _, err := a.Exchange(client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
			return m, err
		}}
		if got := v.Validate("www.x.test", dnsmsg.TypeA); got.Status != Secure {
			t.Errorf("wrong=%v, positive answer: %s, %s", wrong, got.Status, got.Reason)
		}
		for _, q := range []answer.Question{{Name: "none.x.test", Type: "A"}, {Name: "a.none.x.test", Type: "A"}, {Name: "zzz.x.test", Type: "A"},
			{Name: "www.x.test", Type: "MX"}, {Name: "x.test", Type: "TXT"}, {Name: "sub.x.test", Type: "DS"}, {Name: "a.wild.x.test", Type: "TXT"}, {Name: "a.wild.x.test", Type: "A"}} {
			typ, _ := dnsmsg.TypeByName(q.Type)
			got, want := v.Validate(q.Name, typ), Secure
			if wrong {
				want = Bogus
			}
			if got.Status != want || wrong && !strings.Contains(got.Reason, "prove") {
				t.Errorf("wrong=%v, %s %s: %s, %s", wrong, q.Name, q.Type, got.Status, got.Reason)
			}
			// What is wrong must be the proof, not the signature of the records.
			m, _, err := a.Exchange(client.QuerySpec{Name: q.Name, Type: typ, EDNS: true, DO: true})
			if err != nil {
				t.Fatal(err)
			}
			sets, err := dnssec.Sets(m, m.Authorities)
			if err != nil || len(sets) == 0 {
				t.Fatalf("%s: %v, %v", q.Name, sets, err)
			}
			for _, set := range sets {
				if _, err := v.verifyWith(set, "x.test", []dnssec.Key{key.Key}); err != nil {
					t.Errorf("%s: %s: %v", q.Name, set, err)
				}
			}
		}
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
	r, out := runChecked(t, Config{Validator: lab(t), Expires: 365 * 24 * time.Hour, Questions: []answer.Question{
		{Name: "www.good.test", Type: "A"}, {Name: "www.forged.test", Type: "A"}, {Name: "www.plain.test", Type: "A"}}})
	if len(out) != 3 || r.ExitCode(false) != 0 || r.ExitCode(true) != 1 || r.Inconclusive != "" {
		t.Errorf("%+v", r.Summary)
	}
	if e := r.Find("answer.expires"); e == nil || e.Status != report.StatusWarn {
		t.Errorf("expires: %+v", e)
	}
	v := &Validator{Anchors: []Anchor{RootAnchor()}, Ask: func(string, string, uint16) (*dnsmsg.Message, error) { return nil, os.ErrDeadlineExceeded }}
	if r, _ := runChecked(t, Config{Validator: v, Questions: []answer.Question{{Name: "x.test", Type: "A"}}}); r.Inconclusive == "" {
		t.Error("no answer at all must be inconclusive")
	}
	seen := map[string]bool{}
	for _, c := range checks {
		reporttest.Check(t, c.ID, c.Ref)
		if seen[c.ID] {
			t.Errorf("bad check %+v", c)
		}
		seen[c.ID] = true
	}
}

// signedByBIND answers from a zone of ../dnssec/testdata, whose keys are the
// anchor. Everything but the keys is denied, with all the NSEC or NSEC3 and rcode.
func signedByBIND(t *testing.T, file string, rcode int) *Validator {
	t.Helper()
	f, err := os.Open("../dnssec/testdata/" + file + ".zone")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	records, errs := zonefile.Parse(f, file, "example.test", false)
	if len(errs) > 0 {
		t.Fatal(errs[0])
	}
	var keys, denial []dnsmsg.RR
	anchor := Anchor{Zone: "example.test"}
	for _, r := range records {
		typ := r.Type
		if typ == dnsmsg.TypeRRSIG {
			sig, err := dnssec.ParseSig(r.Data)
			if err != nil {
				t.Fatal(err)
			}
			typ = sig.Covered
		}
		switch typ {
		case dnsmsg.TypeDNSKEY:
			keys = append(keys, r.RR)
			if r.Type == dnsmsg.TypeDNSKEY {
				k, err := dnssec.ParseKey(r.Data)
				if err != nil {
					t.Fatal(err)
				}
				anchor.Keys = append(anchor.Keys, k)
			}
		case dnsmsg.TypeNSEC, dnsmsg.TypeNSEC3:
			denial = append(denial, r.RR)
		}
	}
	return &Validator{Anchors: []Anchor{anchor}, Ask: func(_, _ string, typ uint16) (*dnsmsg.Message, error) {
		m := &dnsmsg.Message{}
		if typ == dnsmsg.TypeDNSKEY {
			m.Answers = keys
			return m, nil
		}
		m.Authorities = denial
		m.SetRcode(rcode)
		return m, nil
	}}
}

// With opt-out, the proof about a DS does not say whether the name exists, so
// both answers are possible (RFC 5155 section 6).
func TestOptOutDS(t *testing.T) {
	for _, rcode := range []int{dnsmsg.RcodeNoError, dnsmsg.RcodeNXDomain} {
		if a := signedByBIND(t, "ed25519", rcode).Validate("missing.example.test", dnsmsg.TypeDS); a.Status != Insecure {
			t.Errorf("opt-out, %s: %s, %s", dnsmsg.RcodeName(rcode), a.Status, a.Reason)
		}
	}
	// Without opt-out the proof is complete, and must agree with the answer.
	if a := signedByBIND(t, "rsasha512", dnsmsg.RcodeNXDomain).Validate("missing.example.test", dnsmsg.TypeDS); a.Status != Secure {
		t.Errorf("no opt-out: %s, %s", a.Status, a.Reason)
	}
	if a := signedByBIND(t, "rsasha512", dnsmsg.RcodeNXDomain).Validate("www.example.test", dnsmsg.TypeMX); a.Status != Bogus {
		t.Errorf("NXDOMAIN for a name that exists: %s, %s", a.Status, a.Reason)
	}
}

// A hostile zone may repeat keys and signatures to keep us busy (CVE-2023-50387).
func TestTooManySignatures(t *testing.T) {
	now := time.Now()
	signer := dnssec.NewSigner("zone", now.Add(-time.Hour), now.Add(time.Hour))
	set := &dnssec.RRset{Name: "x.test", Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN, TTL: 60, Data: [][]byte{{192, 0, 2, 1}}}
	rr, err := signer.Sign(set, "x.test")
	if err != nil {
		t.Fatal(err)
	}
	good, err := dnssec.ParseSig(rr.Data)
	if err != nil {
		t.Fatal(err)
	}
	rr.Data[len(rr.Data)-1] ^= 1
	forged, err := dnssec.ParseSig(rr.Data)
	if err != nil {
		t.Fatal(err)
	}
	if good.Expiration == 0 || forged.Tag != good.Tag {
		t.Fatal("unexpected signature")
	}
	var keys []dnssec.Key
	for i := 0; i < 100; i++ {
		keys = append(keys, signer.Key)
		set.Sigs = append(set.Sigs, forged)
	}
	v := &Validator{}
	if _, err := v.verifyWith(set, "x.test", keys); !errors.Is(err, dnssec.ErrTooMany) {
		t.Errorf("err = %v", err)
	}
	// A few bad signatures do not hide a good one.
	rr.Data[len(rr.Data)-1] ^= 1
	if good, err = dnssec.ParseSig(rr.Data); err != nil {
		t.Fatal(err)
	}
	set.Sigs = append(set.Sigs[:3:3], good)
	if _, err := v.verifyWith(set, "x.test", keys[:2]); err != nil {
		t.Error(err)
	}
}

// below answers for test, which is signed, and for x.test below it.
func below(t *testing.T, parent, child *dnssec.Signer, records string) *Validator {
	t.Helper()
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: "test", Signer: parent, Records: "@ SOA ns.test h.test 1 2 1 9 1\n@ NS ns.test\nx.test NS ns.x.test\n" + records},
		mockdns.Zone{Name: "x.test", Signer: child, Records: "@ SOA ns.x.test h.x.test 1 2 1 9 1\n@ NS ns.x.test\nwww.x.test A 192.0.2.1\n*.wild.x.test TXT text\n"})
	if err != nil {
		t.Fatal(err)
	}
	return &Validator{Anchors: []Anchor{{Zone: "test", Keys: []dnssec.Key{parent.Key}}}, Ask: func(_, name string, typ uint16) (*dnsmsg.Message, error) {
		m, _, err := a.Exchange(client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
		return m, err
	}}
}

func dsText(key dnssec.Key, digest uint8, good bool) string {
	d, _ := dnsmsg.DSDigest("x.test", key.Raw, digest)
	if !good {
		d[0]++
	}
	return fmt.Sprintf("x.test DS %d %d %d %X\n", key.Tag, key.Algorithm, digest, d)
}

func signers() (parent, child *dnssec.Signer) {
	now := time.Now()
	return dnssec.NewSigner("p", now.Add(-time.Hour), now.Add(9*time.Hour)), dnssec.NewSigner("c", now.Add(-time.Hour), now.Add(8*time.Hour))
}

func TestSHA1DoesNotReplaceSHA256(t *testing.T) {
	p, c := signers()
	for name, tc := range map[string]struct {
		ds   string
		want Status
	}{
		"SHA-256":                 {dsText(c.Key, 2, true), Secure},
		"SHA-1 alone":             {dsText(c.Key, 1, true), Secure},
		"both":                    {dsText(c.Key, 1, true) + dsText(c.Key, 2, true), Secure},
		"SHA-1 and a bad SHA-256": {dsText(c.Key, 1, true) + dsText(c.Key, 2, false), Bogus},
		"SHA-1 and a bad SHA-384": {dsText(c.Key, 1, true) + dsText(c.Key, 4, false), Bogus},
	} {
		if a := below(t, p, c, tc.ds).Validate("www.x.test", dnsmsg.TypeA); a.Status != tc.want {
			t.Errorf("%s: %s, %s", name, a.Status, a.Reason)
		}
	}
	sha1, _ := dnsmsg.DSDigest("x.test", c.Key.Raw, 1)
	bad, _ := dnsmsg.DSDigest("y.test", c.Key.Raw, 2)
	head := []byte{byte(c.Key.Tag >> 8), byte(c.Key.Tag), 15}
	a := Anchor{Zone: "x.test", DS: [][]byte{append(append(head[:3:3], 1), sha1...), append(append(head[:3:3], 2), bad...)}}
	if a.Matches(c.Key) {
		t.Error("the anchor accepts SHA-1 beside a SHA-256 that does not match")
	}
	a.DS = a.DS[:1]
	if !a.Matches(c.Key) {
		t.Error("the anchor with SHA-1 alone does not match")
	}
}

// asEd448 makes the records of a zone signed with Ed25519 look like Ed448.
func asEd448(ask Source, zone string) Source {
	return func(z, name string, typ uint16) (*dnsmsg.Message, error) {
		m, err := ask(z, name, typ)
		if err != nil {
			return m, err
		}
		plain := &dnsmsg.Message{Flags: m.Flags, Questions: m.Questions}
		change := func(rrs []dnsmsg.RR) (out []dnsmsg.RR) {
			for _, rr := range rrs {
				if rr.Data, err = m.Expand(rr); err != nil {
					panic(err)
				}
				switch rr.Type {
				case dnsmsg.TypeDNSKEY:
					rr.Data[3] = 16
				case dnsmsg.TypeRRSIG:
					if s, _ := dnssec.ParseSig(rr.Data); s.Signer == zone {
						rr.Data[2] = 16
						rr.Data[17]++ // the algorithm is part of the tag
					}
				}
				out = append(out, rr)
			}
			return out
		}
		plain.Answers, plain.Authorities = change(m.Answers), change(m.Authorities)
		return plain, nil
	}
}

// What cannot be verified is neither bogus nor proved to be unsigned.
func TestUnsupportedAlgorithm(t *testing.T) {
	p, c := signers()
	a := below(t, p, c, "x.test DS 1 16 2 "+strings.Repeat("00", 32)).Validate("www.x.test", dnsmsg.TypeA)
	if a.Status != Indeterminate || !strings.Contains(a.Reason, "not supported here") || len(a.Hops[0].Records) != 1 {
		t.Errorf("DS: %s, %s", a.Status, a.Reason)
	}
	raw := append([]byte(nil), c.Key.Raw...)
	raw[3] = 16
	key, _ := dnssec.ParseKey(raw)
	v := below(t, p, c, "")
	v.Anchors, v.Ask = []Anchor{{Zone: "x.test", Keys: []dnssec.Key{key}}}, asEd448(v.Ask, "x.test")
	for name, typ := range map[string]uint16{"www.x.test": dnsmsg.TypeA, "none.x.test": dnsmsg.TypeA} {
		if a := v.Validate(name, typ); a.Status != Indeterminate || !strings.Contains(a.Reason, "ED448") {
			t.Errorf("%s: %s, %s", name, a.Status, a.Reason)
		}
	}
	// The keys are proved in another way, but not the records.
	z := &Zone{Name: "x.test", Status: Secure, Keys: []dnssec.Key{key}}
	for _, name := range []string{"www.x.test", "none.x.test"} {
		if h := v.hop(z, name, dnsmsg.TypeA); h.Status != Indeterminate {
			t.Errorf("%s: %s, %s", name, h.Status, h.Reason)
		}
	}
	r, _ := runChecked(t, Config{Validator: v, Questions: []answer.Question{{Name: "www.x.test", Type: "A"}}, Dane: []Dane{{Host: "www.x.test", Port: 443}}})
	if res := r.Find("dane.tlsa"); r.Inconclusive == "" || res.Status != report.StatusSkip || !strings.Contains(res.Detail, "not known") {
		t.Errorf("%q, %+v", r.Inconclusive, res)
	}
}

// Nobody can tell whether a digest that is not supported here is good.
func TestAnchorWithUnsupportedDigest(t *testing.T) {
	p, c := signers()
	ds := func(digest uint8) []byte {
		sum, known := dnsmsg.DSDigest("test", p.Key.Raw, digest)
		if !known {
			sum = make([]byte, 32)
		}
		return append([]byte{byte(p.Key.Tag >> 8), byte(p.Key.Tag), p.Key.Algorithm, digest}, sum...)
	}
	wrong := ds(2)
	wrong[4]++
	for name, tc := range map[string]struct {
		ds   [][]byte
		want Status
	}{
		"supported":             {[][]byte{ds(2)}, Secure},
		"unsupported":           {[][]byte{ds(6)}, Indeterminate},
		"both":                  {[][]byte{ds(6), ds(2)}, Secure},
		"unsupported and wrong": {[][]byte{ds(6), wrong}, Bogus},
	} {
		v := below(t, p, c, dsText(c.Key, 2, true))
		v.Anchors = []Anchor{{Zone: "test", DS: tc.ds}}
		if a := v.Validate("www.x.test", dnsmsg.TypeA); a.Status != tc.want {
			t.Errorf("%s: %s, %s", name, a.Status, a.Reason)
		}
	}
}

// The proof that there is nothing closer than a wildcard also ends.
func TestWildcardProofExpires(t *testing.T) {
	p, c := signers()
	soon := dnssec.NewSigner("c", c.From, time.Now().Add(time.Hour))
	v, short := below(t, p, c, dsText(c.Key, 2, true)), below(t, p, soon, dsText(c.Key, 2, true))
	ask := v.Ask
	v.Ask = func(zone, name string, typ uint16) (*dnsmsg.Message, error) {
		m, err := ask(zone, name, typ)
		if err != nil || typ != dnsmsg.TypeTXT {
			return m, err
		}
		other, err := short.Ask(zone, name, typ)
		if err != nil {
			return nil, err
		}
		both := &dnsmsg.Message{Flags: m.Flags, Questions: m.Questions}
		for _, rr := range m.Answers {
			rr.Data, _ = m.Expand(rr)
			both.Answers = append(both.Answers, rr)
		}
		for _, rr := range other.Authorities {
			rr.Data, _ = other.Expand(rr)
			both.Authorities = append(both.Authorities, rr)
		}
		return both, nil
	}
	a := v.Validate("a.wild.x.test", dnsmsg.TypeTXT)
	if a.Status != Secure || a.Hops[0].Wildcard == "" || a.Expires.Unix() != soon.To.Unix() {
		t.Errorf("%s, %s, until %s; want %s", a.Status, a.Reason, a.Expires, soon.To)
	}
}

func TestAnchorComments(t *testing.T) {
	a, err := ParseAnchors("trust-anchors { /* a { comment */ . initial-key 257 3 15 \"l02Woi0iS8Aa25FQkUd9\n  RMzZHJpBoRQwAQEX1Sx//A4=\"; // one\n # another };\n};")
	if err != nil || len(a) != 1 || len(a[0].Keys) != 1 || len(a[0].Keys[0].Public) != 32 {
		t.Errorf("%+v, %v", a, err)
	}
}

// runChecked is Run, and checks the level of every result.
func runChecked(t *testing.T, cfg Config) (*report.Report, []Outcome) {
	t.Helper()
	r, out := Run(cfg)
	reporttest.Results(t, r.Results)
	return r, out
}

// One signature may cover thousands of NSEC3, each with its own costly hashes
// (CVE-2023-50868).
func TestTooManyDenials(t *testing.T) {
	now := time.Now()
	signer := dnssec.NewSigner("zone", now.Add(-time.Hour), now.Add(time.Hour))
	v := &Validator{}
	z := &Zone{Name: "x.test", Status: Secure, Keys: []dnssec.Key{signer.Key}}
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxDenials, true}, {maxDenials + 1, false}} {
		set := &dnssec.RRset{Name: strings.Repeat("0", 32) + ".x.test", Type: dnsmsg.TypeNSEC3, Class: dnsmsg.ClassIN, TTL: 60}
		m := &dnsmsg.Message{}
		for i := 0; i < tc.n; i++ {
			// SHA-1, no flags, no iterations, no salt, and another next hash each time.
			data := append([]byte{1, 0, 0, 0, 0, 20}, make([]byte, 20)...)
			data[len(data)-1] = byte(i)
			set.Data = append(set.Data, data)
			m.Authorities = append(m.Authorities, dnsmsg.RR{Name: set.Name, Type: set.Type, Class: set.Class, TTL: set.TTL, Data: data})
		}
		sig, err := signer.Sign(set, "x.test")
		if err != nil {
			t.Fatal(err)
		}
		m.Authorities = append(m.Authorities, sig)
		ds, _, err := v.denials(m, z)
		if (err == nil) != tc.want || tc.want && len(ds) != tc.n {
			t.Errorf("%d records: %d read, %v", tc.n, len(ds), err)
		}
	}
}

// TestRootRevocation rehearses 11 January 2027, when the root of the Internet revokes the
// key 20326 and goes on with 38696.
func TestRootRevocation(t *testing.T) {
	ask := Authoritative(&iterate.Walker{Exchange: mockdns.Exchange(mockdns.LabRollover()),
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}})
	for _, tc := range []struct {
		name, anchor string
		good, forged Status
	}{
		{"both, as built in", mockdns.LabAnchor() + "\n" + mockdns.LabNewAnchor(), Secure, Bogus},
		{"only the new", mockdns.LabNewAnchor(), Secure, Bogus},
		{"only the old", mockdns.LabAnchor(), Bogus, Bogus},
	} {
		anchors, err := ParseAnchors(tc.anchor)
		if err != nil {
			t.Fatal(err)
		}
		v := &Validator{Anchors: anchors, Ask: ask}
		if a := v.Validate("www.good.test", dnsmsg.TypeA); a.Status != tc.good {
			t.Errorf("%s: %s, %s", tc.name, a.Status, a.Reason)
		}
		if a := v.Validate("www.forged.test", dnsmsg.TypeA); a.Status != tc.forged {
			t.Errorf("%s: forged: %s, %s", tc.name, a.Status, a.Reason)
		}
	}
}
