package zonecheck

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/zonefile"
)

const good = `$TTL 3600
@ SOA ns1 hostmaster 1 7200 3600 1209600 3600
@ NS ns1
@ NS ns2
@ MX 10 mail
@ TXT "v=spf1 -all"
ns1 A 192.0.2.1
ns2 A 192.0.2.2
mail AAAA 2001:db8::1
www CNAME mail
_sip._tcp SRV 0 0 5060 mail
sub NS ns.sub
ns.sub A 192.0.2.3
`

func check1(t *testing.T, text string) *report.Report {
	records, errs := zonefile.Parse(strings.NewReader(text), "zone", "x.test", false)
	return runChecked(t, Config{Zone: "x.test", Records: records, Errors: errs})
}

func bad(r *report.Report) string {
	var out []string
	for _, x := range r.Results {
		if x.Status == report.StatusFail || x.Status == report.StatusWarn {
			out = append(out, x.ID+"="+string(x.Status))
		}
	}
	return strings.Join(out, " ")
}

func TestData(t *testing.T) {
	for name, tc := range map[string]struct{ add, remove, want string }{
		"good":                   {"", "", ""},
		"syntax":                 {"broken A 1.2.3", "", "zone.syntax=FAIL"},
		"two SOA":                {"@ SOA ns2 hostmaster 1 7200 3600 1209600 3600", "", "zone.soa=FAIL"},
		"SOA below":              {"mail SOA ns2 hostmaster 1 7200 3600 1209600 3600", "", "zone.soa=FAIL"},
		"one NS":                 {"", "@ NS ns2\n", "zone.ns-count=WARN"},
		"outside":                {"www.other.test. A 192.0.2.9", "", "zone.outside=WARN"},
		"alias and data":         {"www A 192.0.2.9", "", "data.cname=FAIL"},
		"two aliases":            {"www CNAME ns1", "", "data.cname=FAIL"},
		"NS without address":     {"", "ns2 A 192.0.2.2\n", "data.ns-target=FAIL"},
		"NS alias":               {"@ NS www", "", "data.ns-target=FAIL"},
		"no glue":                {"", "ns.sub A 192.0.2.3\n", "data.glue=FAIL"},
		"MX alias":               {"@ MX 20 www", "", "data.targets=WARN"},
		"MX missing":             {"@ MX 20 nowhere", "", "data.targets=WARN"},
		"MX by wildcard":         {"@ MX 20 a.wild\n*.wild A 192.0.2.4", "", ""},
		"MX below a name":        {"@ MX 20 a.mail\n* A 192.0.2.4", "", "data.targets=WARN"},
		"NS below a name":        {"@ NS a.mail\n* A 192.0.2.4", "", "data.ns-target=FAIL"},
		"MX to an empty name":    {"@ MX 20 b\na.b A 192.0.2.5\n* A 192.0.2.4", "", "data.targets=WARN"},
		"null MX":                {"mail MX 0 .", "", ""},
		"below a delegation":     {"txt.sub TXT hidden", "", "data.occluded=WARN"},
		"below a DNAME":          {"d DNAME other.test.\na.d A 192.0.2.4", "", "data.occluded=WARN"},
		"repeated":               {"NS1 A 192.0.2.1", "", "data.duplicates=WARN"},
		"TTLs":                   {"ns1 60 A 192.0.2.7", "", "data.ttl-equal=WARN"},
		"long TTL":               {"long 30d A 192.0.2.7", "", "data.ttl-range=WARN"},
		"host name":              {"my_host A 192.0.2.7", "", "data.hostnames=WARN"},
		"wildcard in the middle": {"a.*.b TXT x", "", "data.wildcards=WARN"},
		"two SPF":                {`@ TXT "v=spf1 ~all"`, "", "data.mail=WARN record.txt=FAIL"},
		"alias to nowhere":       {"old CNAME gone", "", "data.aliases=WARN"},
		"alias by a wildcard":    {"old CNAME a.wild\n*.wild A 192.0.2.4", "", ""},
		"alias of an alias":      {"old CNAME www", "", ""},
		"alias in circles":       {"a CNAME b\nb CNAME c\nc CNAME b", "", "data.aliases=FAIL"},
		"alias of itself":        {"a CNAME a", "", "record.cname=FAIL"},
		"final dot in a name":    {"www.x.test A 192.0.2.9", "", "data.final-dot=WARN"},
		"final dot in a target":  {"a CNAME www.x.test", "", "data.aliases=WARN data.final-dot=WARN"},
		"DS without NS":          {"a DS 1 13 2 " + strings.Repeat("ab", 32), "", "data.place=FAIL"},
		"DNSKEY below":           {"a DNSKEY 257 3 13 AAAA", "", "data.place=FAIL"},
		"CSYNC below":            {"a CSYNC 1 1 NS", "", "data.place=FAIL"},
		"ZONEMD below":           {"a ZONEMD 1 1 1 " + strings.Repeat("ab", 48), "", "data.place=FAIL"},
		"CDS below":              {"a CDS 0 0 0 00", "", "data.place=FAIL"},
		"CDS of another zone":    {"_dsboot.a.test._signal.ns1 CDS 1 13 2 " + strings.Repeat("ab", 32), "", ""},
		"CDS without keys":       {"@ CDS 0 0 0 00", "", "record.cds=WARN"},
		"CDS of no key":          {"@ CDS 1 13 2 " + strings.Repeat("ab", 32), "", "record.cds=FAIL"},
		"obsolete type":          {`a WKS 192.0.2.1 6 25`, "", "data.types=WARN"},
		"type of messages":       {`a TYPE250 \# 0`, "", "data.types=FAIL"},
		"hint of another":        {"mail HTTPS 1 . ipv6hint=2001:db8::9", "", "record.https=WARN"},
		"hint of the target":     {"@ HTTPS 1 mail ipv6hint=2001:db8::1", "", ""},
		"HTTPS to nowhere":       {"@ HTTPS 1 gone", "", "data.targets=WARN"},
		"HTTPS to an alias":      {"@ HTTPS 1 www", "", ""},
		"RP without text":        {"@ RP john gone", "", "data.targets=WARN"},
		"RP with text":           {"@ RP john who\nwho TXT x", "", ""},
		"LP to nowhere":          {"a LP 10 gone", "", "data.targets=WARN"},
		"LP":                     {"a LP 10 net\nnet L32 10 192.0.2.0", "", ""},
		"record that BIND bars":  {"a SSHFP 4 2 abcd", "", "record.sshfp=FAIL"},
		"all kinds of record":    {"a APL 1:192.0.2.0/24\nb IPSECKEY 10 0 0 .\nc AMTRELAY 0 0 0 .\nd HINFO x y\ne EUI48 00-11-22-33-44-55", "", ""},
	} {
		text := good + tc.add + "\n"
		if tc.remove != "" {
			if !strings.Contains(text, tc.remove) {
				t.Fatalf("%s: nothing to remove", name)
			}
			text = strings.Replace(text, tc.remove, "", 1)
		}
		r := check1(t, text)
		if got := bad(r); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		// The content of a record only fails the zone when BIND would refuse to load it.
		optional := tc.want != "record.sshfp=FAIL" && tc.want != "record.cds=FAIL" && (strings.HasPrefix(tc.want, "record.") || strings.HasSuffix(tc.want, " record.txt=FAIL") || slices.Contains([]string{"data.aliases=FAIL", "data.place=FAIL", "data.types=FAIL"}, tc.want))
		if (r.ExitCode(false) == 1) != (strings.Contains(tc.want, "FAIL") && !optional) {
			t.Errorf("%s: exit code %d", name, r.ExitCode(false))
		}
	}
	if r := check1(t, ""); r.ExitCode(false) != 1 {
		t.Error("an empty zone was accepted")
	}
}

// The worst comes first, each problem has its own reference, and what was not judged is said.
func TestContents(t *testing.T) {
	r := check1(t, good+"a A 0.0.0.0\nb A 10.0.0.1\nc HINFO x y\nd TYPE65280 \\# 1 00\nssh SSHFP 1 1 "+strings.Repeat("ab", 20)+"\nssh2 SSHFP 9 2 "+strings.Repeat("ab", 32))
	for id, want := range map[string][]string{
		"record.a":     {"WARN", "a.x.test.: 0.0.0.0 is not", "; b.x.test.: 10.0.0.1 is private", "(RFC 1918 §5)"},
		"record.sshfp": {"FAIL", "ssh2.x.test.: the algorithm 9", "; ssh.x.test.: the key RSA"},
		"record.mx":    {"PASS", "1", ""},
		"data.types":   {"PASS", "only the format was checked of HINFO", "not even the format is known here of TYPE65280"},
	} {
		res := r.Find(id)
		if res == nil || string(res.Status) != want[0] || res.Required {
			t.Errorf("%s: %+v", id, res)
			continue
		}
		for _, w := range want[1:] {
			if !strings.Contains(res.Detail, w) {
				t.Errorf("%s: %q does not have %q", id, res.Detail, w)
			}
		}
	}
	if r.Find("record.hinfo") != nil {
		t.Error("a PASS for a type without rules")
	}
}

// The score of a record also counts what the checks of the zone say about it.
func TestRecordScores(t *testing.T) {
	r := check1(t, good+"old CNAME gone\na CNAME b\nb CNAME a\n@ MX 20 nowhere\nlo 0 A 127.0.0.1\nd DS 1 13 2 "+strings.Repeat("ab", 32)+"\nm TXT \"v=spf1 +all\"\nw HTTPS 1 . ipv4hint=192.0.2.9\nw HTTPS 2 mail\nw A 192.0.2.8")
	got := map[string]int{}
	for _, x := range r.RecordScores.Records {
		got[x.Name+" "+x.Type+" "+x.Data] = x.Score
	}
	want := map[string]int{"old.x.test. CNAME gone.x.test.": 90, "a.x.test. CNAME b.x.test.": 40, "b.x.test. CNAME a.x.test.": 40, "x.test. MX 20 nowhere.x.test.": 90,
		"lo.x.test. A 127.0.0.1": 80, "d.x.test. DS 1 13 2 " + strings.ToUpper(strings.Repeat("ab", 32)): 40, "m.x.test. TXT \"v=spf1 +all\"": 40, "w.x.test. HTTPS 1 . ipv4hint=192.0.2.9": 90}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if s := r.RecordScores; s.Below != len(want) || s.Lowest != 40 || s.Judged <= s.Below || s.Average >= 100 || s.Average < 50 {
		t.Errorf("%+v", s)
	}
	if s := check1(t, good).RecordScores; s.Average != 100 || s.Lowest != 100 || s.Below != 0 || len(s.Records) != 0 {
		t.Errorf("a good zone: %+v", s)
	}
	if s := check1(t, good+"www A 192.0.2.9").RecordScores; s.Lowest != 0 {
		t.Errorf("a zone that is not loaded: %+v", s)
	}
}

// CDS and CDNSKEY must be of the keys of the zone.
func TestPublishedKeys(t *testing.T) {
	const key = "DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
	records, _ := zonefile.Parse(strings.NewReader("@ 60 "+key), "zone", "x.test", false)
	sum, _ := dnsmsg.DSDigest("x.test", records[0].Data, 2)
	good2 := fmt.Sprintf("%s@ %s\n@ CDS %d 13 2 %x\n", good, key, dnsmsg.KeyTag(records[0].Data), sum)
	for name, tc := range map[string]struct {
		text string
		want report.Status
	}{
		"right":   {good2 + strings.Replace("@ "+key, "DNSKEY", "CDNSKEY", 1), report.StatusPass},
		"CDS":     {good2 + "@ CDS 1 13 2 " + strings.Repeat("ab", 32), report.StatusFail},
		"CDNSKEY": {good2 + "@ CDNSKEY 257 3 13 AAAA", report.StatusFail},
		"remove":  {good + "@ " + key + "\n@ CDS 0 0 0 00", report.StatusPass},
	} {
		r := check1(t, tc.text)
		worst := report.StatusPass
		for _, id := range []string{"record.cds", "record.cdnskey"} {
			if x := r.Find(id); x != nil && x.Status == report.StatusFail {
				worst = report.StatusFail
			}
		}
		if worst != tc.want {
			t.Errorf("%s: %s, want %s", name, worst, tc.want)
		}
	}
}

// The records of a zone have one class, which does not need to be IN.
func TestClass(t *testing.T) {
	zone := "$TTL 3600\n@ CH SOA ns1 h 1 7200 3600 1209600 3600\n@ CH NS ns1\n@ CH NS ns2\nns1 CH A 192.0.2.1\nns2 CH A 192.0.2.2\nwww %s A 192.0.2.3\n"
	for class, want := range map[string]string{"CH": "", "IN": "zone.syntax=FAIL", "HS": "zone.syntax=FAIL"} {
		records, errs := zonefile.Parse(strings.NewReader(fmt.Sprintf(zone, class)), "zone", "x.test", false)
		r := runChecked(t, Config{Zone: "x.test", Records: records, Errors: errs})
		if got := bad(r); got != want {
			t.Errorf("%s: %q, want %q", class, got, want)
		}
		if res := r.Find("zone.syntax"); want != "" && !strings.Contains(res.Detail, "zone:7: www.x.test: class "+class+" in a zone of class CH") {
			t.Errorf("%s: %s", class, res.Detail)
		}
	}
	r := check1(t, good+"www2 CH A 192.0.2.9\n")
	if got := bad(r); got != "zone.syntax=FAIL" || r.ExitCode(false) != 1 {
		t.Errorf("CH in a zone of class IN: %q", got)
	}
}

func signed(t *testing.T) []dnsmsg.RR {
	t.Helper()
	records, errs := zonefile.Parse(strings.NewReader(good), "zone", "x.test", false)
	if len(errs) > 0 {
		t.Fatal(errs[0])
	}
	var rrs []dnsmsg.RR
	for _, r := range records {
		rrs = append(rrs, r.RR)
	}
	out, err := dnssec.NewSigner("zone", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)).SignZone("x.test", rrs, 3600)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// twoKeys signs the zone in text with a KSK and a ZSK of the same algorithm. The ZSK
// signs everything; the KSK signs the keys, or not.
func twoKeys(t *testing.T, zone, text string, kskSigns bool) (rrs []dnsmsg.RR, ksk, zsk dnssec.Key) {
	t.Helper()
	records, errs := zonefile.Parse(strings.NewReader(text), "zone", zone, false)
	if len(errs) > 0 {
		t.Fatal(errs[0])
	}
	from, to := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	k, z := dnssec.NewSigner("ksk", from, to), dnssec.NewSigner("zsk", from, to)
	z.Key = withFlags(t, z.Key, dnssec.FlagZone)
	rrs = append(rrs, dnsmsg.RR{Name: zone, Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300, Data: k.Key.Raw})
	for _, r := range records {
		rrs = append(rrs, r.RR)
	}
	rrs, err := z.SignZone(zone, rrs, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if kskSigns {
		rrs = append(rrs, signKeys(t, rrs, zone, k))
	}
	return rrs, k.Key, z.Key
}

// withFlags is the key with other flags, and so with another tag.
func withFlags(t *testing.T, k dnssec.Key, flags uint16) dnssec.Key {
	t.Helper()
	k, err := dnssec.ParseKey(append([]byte{byte(flags >> 8), byte(flags)}, k.Raw[2:]...))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signKeys is the signature of the key set of the zone by s.
func signKeys(t *testing.T, rrs []dnsmsg.RR, zone string, s *dnssec.Signer) dnsmsg.RR {
	t.Helper()
	sets, err := dnssec.Group(rrs)
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range sets {
		if set.Name == zone && set.Type == dnsmsg.TypeDNSKEY {
			sig, err := s.Sign(set, zone)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
	}
	t.Fatal("no DNSKEY")
	return dnsmsg.RR{}
}

func wrap(rrs []dnsmsg.RR) []zonefile.Record {
	var out []zonefile.Record
	for i, rr := range rrs {
		out = append(out, zonefile.Record{RR: rr, File: "zone", Line: i + 1})
	}
	return out
}

func TestDNSSEC(t *testing.T) {
	is := func(rr dnsmsg.RR, name string, typ uint16) bool { return rr.Name == name && rr.Type == typ }
	for name, tc := range map[string]struct {
		change func([]dnsmsg.RR) []dnsmsg.RR
		want   string
	}{
		"good": {func(rrs []dnsmsg.RR) []dnsmsg.RR { return rrs }, ""},
		"changed data": {func(rrs []dnsmsg.RR) []dnsmsg.RR {
			for i, rr := range rrs {
				if is(rr, "ns1.x.test", dnsmsg.TypeA) {
					rrs[i].Data = []byte{192, 0, 2, 99}
				}
			}
			return rrs
		}, "dnssec.signatures=FAIL"},
		"new name": {func(rrs []dnsmsg.RR) []dnsmsg.RR {
			return append(rrs, dnsmsg.RR{Name: "new.x.test", Type: dnsmsg.TypeA, Class: 1, TTL: 3600, Data: []byte{192, 0, 2, 9}})
		}, "dnssec.signatures=FAIL dnssec.chain=FAIL"},
		"removed name": {func(rrs []dnsmsg.RR) []dnsmsg.RR {
			var out []dnsmsg.RR
			for _, rr := range rrs {
				if rr.Name != "www.x.test" {
					out = append(out, rr)
				}
			}
			return out
		}, "dnssec.chain=FAIL"},
		"removed records": {func(rrs []dnsmsg.RR) []dnsmsg.RR {
			var out []dnsmsg.RR
			for _, rr := range rrs {
				if !is(rr, "www.x.test", dnsmsg.TypeCNAME) {
					out = append(out, rr)
				}
			}
			return out
		}, "dnssec.stray=WARN dnssec.chain=FAIL"},
		"other TTL": {func(rrs []dnsmsg.RR) []dnsmsg.RR {
			for i, rr := range rrs {
				if is(rr, "ns1.x.test", dnsmsg.TypeA) {
					rrs[i].TTL = 60
				}
			}
			return rrs
		}, "dnssec.signature-ttl=FAIL"},
		"no key": {func(rrs []dnsmsg.RR) []dnsmsg.RR {
			var out []dnsmsg.RR
			for _, rr := range rrs {
				if rr.Type != dnsmsg.TypeDNSKEY {
					out = append(out, rr)
				}
			}
			return out
		}, "dnssec.keys=FAIL dnssec.signatures=FAIL dnssec.stray=WARN dnssec.chain=FAIL"},
	} {
		r := runChecked(t, Config{Zone: "x.test", Records: wrap(tc.change(signed(t)))})
		if got := bad(r); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if r.ExitCode(false) != 0 {
			t.Errorf("%s: a DNSSEC finding changed the default exit code", name)
		}
	}
	r := runChecked(t, Config{Zone: "x.test", Records: wrap(signed(t)), Expires: 48 * time.Hour})
	if got := bad(r); got != "dnssec.expires=WARN" {
		t.Errorf("-expires: %q", got)
	}
	r = runChecked(t, Config{Zone: "x.test", Records: wrap(signed(t)), Now: time.Now().Add(48 * time.Hour)})
	if got := bad(r); got != "dnssec.signatures=FAIL" {
		t.Errorf("expired: %q", got)
	}
}

// Validators come in through the key in the DS, which must sign the key set. Any other
// signature of the set is good, but does not help them.
func TestEntry(t *testing.T) {
	from, to := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	key := func(seed string, flags uint16) *dnssec.Signer {
		s := dnssec.NewSigner(seed, from, to)
		s.Key = withFlags(t, s.Key, flags)
		return s
	}
	const zone, sep = dnssec.FlagZone, dnssec.FlagZone | dnssec.FlagSEP
	for name, tc := range map[string]struct {
		all    *dnssec.Signer   // signs the whole zone
		more   []*dnssec.Signer // sign the keys too
		idle   []*dnssec.Signer // sign nothing
		status report.Status
	}{
		"one key for all":             {key("a", sep), nil, nil, report.StatusPass},
		"KSK and ZSK":                 {key("a", zone), []*dnssec.Signer{key("b", sep)}, nil, report.StatusPass},
		"only the ZSK signs":          {key("a", zone), nil, []*dnssec.Signer{key("b", sep)}, report.StatusWarn},
		"a KSK in reserve":            {key("a", zone), []*dnssec.Signer{key("b", sep)}, []*dnssec.Signer{key("c", sep)}, report.StatusPass},
		"no SEP":                      {key("a", zone), nil, nil, report.StatusInfo},
		"no SEP besides a revoked":    {key("a", zone), []*dnssec.Signer{key("b", sep|dnssec.FlagRevoke)}, nil, report.StatusInfo},
		"only a revoked KSK signs":    {key("a", zone), []*dnssec.Signer{key("b", sep|dnssec.FlagRevoke)}, []*dnssec.Signer{key("c", sep)}, report.StatusWarn},
		"the KSK signs, a ZSK is new": {key("a", zone), []*dnssec.Signer{key("b", sep)}, []*dnssec.Signer{key("c", zone)}, report.StatusPass},
	} {
		records, _ := zonefile.Parse(strings.NewReader(good), "zone", "x.test", false)
		var rrs []dnsmsg.RR
		for _, r := range records {
			rrs = append(rrs, r.RR)
		}
		for _, s := range append(append([]*dnssec.Signer(nil), tc.more...), tc.idle...) {
			rrs = append(rrs, dnsmsg.RR{Name: "x.test", Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300, Data: s.Key.Raw})
		}
		rrs, err := tc.all.SignZone("x.test", rrs, 3600)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range tc.more {
			rrs = append(rrs, signKeys(t, rrs, "x.test", s))
		}
		r := runChecked(t, Config{Zone: "x.test", Records: wrap(rrs)})
		want := ""
		if tc.status == report.StatusWarn {
			want = "dnssec.entry=WARN"
		}
		if got := bad(r); got != want || r.Find("dnssec.entry").Status != tc.status || r.Find("dnssec.signatures").Status != report.StatusPass {
			t.Errorf("%s: %q, %+v", name, got, r.Find("dnssec.entry"))
		}
		if r.ExitCode(false) != 0 || (r.ExitCode(true) == 1) != (want != "") {
			t.Errorf("%s: exits %d and %d", name, r.ExitCode(false), r.ExitCode(true))
		}
	}
}

// The standard library refuses RSA keys with a large exponent, here 2^32+1.
func TestSignaturesThatCannotBeVerified(t *testing.T) {
	raw := append([]byte{1, 1, 3, 8, 5, 1, 0, 0, 0, 1}, bytes.Repeat([]byte{0xFF}, 256)...)
	key, _ := dnssec.ParseKey(raw)
	rrs := signed(t)
	for i, rr := range rrs {
		switch rr.Type {
		case dnsmsg.TypeDNSKEY:
			rrs[i].Data = raw
		case dnsmsg.TypeRRSIG:
			rr.Data[2], rr.Data[16], rr.Data[17] = key.Algorithm, byte(key.Tag>>8), byte(key.Tag)
		}
	}
	r := runChecked(t, Config{Zone: "x.test", Records: wrap(rrs)})
	if got := bad(r); got != "" {
		t.Errorf("%q", got)
	}
	skipped := false
	for _, res := range r.Results {
		skipped = skipped || res.ID == "dnssec.signatures" && res.Status == report.StatusSkip
	}
	if !skipped {
		t.Error("nothing says that the signatures were not verified")
	}
}

// Empty RDATA cannot come from a file, but it can come in a transfer.
func TestEmptyNSEC3PARAM(t *testing.T) {
	rrs := append(signed(t), dnsmsg.RR{Name: "x.test", Type: dnsmsg.TypeNSEC3PARAM, Class: 1})
	if got := bad(runChecked(t, Config{Zone: "x.test", Records: wrap(rrs)})); !strings.Contains(got, "zone.syntax=FAIL") {
		t.Errorf("%q", got)
	}
}

// Zones signed by BIND, with NSEC, NSEC3 and opt-out.
func TestBINDZones(t *testing.T) {
	files, _ := filepath.Glob("../dnssec/testdata/*.zone")
	if len(files) == 0 {
		t.Fatal("no test zones")
	}
	for _, f := range files {
		data, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		records, errs := zonefile.Parse(data, f, "example.test", false)
		data.Close()
		r := runChecked(t, Config{Zone: "example.test", Records: records, Errors: errs})
		for _, id := range []string{"zone.syntax", "dnssec.keys", "dnssec.signatures", "dnssec.stray", "dnssec.signature-ttl", "dnssec.chain", "dnssec.denial-ttl"} {
			if x := r.Find(id); x == nil || x.Status != report.StatusPass {
				t.Errorf("%s: %+v", f, x)
			}
		}
	}
}

// The simple example of RFC 8976 appendix A.1.
func TestDigest(t *testing.T) {
	text := `example. 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400
	86400 IN NS ns1
	86400 IN NS ns2
	86400 IN ZONEMD 2018031900 1 1 (c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c)
ns1 3600 IN A 203.0.113.63
ns2 3600 IN AAAA 2001:db8::63
`
	records, errs := zonefile.Parse(strings.NewReader(text), "zone", "example", false)
	r := runChecked(t, Config{Zone: "example", Records: records, Errors: errs})
	if x := r.Find("zone.digest"); x == nil || x.Status != report.StatusPass {
		t.Errorf("%+v", x)
	}
	records[len(records)-1].TTL++
	r = runChecked(t, Config{Zone: "example", Records: records})
	if x := r.Find("zone.digest"); x == nil || x.Status != report.StatusFail {
		t.Errorf("changed: %+v", x)
	}
}

func TestSorted(t *testing.T) {
	records, _ := zonefile.Parse(strings.NewReader("$TTL 1\nb A 1.2.3.4\nA.b A 1.2.3.4\n@ NS a\n@ SOA a b 1 2 3 4 5\nb A 1.2.3.4\nb A 1.2.3.3\n"), "zone", "x.test", false)
	var got []string
	for _, rr := range Sorted("x.test", records) {
		got = append(got, zonefile.Format(rr))
	}
	want := "x.test. 1 IN SOA a.x.test. b.x.test. 1 2 3 4 5|x.test. 1 IN NS a.x.test.|b.x.test. 1 IN A 1.2.3.3|b.x.test. 1 IN A 1.2.3.4|a.b.x.test. 1 IN A 1.2.3.4"
	if strings.Join(got, "|") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, "|"), want)
	}
}

func TestLive(t *testing.T) {
	text := func(serial int, www string) string {
		return fmt.Sprintf(`$TTL 300
@ SOA ns1 hostmaster %d 7200 3600 1209600 3600
@ NS ns1
@ NS ns2
@ MX 0 www.good.test.
@ MX 1 none.good.test.
ns1 A 127.0.1.1
ns2 A 127.0.2.1
www A %s
`, serial, www)
	}
	for name, tc := range map[string]struct{ zone, text, want string }{
		"extra MX":       {"plain.test", strings.Replace(text(1, "x"), "www A x", "www CNAME web\nweb A 127.0.2.1", 1), "live.records=FAIL live.targets=WARN"},
		"another serial": {"plain.test", text(7, "192.0.2.80"), "live.serial=WARN live.targets=WARN"},
		"other data":     {"mismatch.test", text(1, "192.0.2.1"), "live.records=FAIL live.targets=WARN"},
		"not delegated":  {"nowhere.test", text(1, "192.0.2.1"), "live.parent=FAIL"},
	} {
		records, errs := zonefile.Parse(strings.NewReader(tc.text), "zone", tc.zone, false)
		r := runChecked(t, Config{Zone: tc.zone, Records: records, Errors: errs, Live: &Live{Walker: &iterate.Walker{Exchange: mockdns.LabExchange(),
			Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}}}})
		if got := bad(r); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// liveX checks x and its child y.x, which one server serves together with the root.
// It returns the results of a check.
func liveX(t *testing.T, id, file, inRoot, inChild string) []string {
	t.Helper()
	const apex = "SOA ns1.x h.x 1 7200 3600 1209600 3600"
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: ".", Records: "@ " + apex + "\n@ NS ns1.x\nx NS ns1.x\nns1.x A 192.0.2.1\n" + inRoot},
		mockdns.Zone{Name: "x", Records: "@ " + apex + "\n@ NS ns1.x\nns1.x A 192.0.2.1"},
		mockdns.Zone{Name: "y.x", Records: "@ " + apex + "\n@ NS ns1.x\n" + inChild})
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(_ netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return a.Exchange(spec)
	}
	records, errs := zonefile.Parse(strings.NewReader("$TTL 300\n@ SOA ns1 h 1 7200 3600 1209600 3600\n@ NS ns1\nns1 A 192.0.2.1\n"+file), "zone", "x", false)
	r := runChecked(t, Config{Zone: "x", Records: records, Errors: errs, Live: &Live{Walker: &iterate.Walker{Exchange: exchange,
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr("192.0.2.1")}}}}})
	var out []string
	for _, res := range r.Results {
		if res.ID == id {
			out = append(out, strings.TrimSpace(res.Name+" "+string(res.Status)+" "+res.Detail))
		}
	}
	return out
}

// The servers of the parent answer from the data of the zone when they serve it too.
func TestLiveWithTheParentOnTheSameServer(t *testing.T) {
	for name, file := range map[string]string{"same NS": "", "one more NS in the file": "@ NS ns2.x.\nns2 A 192.0.2.1\n"} {
		got := liveX(t, "live.parent", file, "", "")
		if len(got) != 2 || !strings.HasPrefix(got[0], "NS SKIP the parent's servers also serve") || got[1] != "PASS 0 DS" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Nobody can tell whether a digest that is not supported here is good.
func TestLiveWithUnsupportedDigest(t *testing.T) {
	key := dnssec.NewSigner("a", time.Now(), time.Now()).Key
	dnskey := "DNSKEY " + dnsmsg.RDATAText(dnsmsg.TypeDNSKEY, key.Raw) + "\n"
	for name, tc := range map[string]struct {
		tag              uint16
		digest           int
		parent, children string
	}{
		"unsupported":            {key.Tag, 6, "DS SKIP a digest of the DS is not supported here", "PASS 1 of 1|DS SKIP 1 with a DS whose digest is not supported here"},
		"wrong":                  {key.Tag, 2, "WARN the parent has a DS that matches no key of the zone", "FAIL y.x: the DS matches no key"},
		"unsupported, other key": {key.Tag + 1, 6, "WARN the parent has a DS that matches no key of the zone", "FAIL y.x: the DS matches no key"},
	} {
		ds := fmt.Sprintf("DS %d %d %d %064d\n", tc.tag, key.Algorithm, tc.digest, 0)
		if got := liveX(t, "live.parent", "@ "+dnskey, "x "+ds, ""); len(got) != 2 || got[1] != tc.parent {
			t.Errorf("%s: %q, want %q", name, got, tc.parent)
		}
		if got := strings.Join(liveX(t, "live.children", "y NS ns1\ny "+ds, "", "@ "+dnskey), "|"); got != tc.children {
			t.Errorf("%s: %q, want %q", name, got, tc.children)
		}
	}
}

// The DS must lead to a key that signs the key set, not only to one that is there.
func TestLiveEntry(t *testing.T) {
	text := func(rrs []dnsmsg.RR) string { // only what liveX does not have
		var out strings.Builder
		for _, rr := range rrs {
			if rr.Type == dnsmsg.TypeDNSKEY || rr.Type == dnsmsg.TypeRRSIG && dnsmsg.TypeDNSKEY == uint16(rr.Data[0])<<8|uint16(rr.Data[1]) {
				fmt.Fprintf(&out, "@ 300 %s %s\n", dnsmsg.TypeName(rr.Type), dnsmsg.RDATAText(rr.Type, rr.Data))
			}
		}
		return out.String()
	}
	const (
		parentBad = "WARN no DS of the parent leads to a valid key that signs the key set: resolvers that validate refuse the zone"
		childBad  = "FAIL y.x: no DS leads to a valid key that signs the key set"
	)
	const soa = "@ 300 SOA ns1.x. h.x. 1 7200 3600 1209600 3600\n"
	for _, tc := range []struct {
		name             string
		kskSigns         bool
		ofKSK, ofZSK     bool // which keys have a DS
		digest           int  // of the DS of the KSK
		parent, children string
	}{
		{"both sign", true, true, false, 2, "PASS 1 DS", "PASS 1 of 1"},
		{"the KSK does not sign", false, true, false, 2, parentBad, childBad},
		{"the KSK does not sign, the ZSK has a DS too", false, true, true, 2, "PASS 2 DS", "PASS 1 of 1"},
		{"the DS of the ZSK", false, false, true, 2, "PASS 1 DS", "PASS 1 of 1"},
		{"unsupported digest, and it signs", true, true, false, 6, "DS SKIP a digest of the DS is not supported here", "PASS 1 of 1|DS SKIP 1 with a DS whose digest is not supported here"},
	} {
		ds := func(owner, zone string, ksk, zsk dnssec.Key) string {
			var out strings.Builder
			if tc.ofKSK {
				sum, ok := dnsmsg.DSDigest(zone, ksk.Raw, uint8(tc.digest))
				if !ok {
					sum = make([]byte, 32)
				}
				fmt.Fprintf(&out, "%s DS %d %d %d %X\n", owner, ksk.Tag, ksk.Algorithm, tc.digest, sum)
			}
			if tc.ofZSK {
				sum, _ := dnsmsg.DSDigest(zone, zsk.Raw, 2)
				fmt.Fprintf(&out, "%s DS %d %d 2 %X\n", owner, zsk.Tag, zsk.Algorithm, sum)
			}
			return out.String()
		}
		rrs, ksk, zsk := twoKeys(t, "x", soa, tc.kskSigns)
		if got := liveX(t, "live.parent", text(rrs), ds("x", "x", ksk, zsk), ""); len(got) != 2 || got[1] != tc.parent {
			t.Errorf("%s, parent: %q, want %q", tc.name, got, tc.parent)
		}
		rrs, ksk, zsk = twoKeys(t, "y.x", soa, tc.kskSigns)
		if got := strings.Join(liveX(t, "live.children", "y NS ns1\n"+ds("y", "y.x", ksk, zsk), "", text(rrs)), "|"); got != tc.children {
			t.Errorf("%s, child: %q, want %q", tc.name, got, tc.children)
		}
	}
}

func TestCheckIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range checks {
		reporttest.Check(t, c.ID, c.Ref)
		if seen[c.ID] {
			t.Errorf("bad check %+v", c)
		}
		seen[c.ID] = true
	}
}

// runChecked is Run, and checks the level of every result.
func runChecked(t *testing.T, cfg Config) *report.Report {
	t.Helper()
	r := Run(cfg)
	reporttest.Results(t, r.Results)
	return r
}

// Wherever the time ends, what was not asked is SKIP, and what was already found stays.
func TestLiveLimit(t *testing.T) {
	ds := func(zone, seed string) string {
		k := dnssec.NewSigner(seed, time.Now(), time.Now()).Key
		sum, _ := dnsmsg.DSDigest(zone, k.Raw, 2)
		return fmt.Sprintf("%s. DS %d %d 2 %X\n", zone, k.Tag, k.Algorithm, sum)
	}
	// The zone test of the lab, with its key and the signature of it.
	const top = "$TTL 300\n@ SOA ns hostmaster 1 7200 3600 1209600 3600\n@ NS ns\nns A 127.0.0.2\n"
	signer := dnssec.NewSigner("test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	key := dnsmsg.RR{Name: "test", Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300, Data: signer.Key.Raw}
	sig := signKeys(t, []dnsmsg.RR{key}, "test", signer)
	delegation := func(name string) string {
		return fmt.Sprintf("%[1]s NS ns1.%[1]s\n%[1]s NS ns2.%[1]s\nns1.%[1]s A 127.0.1.1\nns2.%[1]s A 127.0.2.1\n", name)
	}
	healthy := top + delegation("good") + ds("good.test", "child") + delegation("mismatch") + "outside NS ns1.plain\n" + delegation("plain")
	for name, text := range map[string]string{
		"healthy": healthy,
		"faulty":  healthy + "@ TXT new\n@ MX 0 a.root.\n@ MX 1 none.root.\n" + delegation("badds") + ds("badds.test", "rogue") + "alone NS ns1.alone\nns1.alone A 127.0.9.9\n",
	} {
		records, errs := zonefile.Parse(strings.NewReader(text), "zone", "test", false)
		records = append(records, wrap([]dnsmsg.RR{key, sig})...)
		full := ""
		for late := -1; ; late++ {
			limit, ex := iterate.NewLimit(time.Hour), mockdns.LabExchange()
			var mu sync.Mutex
			asked := 0
			exchange := func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
				mu.Lock()
				defer mu.Unlock()
				if limit.Over() { // it was on its way
					return nil, 0, iterate.ErrDeadline
				}
				if asked++; asked == late {
					defer limit.End()
				}
				return ex(addr, transport, spec)
			}
			if late == 0 {
				limit.End()
			}
			r := runChecked(t, Config{Zone: "test", Records: records, Errors: errs, Live: &Live{limit: limit, Walker: &iterate.Walker{Exchange: exchange,
				Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}}}})
			live, skipped := "", 0
			for _, x := range r.Results {
				if x.Group != groupLive {
					continue
				}
				switch x.Status {
				case report.StatusFail, report.StatusWarn:
					if live += x.ID + " "; late >= 0 && !strings.Contains(full, x.ID) {
						t.Errorf("%s, late=%d: %s %s", name, late, x.ID, x.Detail)
					}
					if strings.Contains(x.Detail, iterate.ErrDeadline.Error()) {
						t.Errorf("%s, late=%d: a fault for lack of time: %s", name, late, x.Detail)
					}
				case report.StatusPass:
					if strings.HasPrefix(x.Detail, "0 ") {
						t.Errorf("%s, late=%d: PASS without asking: %s %s", name, late, x.ID, x.Detail)
					}
				case report.StatusSkip:
					if strings.Contains(x.Detail, iterate.ErrDeadline.Error()) {
						skipped++
					}
				}
			}
			if late < 0 {
				if full = live; (name == "healthy") != (full == "") || skipped > 0 {
					t.Fatalf("%s in time: %q, %d skipped", name, full, skipped)
				}
				continue
			}
			if asked < late { // it ended before
				if live != full || skipped > 0 || late < 12 {
					t.Errorf("%s in time: %q, %d questions", name, live, asked)
				}
				break
			}
			if late < 10 && skipped == 0 {
				t.Errorf("%s, late=%d: nothing says that the time ended", name, late)
			}
		}
	}
}

func TestVouched(t *testing.T) {
	from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	a, b := dnssec.NewSigner("a", from, to), dnssec.NewSigner("b", from, to)
	revoked := dnssec.NewSigner("a", from, to)
	revoked.Key = withFlags(t, a.Key, dnssec.FlagZone|dnssec.FlagSEP|0x80)
	unusable := dnssec.NewSigner("a", from, to) // not a zone key
	unusable.Key = withFlags(t, a.Key, dnssec.FlagSEP)
	keys := func(signer *dnssec.Signer, list ...dnssec.Key) *dnssec.RRset {
		var rrs []dnsmsg.RR
		for _, k := range list {
			rrs = append(rrs, dnsmsg.RR{Name: "x", Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300, Data: k.Raw})
		}
		sets, err := dnssec.Group(append(rrs, signKeys(t, rrs, "x", signer)))
		if err != nil {
			t.Fatal(err)
		}
		return sets[0]
	}
	ds := func(k dnssec.Key, digest uint8) []byte {
		sum, ok := dnsmsg.DSDigest("x", k.Raw, digest)
		if !ok {
			sum = make([]byte, 32)
		}
		return append([]byte{byte(k.Tag >> 8), byte(k.Tag), k.Algorithm, digest}, sum...)
	}
	const other = 6 // a digest that is not supported here
	for name, tc := range map[string]struct {
		ds                  [][]byte
		keys                *dnssec.RRset
		match, entry, known bool
	}{
		"it signs":                        {[][]byte{ds(a.Key, 2)}, keys(a, a.Key, b.Key), true, true, true},
		"another signs":                   {[][]byte{ds(b.Key, 2)}, keys(a, a.Key, b.Key), true, false, true},
		"it signs, but is not of a zone":  {[][]byte{ds(unusable.Key, 2)}, keys(unusable, unusable.Key, b.Key), true, false, true},
		"it signs, but is revoked":        {[][]byte{ds(revoked.Key, 2)}, keys(revoked, revoked.Key, b.Key), true, false, true},
		"another signs, and may have one": {[][]byte{ds(b.Key, 2), ds(a.Key, other)}, keys(a, a.Key, b.Key), true, false, false},
		"no key":                          {[][]byte{ds(b.Key, 2)}, keys(a, a.Key), false, false, true},
	} {
		if match, entry, known := vouched("x", tc.ds, tc.keys); match != tc.match || entry != tc.entry || known != tc.known {
			t.Errorf("%s: match=%v entry=%v known=%v", name, match, entry, known)
		}
	}
}

// A zone from a transfer may list any number of nameservers for a child.
func TestLiveChildWithManyServers(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Records: "@ SOA ns1.x h.x 1 2 1 9 60\n@ NS ns1.x\nx NS ns1.x\nns1.x A 192.0.2.1"},
		mockdns.Zone{Name: "x", Records: "@ SOA ns1.x h.x 1 2 1 9 60\n@ NS ns1.x\nns1.x A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	asked := map[string]bool{}
	exchange := func(_ netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(spec.Name, "none") {
			asked[dnsmsg.LowerName(spec.Name)] = true
		}
		return a.Exchange(spec)
	}
	text := "$TTL 300\n@ SOA ns1 h 1 7200 3600 1209600 3600\n@ NS ns1\nns1 A 192.0.2.1\n"
	for i := 0; i < iterate.MaxNS+20; i++ {
		text += fmt.Sprintf("y NS none%d\n", i)
	}
	records, errs := zonefile.Parse(strings.NewReader(text), "zone", "x", false)
	runChecked(t, Config{Zone: "x", Records: records, Errors: errs, Live: &Live{Walker: &iterate.Walker{Exchange: exchange,
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr("192.0.2.1")}}}}})
	if len(asked) == 0 || len(asked) > iterate.MaxNS {
		t.Errorf("asked for the addresses of %d nameservers", len(asked))
	}
}
