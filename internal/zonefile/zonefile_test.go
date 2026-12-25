package zonefile

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstoolkit/internal/dnsmsg"
)

// everyType has one record of each type with a text form; the right side of
// "=>" is how it must be written back, when that is different.
const everyType = `a A 192.0.2.1
ns NS ns1 => NS ns1.example.test.
@ SOA ns1 host\.master 1 2h 1h 2w 5m => SOA ns1.example.test. host\.master.example.test. 1 7200 3600 1209600 300
mx MX 10 mail.example.net.
txt TXT "a b" "say \"hi\"; ok" plain => TXT "a b" "say \"hi\"; ok" "plain"
aaaa AAAA 2001:db8::1
srv SRV 1 2 3 .
naptr NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:a@b!" .
ds DS 1 ECDSAP256SHA256 2 AABB CC => DS 1 13 2 AABBCC
key DNSKEY 257 3 8 AwEAAQ==
sig RRSIG A 8 2 300 20300101000000 20240101000000 7 example.test. AQID
nsec NSEC b.example.test. A NS RRSIG NSEC CAA TYPE1234
n3 NSEC3 1 0 5 AB 0123456789ABCDEFGHIJKLMNOPQRSTUV A RRSIG
n3p NSEC3PARAM 1 0 0 -
tlsa TLSA 3 1 1 00FF
ssh SSHFP 4 2 0102
caa CAA 0 issue "ca.example; x=1"
uri URI 10 1 "https://example.net/"
https HTTPS 1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.1
svcb SVCB 1 svc.example.net. mandatory=alpn alpn="h2"
loc LOC 52 22 23.000 N 4 53 32.000 E -2.00m 1m 10000m 10m
rp RP a.example.test. b.example.test.
zmd ZONEMD 1 1 1 0A0B
csync CSYNC 1 3 A NS AAAA
eui EUI48 00-00-5e-00-53-2a
nid NID 10 0014:4fff:ff20:ee64
unknown TYPE65280 \# 3 010203
spec \# 0
`

func TestRoundTrip(t *testing.T) {
	for _, line := range strings.Split(strings.TrimSpace(everyType), "\n") {
		text, want, ok := strings.Cut(line, " => ")
		if !ok {
			_, want, _ = strings.Cut(text, " ")
		}
		rr, err := ParseRecord(text, "example.test", 60)
		if strings.HasPrefix(line, "spec ") {
			if err == nil {
				t.Errorf("%q has no type and was accepted", line)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		got := dnsmsg.TypeName(rr.Type) + " " + dnsmsg.RDATAText(rr.Type, rr.Data)
		if got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
		again, err := ParseRecord(Format(rr), "other.test", 1)
		if err != nil || Format(again) != Format(rr) {
			t.Errorf("%q: second reading %q, %v", text, Format(again), err)
		}
	}
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sub.zone"), []byte("inc A 192.0.2.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const zone = `$ORIGIN example.test.
$TTL 1h
@	IN SOA ns1 hostmaster ( 2026010101 ; serial
		7200 3600 1209600 300 )
	NS ns1
	300 IN NS ns2
ns1 IN 60 A 192.0.2.1
$ORIGIN sub
www A 192.0.2.2 ; relative to sub.example.test
$ORIGIN example.test.
$INCLUDE sub.zone inner
$GENERATE 1-3 host$ A 192.0.2.${10}
$GENERATE 0-4/2 ${0,3,d}.rev PTR h${1}.example.net.
`
	got, errs := Parse(strings.NewReader(zone), filepath.Join(dir, "main.zone"), "ignored.test", true)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	want := `example.test. 3600 IN SOA ns1.example.test. hostmaster.example.test. 2026010101 7200 3600 1209600 300
example.test. 3600 IN NS ns1.example.test.
example.test. 300 IN NS ns2.example.test.
ns1.example.test. 60 IN A 192.0.2.1
www.sub.example.test. 3600 IN A 192.0.2.2
inc.inner.example.test. 3600 IN A 192.0.2.9
host1.example.test. 3600 IN A 192.0.2.11
host2.example.test. 3600 IN A 192.0.2.12
host3.example.test. 3600 IN A 192.0.2.13
000.rev.example.test. 3600 IN PTR h1.example.net.
002.rev.example.test. 3600 IN PTR h3.example.net.
004.rev.example.test. 3600 IN PTR h5.example.net.
`
	var sb strings.Builder
	for _, r := range got {
		sb.WriteString(r.String() + "\n")
	}
	if sb.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", sb.String(), want)
	}
	if got[4].Line != 9 || got[5].File != filepath.Join(dir, "sub.zone") {
		t.Errorf("positions: %+v %+v", got[4], got[5])
	}
}

func TestErrorsHaveLines(t *testing.T) {
	const zone = `$TTL 60
a A 192.0.2.300
b A 192.0.2.1
c NOTATYPE x
d MX mail
e TXT "open
f A 192.0.2.2 extra
$NOPE 1
$INCLUDE x
bad..name A 192.0.2.1
g A 192.0.2.3
h TXT ( "never closed"
`
	recs, errs := Parse(strings.NewReader(zone), "z", "example.test", false)
	var lines []int
	for _, e := range errs {
		lines = append(lines, e.Line)
	}
	want := []int{2, 4, 5, 6, 7, 8, 9, 10, 12}
	if len(recs) != 2 || len(lines) != len(want) {
		t.Fatalf("%d records, errors %v", len(recs), errs)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("error %d at line %d, want %d: %v", i, lines[i], want[i], errs[i])
		}
	}
	if _, errs := Parse(strings.NewReader("a A 192.0.2.1\n"), "z", "example.test", false); len(errs) != 1 {
		t.Errorf("record without TTL: %v", errs)
	}
}

// With a large step, the counter goes past the largest integer.
func TestGenerateWithHugeStep(t *testing.T) {
	for line, want := range map[string]int{
		fmt.Sprintf("$GENERATE 0-%d/%d h$ 60 A 192.0.2.1", math.MaxInt, math.MaxInt):   2,
		fmt.Sprintf("$GENERATE 5-%d/%d h$ 60 A 192.0.2.1", math.MaxInt, math.MaxInt-1): 1,
		"$GENERATE 7-7 h$ 60 A 192.0.2.1":                                              1,
	} {
		got, errs := Parse(strings.NewReader(line), "z", "example.test", false)
		if len(errs) > 0 || len(got) != want {
			t.Errorf("%s: %d records, %v", line, len(got), errs)
		}
	}
}

// malformed was written by hand. Each text has at least one error.
var malformed = []string{
	"a A", "a A 1.2.3", "a A 1.2.3.4 5", "a IN IN A 1.2.3.4", "a 1 2 A 1.2.3.4", "a TYPE1 \\# 3 010203", "a TYPE9 \\# 9 01",
	"a TYPE9 \\# 1 0", "a TYPE99999 \\# 0", "a..b A 1.2.3.4", "a.. A 1.2.3.4", "a.example.test.. A 1.2.3.4", "a MX 1 b.example.test..", "$ORIGIN a.test..", strings.Repeat("a", 64) + " A 1.2.3.4", strings.Repeat("a.", 130) + " A 1.2.3.4",
	"a TXT \"open", "a TXT \\", "a TXT \\999", "a TXT " + strings.Repeat("x", 300), "a ( A 1.2.3.4", "a A ) 1.2.3.4",
	"  A 1.2.3.4", "a 99999999999 A 1.2.3.4", "$TTL", "$TTL x", "$ORIGIN", "$ORIGIN a..b", "$NOPE 1", "$INCLUDE /nonexistent",
	"$GENERATE", "$GENERATE 1 a A 1.2.3.4", "$GENERATE 9-1 a$ A 1.2.3.$", "$GENERATE 1-2/0 a$ A 1.2.3.$", "$GENERATE 1-2 a${ A 1.2.3.4",
	"$GENERATE 1-2 a${1,99999999,d} A 1.2.3.4", "$GENERATE 0-99999999 a$ A 1.2.3.4", "a SOA b c 1 2 3 4", "a SOA b c x 2 3 4 5",
	"a NSEC b NOTATYPE", "a NSEC3 1 0 5 AB 01", "a RRSIG A 8 2 300 20301301000000 20240101000000 7 b AQID", "a DNSKEY 1 3 8 *",
	"a DS 1 8 2 0", "a LOC 91 N 0 E 0m", "a SVCB 1 . port=99999", "a SVCB 1 . alpn=a alpn=b", "a EUI48 00-00", "a CAA 256 issue x",
	"a CAA 0 \"\" x", "a CAA 0 " + strings.Repeat("x", 256) + " y",
	"a NSEC3 1 0 5 AB \"\" A", "a NSEC3 1 0 5 AB " + strings.Repeat("0", 416) + " A",
}

func TestMalformed(t *testing.T) {
	for _, text := range malformed {
		if recs, errs := Parse(strings.NewReader("$TTL 60\n"+text+"\n"), "z", "example.test", false); len(errs) == 0 {
			t.Errorf("%q was accepted: %v", text, recs)
		}
	}
}

// A field left empty is an error, or is written so that it reads back.
func TestEmptyFields(t *testing.T) {
	for _, line := range strings.Split(everyType, "\n") {
		for i := range strings.Fields(line) {
			f := strings.Fields(line)
			f[i] = `""`
			recs, _ := Parse(strings.NewReader("$TTL 60\n"+strings.Join(f, " ")+"\n"), "z", "example.test", false)
			for _, r := range recs {
				if _, err := ParseRecord(r.String(), ".", 0); err != nil {
					t.Errorf("%q gives %q, which does not read back: %v", f, r, err)
				}
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("$GENERATE 0-9223372036854775807/9223372036854775807 h$ 60 A 192.0.2.1")
	f.Add(everyType)
	f.Add("$TTL 1\n$GENERATE 1-2 a${0,1,n} A 1.2.3.$\na ( b \"c\\")
	for _, text := range malformed {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, s string) {
		recs, _ := Parse(strings.NewReader(s), "z", "example.test", false)
		for i, r := range recs {
			if i > 50 {
				return
			}
			if _, err := ParseRecord(r.String(), ".", 0); err != nil {
				t.Errorf("%q does not read back: %v", r.String(), err)
			}
		}
	})
}

// What came from the network is written so that it reads back, even when the format of
// the type has no way to write it.
func TestTextOfMalformedRDATA(t *testing.T) {
	svc := func(params ...byte) []byte { return append([]byte{0, 1, 0}, params...) }
	for _, tc := range []struct {
		typ     uint16
		data    []byte
		generic bool
	}{
		{dnsmsg.TypeCAA, append([]byte{0, 5}, "issueca.example"...), false},
		{dnsmsg.TypeCAA, []byte{0, 0, 'x'}, true},                           // empty tag
		{dnsmsg.TypeCAA, append([]byte{0, 3}, "a bx"...), true},             // tag with a space
		{dnsmsg.TypeSVCB, svc(0, 1, 0, 3, 2, 'h', '2'), false},              // alpn=h2
		{dnsmsg.TypeSVCB, svc(0, 1, 0, 2, '0', '0'), true},                  // malformed alpn
		{dnsmsg.TypeHTTPS, svc(0, 3, 0, 2, 0, 1, 0, 1, 0, 2, 1, 'a'), true}, // keys out of order
		{dnsmsg.TypeHTTPS, svc(0, 0, 0, 4, 0, 3, 0, 1), true},               // mandatory out of order
		{dnsmsg.TypeHTTPS, svc(0, 9, 0, 2, 0xFF, '"', 0, 10, 0, 0), false},  // keys without a name
	} {
		text := dnsmsg.RDATAText(tc.typ, tc.data)
		if generic := strings.HasPrefix(text, `\#`); generic != tc.generic {
			t.Errorf("%s %x: %s", dnsmsg.TypeName(tc.typ), tc.data, text)
		}
		rr, err := ParseRecord("a.test. 60 IN "+dnsmsg.TypeName(tc.typ)+" "+text, "test", 60)
		if err != nil || !bytes.Equal(rr.Data, tc.data) {
			t.Errorf("%s: read as %x, %v", text, rr.Data, err)
		}
	}
}
