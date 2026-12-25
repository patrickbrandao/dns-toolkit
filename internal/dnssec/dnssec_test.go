package dnssec

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/zonefile"
)

// The zones in testdata were signed by BIND's dnssec-signzone, one per
// algorithm; the signatures are valid until 2050.
func load(t *testing.T, name string) []*RRset {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name+".zone"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	recs, errs := zonefile.Parse(f, name, "example.test", false)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var rrs []dnsmsg.RR
	for _, r := range recs {
		rrs = append(rrs, r.RR)
	}
	sets, err := Group(rrs)
	if err != nil {
		t.Fatal(err)
	}
	return sets
}

func keysOf(t *testing.T, sets []*RRset) map[uint16]Key {
	keys := map[uint16]Key{}
	for _, s := range sets {
		if s.Type != dnsmsg.TypeDNSKEY {
			continue
		}
		for _, d := range s.Data {
			k, err := ParseKey(d)
			if err != nil {
				t.Fatal(err)
			}
			keys[k.Tag] = k
		}
	}
	return keys
}

func TestSignaturesMadeByBIND(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for zone, bits := range map[string]int{"rsasha256": 1024, "rsasha512": 1024, "p256": 256, "p384": 384, "ed25519": 256} {
		sets := load(t, zone)
		keys := keysOf(t, sets)
		checked := 0
		for _, s := range sets {
			for _, sig := range s.Sigs {
				key, ok := keys[sig.Tag]
				if !ok || key.Bits() != bits {
					t.Fatalf("%s: key %s, %d bits", zone, sig, key.Bits())
				}
				if err := s.Verify(sig, key); err != nil {
					t.Errorf("%s %s: %v", zone, s, err)
				}
				if err := sig.CheckTime(now); err != nil {
					t.Error(err)
				}
				checked++

				broken := *s
				broken.Data = append([][]byte{append([]byte(nil), s.Data[0]...)}, s.Data[1:]...)
				broken.Data[0][len(broken.Data[0])-1] ^= 1
				if broken.Verify(sig, key) == nil {
					t.Errorf("%s %s: changed data was accepted", zone, s)
				}
			}
		}
		if checked < 15 {
			t.Errorf("%s: only %d signatures", zone, checked)
		}
	}
}

func TestSignatureDates(t *testing.T) {
	sig := Sig{Inception: 1000, Expiration: 2000}
	for at, ok := range map[int64]bool{999: false, 1000: true, 2000: true, 2001: false} {
		if err := sig.CheckTime(time.Unix(at, 0)); (err == nil) != ok {
			t.Errorf("at %d: %v", at, err)
		}
	}
}

func denials(t *testing.T, zone string) []Denial {
	var out []Denial
	for _, s := range load(t, zone) {
		if s.Type == dnsmsg.TypeNSEC || s.Type == dnsmsg.TypeNSEC3 {
			d, err := ParseDenial(s.Type, s.Name, s.Data[0])
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, d)
		}
	}
	return out
}

func TestDenial(t *testing.T) {
	const noName, noData, cut, optOut, none = "no name", "no data", "cut", "opt-out", "none"
	for _, tc := range []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"missing.example.test", dnsmsg.TypeA, noName},
		{"a.b.missing.example.test", dnsmsg.TypeA, noName},
		{"zzz.example.test", dnsmsg.TypeA, noName},
		{"www.example.test", dnsmsg.TypeMX, noData},
		{"example.test", dnsmsg.TypeA, noData},
		{"www.example.test", dnsmsg.TypeA, none},
		{"alias.example.test", dnsmsg.TypeA, none}, // a CNAME answers it
		{"empty.nonterminal.example.test", dnsmsg.TypeA, noData},
		{"x.wild.example.test", dnsmsg.TypeA, noData}, // the wildcard has only TXT
		{"x.wild.example.test", dnsmsg.TypeTXT, none},
		{"insecure.example.test", dnsmsg.TypeDS, cut},
		{"insecure.example.test", dnsmsg.TypeA, none}, // belongs to the child
		{"secure.example.test", dnsmsg.TypeDS, none},
		{"www.insecure.example.test", dnsmsg.TypeA, none},
	} {
		for _, zone := range []string{"p256", "rsasha512", "ed25519"} { // NSEC, NSEC3 and NSEC3 with opt-out
			want := tc.want
			if zone == "ed25519" && want == cut {
				want = optOut
			}
			if zone == "ed25519" && strings.Contains(tc.name, "insecure") && tc.qtype == dnsmsg.TypeA {
				want = noName // with opt-out the parent cannot tell; Proof.OptOut warns about it
			}
			got := none
			if p, err := Prove(denials(t, zone), tc.name, tc.qtype); err == nil {
				switch {
				case p.NoName:
					got = noName
				case p.Cut:
					got = cut
				case p.OptOut && tc.qtype == dnsmsg.TypeDS:
					got = optOut
				default:
					got = noData
				}
			}
			if got != want {
				t.Errorf("%s: %s %s = %s, want %s", zone, tc.name, dnsmsg.TypeName(tc.qtype), got, want)
			}
		}
	}
	for _, zone := range []string{"p256", "rsasha512"} {
		ds := denials(t, zone)
		if _, err := ProveExpansion(ds, "x.wild.example.test", "*.wild.example.test"); err != nil {
			t.Error(zone, err)
		}
		for _, name := range []string{"www.example.test", "x.www.example.test", "x.y.wild.example.test", "nonterminal.example.test"} {
			if _, err := ProveExpansion(ds, name, "*.example.test"); err == nil {
				t.Error(zone, name, "accepted a wildcard that does not apply")
			}
		}
	}
}

func TestParseDenialAtTheRoot(t *testing.T) {
	if _, err := ParseDenial(dnsmsg.TypeNSEC3, ".", []byte{1, 0, 0, 0, 0, 1, 0xAA}); err == nil {
		t.Error("the root is not a hash")
	}
}

func TestExpanded(t *testing.T) {
	s := &RRset{Name: "x.wild.example.test"}
	if w, ok := s.Expanded(Sig{Labels: 3}); !ok || w != "*.wild.example.test" {
		t.Errorf("%q %v", w, ok)
	}
	if _, ok := s.Expanded(Sig{Labels: 4}); ok {
		t.Error("not expanded")
	}
	if _, ok := (&RRset{Name: "*.wild.example.test"}).Expanded(Sig{Labels: 3}); ok {
		t.Error("the wildcard itself is not expanded")
	}
}

// Order from the example of RFC 4034 section 6.1.
func TestCompare(t *testing.T) {
	names := []string{"example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example",
		`\001.z.example`, "*.z.example", `\200.z.example`}
	for i := 1; i < len(names); i++ {
		if Compare(names[i-1], names[i]) >= 0 || Compare(names[i], names[i-1]) <= 0 {
			t.Errorf("%s must come before %s", names[i-1], names[i])
		}
	}
}

// Values from BIND's nsec3hash.
func TestNSEC3Hash(t *testing.T) {
	for _, tc := range []struct {
		name string
		salt []byte
		n    uint16
		want string
	}{
		{"www.example.test", []byte{0xAA, 0xBB}, 5, "E1V8ASP10VFG5PVOSE7O1U9JFBFVBRM6"},
		{"Example.TEST.", nil, 0, "JBAS736CHUNG3BB701JKJDHQKQLHVUG7"},
	} {
		h, err := NSEC3Hash(tc.name, tc.salt, tc.n)
		if got := dnsmsg.Base32Hex(h); err != nil || !strings.EqualFold(got, tc.want) {
			t.Errorf("%s: %s, %v", tc.name, got, err)
		}
	}
}

// A hostile zone chooses how many NSEC3 it sends and what each costs, so a name is
// hashed once for each set of parameters, and there may be few of these
// (CVE-2023-50868).
func TestNSEC3Work(t *testing.T) {
	var ds []Denial
	for i := 0; i < 1000; i++ {
		ds = append(ds, Denial{Algorithm: 1, Iterations: uint16(i % 2), Hash: []byte{1}, NextHash: []byte{2}})
	}
	h := hasher{}
	for _, d := range ds {
		h.hash("www.example.test", d)
	}
	if len(h) != 2 {
		t.Errorf("%d hashes of one name, want 2", len(h))
	}
	if sum, want := h.hash("www.example.test", ds[1]), h[hashKey{"www.example.test", "", 1}]; len(sum) != 20 || !bytes.Equal(sum, want) {
		t.Errorf("hash %x, want %x", sum, want)
	}
	if _, err := Prove(ds, "www.example.test", dnsmsg.TypeA); errors.Is(err, errParams) {
		t.Error("two sets of parameters were refused")
	}
	ds = append(ds, Denial{Algorithm: 1, Salt: []byte{1}, Hash: []byte{1}, NextHash: []byte{2}})
	if _, err := Prove(ds, "www.example.test", dnsmsg.TypeA); !errors.Is(err, errParams) {
		t.Errorf("Prove: %v", err)
	}
	if _, err := ProveExpansion(ds, "www.example.test", "*.example.test"); !errors.Is(err, errParams) {
		t.Errorf("ProveExpansion: %v", err)
	}
}

// The size of an RSA key does not depend on whether its exponent is supported.
func TestVerifiable(t *testing.T) {
	rsa := func(exponent ...byte) []byte {
		return append(append([]byte{1, 1, 3, 8, byte(len(exponent))}, exponent...), bytes.Repeat([]byte{0xFF}, 256)...)
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want bool
		bits int
	}{
		"RSA":                       {rsa(1, 0, 1), true, 2048},
		"RSA with a large exponent": {rsa(1, 0, 0, 0, 1), false, 2048},
		"broken RSA":                {[]byte{1, 1, 3, 8, 9, 9}, true, 0}, // known to be bad
		"Ed448":                     {append([]byte{1, 1, 3, 16}, make([]byte, 57)...), false, -1},
	} {
		k, err := ParseKey(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if k.Verifiable() != tc.want || tc.bits >= 0 && k.Bits() != tc.bits {
			t.Errorf("%s: %v, %d bits", name, k.Verifiable(), k.Bits())
		}
	}
}
