package dnsmsg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestNameRoundtrip(t *testing.T) {
	names := []string{".", "example.com", "www.example.com.", "a.b.c.d.example", "xn--bcher-kva.example"}
	for _, name := range names {
		wire, err := EncodeName(nil, name)
		if err != nil {
			t.Fatalf("encode %q: %v", name, err)
		}
		got, next, err := DecodeName(wire, 0)
		if err != nil {
			t.Fatalf("decode %q: %v", name, err)
		}
		if !EqualName(got, name) {
			t.Errorf("roundtrip %q -> %q", name, got)
		}
		if next != len(wire) {
			t.Errorf("decode %q consumed %d of %d bytes", name, next, len(wire))
		}
	}
}

func TestNameValidation(t *testing.T) {
	long := ""
	for i := 0; i < 64; i++ {
		long += "a"
	}
	if _, err := EncodeName(nil, long+".example"); err == nil {
		t.Fatal("expected label-too-long error")
	}
	if _, err := EncodeName(nil, "a..b"); err == nil {
		t.Fatal("expected empty-label error")
	}
	for _, name := range []string{"a..", "..", "...", ".a", `a\...`} {
		if _, err := EncodeName(nil, name); !errors.Is(err, ErrEmptyLabel) {
			t.Errorf("EncodeName(%q): %v", name, err)
		}
	}
	for name, want := range map[string]string{"": "\x00", ".": "\x00", "a": "\x01a\x00", "a.": "\x01a\x00", `a\.`: "\x02a.\x00", `a\..`: "\x02a.\x00"} {
		if wire, err := EncodeName(nil, name); err != nil || string(wire) != want {
			t.Errorf("EncodeName(%q) = %q, %v", name, wire, err)
		}
	}
}

// The same name can be written in more than one way.
func TestSanitizeName(t *testing.T) {
	for in, want := range map[string]string{".": ".", " a.test ": "a.test", "a.test.": "a.test", "A.Test": "A.Test", "a b.test": `a\032b.test`,
		`a\032b.test`: `a\032b.test`, `\065.test`: "A.test", "é.test": `\195\169.test`, `a\.b.test`: `a\.b.test`} {
		if got, err := SanitizeName(in); err != nil || got != want {
			t.Errorf("SanitizeName(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", " ", "a..b", "a..", `a\`} {
		if got, err := SanitizeName(in); err == nil {
			t.Errorf("SanitizeName(%q) = %q", in, got)
		}
	}
}

// RFC 1035 section 3.1: 255 octets, with the lengths and the root.
func TestNameLimit(t *testing.T) {
	name := func(sizes ...int) []byte {
		var b []byte
		for _, n := range sizes {
			b = append(append(b, byte(n)), bytes.Repeat([]byte{'a'}, n)...)
		}
		return b
	}
	ones := make([]int, 127)
	for i := range ones {
		ones[i] = 1
	}
	for _, tc := range []struct {
		wire []byte
		off  int
		ok   bool
	}{
		{append(name(63, 63, 63, 61), 0), 0, true},
		{append(name(63, 63, 63, 62), 0), 0, false},
		{append(name(ones...), 0), 0, true},
		{append(name(append(ones, 1)...), 0), 0, false},
		{append(append(name(63, 63, 63), 0), append(name(61), 0xC0, 0)...), 193, true},
		{append(append(name(63, 63, 63), 0), append(name(62), 0xC0, 0)...), 193, false},
	} {
		_, _, err := DecodeName(tc.wire, tc.off)
		if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrNameTooLong) {
			t.Errorf("%d octets at %d: %v", len(tc.wire), tc.off, err)
		}
	}
	mx := append([]byte{0, 10}, append(name(63, 63, 63, 62), 0)...)
	if out, err := CanonicalRDATA(TypeMX, mx); err == nil {
		t.Errorf("MX with a name too long became %d octets", len(out))
	}
}

func TestToggleCase(t *testing.T) {
	got := ToggleCase("example.com")
	if got == "example.com" || !EqualName(got, "example.com") {
		t.Fatalf("ToggleCase = %q", got)
	}
}

// TestCompressionPointer builds a response whose answer name is a pointer to
// the question name at offset 12 and verifies decompression.
func TestCompressionPointer(t *testing.T) {
	var b []byte
	b = make([]byte, 12)
	binary.BigEndian.PutUint16(b[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(b[6:8], 1) // ANCOUNT
	b, _ = EncodeName(b, "www.example.com")
	var q [4]byte
	binary.BigEndian.PutUint16(q[0:2], TypeA)
	binary.BigEndian.PutUint16(q[2:4], ClassIN)
	b = append(b, q[:]...)

	b = append(b, 0xC0, 0x0C) // pointer to offset 12
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], TypeA)
	binary.BigEndian.PutUint16(fixed[2:4], ClassIN)
	binary.BigEndian.PutUint32(fixed[4:8], 300)
	binary.BigEndian.PutUint16(fixed[8:10], 4)
	b = append(b, fixed[:]...)
	b = append(b, 192, 0, 2, 1)

	m, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answers) != 1 || m.Answers[0].Name != "www.example.com" {
		t.Fatalf("answer name = %+v", m.Answers)
	}
	if got := m.RRText(m.Answers[0]); got != "192.0.2.1" {
		t.Fatalf("A rdata text = %q", got)
	}
}

func TestPointerLoopRejected(t *testing.T) {
	b := make([]byte, 14)
	binary.BigEndian.PutUint16(b[6:8], 1) // ANCOUNT
	b[12] = 0xC0
	b[13] = 0x0C // self-pointer
	if _, err := Unpack(b); err == nil {
		t.Fatal("expected pointer loop error")
	}
}

func TestOPTAndExtRcode(t *testing.T) {
	m, err := NewQuery(42, "example.com", TypeA)
	if err != nil {
		t.Fatal(err)
	}
	m.AddOPT(1232, true, 1, 0, []EDNSOption{{Code: EDNSOptionNSID}})
	m.SetRcode(0)
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unpack(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 42 || !got.RD() || got.QR() {
		t.Fatalf("header roundtrip failed: %s", got)
	}
	if rc := got.ExtRcode(); rc != RcodeBadVers {
		t.Fatalf("ExtRcode = %d, want 16 (BADVERS)", rc)
	}
	opt, ok := got.OPT()
	if !ok {
		t.Fatal("OPT missing")
	}
	info, err := ParseOPT(opt)
	if err != nil {
		t.Fatal(err)
	}
	if info.UDPSize != 1232 || !info.DO || !info.HasOption(EDNSOptionNSID) {
		t.Fatalf("OPT info = %+v", info)
	}
}

func TestRRTextSOA(t *testing.T) {
	q, _ := NewQuery(1, "example.com", TypeSOA)
	q.Flags |= FlagQR
	q.Answers = []RR{{
		Name:  "example.com",
		Type:  TypeSOA,
		Class: ClassIN,
		TTL:   60,
		Data:  soaRData(t, "ns1.example.com", "hostmaster.example.com"),
	}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unpack(wire)
	if err != nil {
		t.Fatal(err)
	}
	soa, err := got.ParseSOA(got.Answers[0])
	if err != nil {
		t.Fatal(err)
	}
	if soa.Serial != 2024010101 || soa.MName != "ns1.example.com" {
		t.Fatalf("SOA = %+v", soa)
	}
}

// FuzzUnpack ensures arbitrary wire data either fails cleanly or produces a
// message that can be inspected and re-packed without panicking.
func FuzzUnpack(f *testing.F) {
	q, _ := NewQuery(7, "example.com", TypeA)
	q.AddOPT(1232, true, 0, 0, []EDNSOption{{Code: EDNSOptionNSID, Data: []byte("x")}})
	wire, _ := q.Pack()
	f.Add(wire)
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0})
	for _, tc := range malformed {
		f.Add(tc.wire)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _ = useAll(b) })
}

func soaRData(t *testing.T, mname, rname string) []byte {
	t.Helper()
	b, err := EncodeName(nil, mname)
	if err != nil {
		t.Fatal(err)
	}
	r, err := EncodeName(nil, rname)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, r...)
	nums := make([]byte, 20)
	binary.BigEndian.PutUint32(nums[0:], 2024010101)
	b = append(b, nums...)
	return b
}

func TestRRTextRRSIGExcludesSignerFromSignature(t *testing.T) {
	signer, err := EncodeName(nil, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte{0, 1, 8, 2, 0, 0, 1, 44, 0, 0, 0, 2, 0, 0, 0, 1, 0, 7}, signer...)
	data = append(data, 1, 2, 3)
	raw, err := (&Message{Flags: FlagQR, Answers: []RR{{
		Name: "example.test", Type: TypeRRSIG, Class: ClassIN, Data: data}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := m.RRText(m.Answers[0]), "A 8 2 300 2 1 7 example.test AQID"; got != want {
		t.Errorf("RRText = %q, want %q", got, want)
	}
}

// The tag of a CAA comes from the network and may have any octet.
func TestCAATagIsEscaped(t *testing.T) {
	for tag, want := range map[string]string{
		"issue":   "issue",
		"\x1b[2J": "\\027[2J",
		"a\nb c":  "a\\010b\\032c",
		"":        "",
	} {
		data := append([]byte{0, byte(len(tag))}, tag+"ca.example"...)
		m := &Message{}
		if got, want := m.RRText(RR{Type: TypeCAA, Data: data}), "0 "+want+" \"ca.example\""; got != want {
			t.Errorf("RRText: %q, want %q", got, want)
		}
		if got := RDATAText(TypeCAA, data); strings.ContainsAny(got, "\x1b\n") || tag == "issue" && got != "0 issue \"ca.example\"" {
			t.Errorf("RDATAText: %q", got)
		}
	}
}

// Only A to Z have another case in DNS (RFC 4343).
func TestEqualNameIsASCII(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"WWW.Example.test", "www.example.TEST.", true}, {"a.test", "b.test", false},
		{"\u212a.test", "k.test", false}, {"É.test", "é.test", false}, // Kelvin sign
		{`\200.test`, `\201.test`, false}, {`\195\137.test`, `\195\169.test`, false},
		{`\065.test`, "a.test", true}, {`a\.b.test`, `A\046b.test`, true},
	} {
		if got := EqualName(tc.a, tc.b); got != tc.want {
			t.Errorf("%q and %q: %v", tc.a, tc.b, got)
		}
	}
}

// A name that does not end inside the RDATA is not part of the record.
func TestNamesStopAtRDLENGTH(t *testing.T) {
	wire := []byte("\x00\x0a\x04mail\x04test\x00")
	for typ, data := range map[uint16]int{TypeMX: 2 + 5 + 2, TypeCNAME: 6, TypeNS: 6} {
		off := 0
		if typ != TypeMX {
			off = 2
		}
		m := &Message{Wire: wire}
		if got := m.RRText(RR{Type: typ, Data: wire[off : off+data], DataOffset: off}); !strings.Contains(got, "<bad-name>") {
			t.Errorf("%s: %q", TypeName(typ), got)
		}
	}
}
