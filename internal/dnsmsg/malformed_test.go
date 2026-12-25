package dnsmsg

import (
	"bytes"
	"testing"
)

// packet has the given counts of questions, answers, authorities and additional
// records, and then body.
func packet(qd, an, ns, ar byte, body ...[]byte) []byte {
	b := []byte{0, 7, 0x81, 0x80, 0, qd, 0, an, 0, ns, 0, ar}
	return append(b, bytes.Join(body, nil)...)
}

// record has the root as owner.
func record(typ uint16, data ...byte) []byte { return sized(typ, len(data), data...) }

// sized says that there are n bytes of data, whatever there is.
func sized(typ uint16, n int, data ...byte) []byte {
	return append([]byte{0, byte(typ >> 8), byte(typ), 0, 1, 0, 0, 0, 60, byte(n >> 8), byte(n)}, data...)
}

// malformed was written by hand: what a hostile or broken server could send.
// FuzzUnpack starts from it too. ok is for messages that can be read although
// one record in them makes no sense.
var malformed = []struct {
	name string
	wire []byte
	ok   bool
}{
	{"empty", nil, false},
	{"half a header", []byte{0, 7, 0x81, 0x80, 0, 1}, false},
	{"header only, no questions", packet(0, 0, 0, 0), true},
	{"question that is not there", packet(1, 0, 0, 0), false},
	{"question without class", packet(1, 0, 0, 0, []byte{0, 0, 1}), false},
	{"65535 answers that are not there", []byte{0, 7, 0x81, 0x80, 0, 0, 0xff, 0xff, 0, 0, 0, 0}, false},
	{"pointer to itself", packet(1, 0, 0, 0, []byte{0xc0, 12, 0, 1, 0, 1}), false},
	{"pointers to each other", packet(1, 0, 0, 0, []byte{0xc0, 14, 0xc0, 12, 0, 1, 0, 1}), false},
	{"pointer forward", packet(1, 0, 0, 0, []byte{0xc0, 18, 0, 1, 0, 1, 1, 'a', 0}), false},
	{"pointer past the end", packet(1, 0, 0, 0, []byte{0xff, 0xff, 0, 1, 0, 1}), false},
	{"half a pointer", packet(1, 0, 0, 0, []byte{0xc0}), false},
	{"label type 0x40", packet(1, 0, 0, 0, []byte{0x41, 'a', 0, 0, 1, 0, 1}), false},
	{"label type 0x80", packet(1, 0, 0, 0, []byte{0x81, 'a', 0, 0, 1, 0, 1}), false},
	{"label past the end", packet(1, 0, 0, 0, []byte{63, 'a'}), false},
	{"name without end", packet(1, 0, 0, 0, []byte{1, 'a', 1, 'b'}), false},
	{"name of 260 bytes", packet(1, 0, 0, 0, bytes.Repeat(append([]byte{63}, bytes.Repeat([]byte{'a'}, 63)...), 4), []byte{3, 'a', 'a', 'a', 0, 0, 1, 0, 1}), false},
	{"label with a dot, a backslash and a zero", packet(1, 0, 0, 0, []byte{3, '.', '\\', 0, 0, 0, 1, 0, 1}), true},
	{"record cut in the header", packet(0, 1, 0, 0, []byte{0, 0, 1, 0, 1, 0, 0}), false},
	{"data past the end", packet(0, 1, 0, 0, sized(TypeA, 4, 1, 2)), false},
	{"data of 65535 bytes", packet(0, 1, 0, 0, sized(TypeTXT, 65535, 1, 'a')), false},
	{"A of 3 bytes", packet(0, 1, 0, 0, record(TypeA, 1, 2, 3)), true},
	{"AAAA without data", packet(0, 1, 0, 0, record(TypeAAAA)), true},
	{"MX without a name", packet(0, 1, 0, 0, record(TypeMX, 0, 10)), true},
	{"CNAME that ends in its middle", packet(0, 1, 0, 0, record(TypeCNAME, 5, 'a')), true},
	{"CNAME that points to its own data", packet(0, 1, 0, 0, record(TypeCNAME, 0xc0, 23)), true},
	{"SOA with one name", packet(0, 0, 1, 0, record(TypeSOA, 0)), true},
	{"SOA without its numbers", packet(0, 0, 1, 0, record(TypeSOA, 0, 0, 0, 0, 0, 1)), true},
	{"TXT string longer than the data", packet(0, 1, 0, 0, record(TypeTXT, 200, 'a')), true},
	{"NAPTR cut in its strings", packet(0, 1, 0, 0, record(TypeNAPTR, 0, 1, 0, 1, 1, 'u', 9)), true},
	{"CAA with a tag past the end", packet(0, 1, 0, 0, record(TypeCAA, 0, 9, 'i')), true},
	{"RRSIG without signer", packet(0, 1, 0, 0, record(TypeRRSIG, 0, 1, 13, 2)), true},
	{"DNSKEY of 3 bytes", packet(0, 1, 0, 0, record(TypeDNSKEY, 1, 1, 3)), true},
	{"DS without digest", packet(0, 1, 0, 0, record(TypeDS, 0, 1, 13, 2)), true},
	{"NSEC with an empty window", packet(0, 0, 1, 0, record(TypeNSEC, 0, 0, 0)), true},
	{"NSEC with a window of 33 bytes", packet(0, 0, 1, 0, record(TypeNSEC, append([]byte{0, 0, 33}, bytes.Repeat([]byte{255}, 33)...)...)), true},
	{"NSEC with windows out of order", packet(0, 0, 1, 0, record(TypeNSEC, 0, 1, 1, 0x40, 0, 1, 0x40)), true},
	{"NSEC3 with a salt past the end", packet(0, 0, 1, 0, record(TypeNSEC3, 1, 0, 0, 1, 200, 1)), true},
	{"SVCB keys out of order", packet(0, 1, 0, 0, record(TypeSVCB, 0, 1, 0, 0, 3, 0, 2, 0, 53, 0, 1, 0, 3, 2, 'h', '2')), true},
	{"SVCB value past the end", packet(0, 1, 0, 0, record(TypeSVCB, 0, 1, 0, 0, 1, 0, 9, 2)), true},
	{"HTTPS mandatory of odd length", packet(0, 1, 0, 0, record(TypeHTTPS, 0, 1, 0, 0, 0, 0, 1, 0)), true},
	{"OPT with an option past the end", packet(0, 0, 0, 1, record(TypeOPT, 0, 10, 0, 200, 1)), true},
	{"OPT with half an option", packet(0, 0, 0, 1, record(TypeOPT, 0, 10, 0)), true},
	{"two OPT", packet(0, 0, 0, 2, record(TypeOPT), record(TypeOPT)), true},
	{"OPT among the answers", packet(0, 1, 0, 0, record(TypeOPT)), true},
	{"client subnet without address", packet(0, 0, 0, 1, record(TypeOPT, 0, 8, 0, 3, 0, 9, 255)), true},
	{"bytes after the message", packet(0, 0, 0, 0, []byte{1, 2, 3}), true},
}

func TestMalformed(t *testing.T) {
	for _, tc := range malformed {
		if err := useAll(tc.wire); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// useAll reads a packet and calls everything that looks inside its records.
func useAll(b []byte) error {
	m, err := Unpack(b)
	if err != nil {
		return err
	}
	_ = m.String()
	_ = m.ExtRcode()
	_, _ = m.SubnetScope()
	_ = m.ResponseIssues("example.com", TypeA)
	if opt, ok := m.OPT(); ok {
		_, _ = ParseOPT(opt)
	}
	for _, rr := range append(append(append([]RR{}, m.Answers...), m.Authorities...), m.Additionals...) {
		_ = m.RRText(rr)
		_, _ = m.ParseSOA(rr)
		_, _ = ParseRRSIG(rr)
		if data, err := m.Expand(rr); err == nil {
			_ = RDATAText(rr.Type, data)
			_, _ = CanonicalRDATA(rr.Type, data)
			_ = CheckRDATA(rr.Type, data)
			_ = BitmapTypes(data)
		}
	}
	_, _ = m.Pack()
	return nil
}
