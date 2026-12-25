package validate

import (
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
)

// An attacker who withholds the proof about the DS must not turn what the zone above
// really signed into a secure answer for a name that it delegates.
func TestAnswerAboveADelegation(t *testing.T) {
	key := dnssec.NewSigner("k", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	sign := func(name string, typ uint16, data []byte) []dnsmsg.RR {
		set := &dnssec.RRset{Name: name, Type: typ, Class: 1, TTL: 60, Data: [][]byte{data}}
		sig, err := key.Sign(set, "x.test")
		if err != nil {
			t.Fatal(err)
		}
		return []dnsmsg.RR{{Name: name, Type: typ, Class: 1, TTL: 60, Data: data}, sig}
	}
	hash := func(name string) []byte {
		h, err := dnssec.NSEC3Hash(name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	// x.test has a wildcard and the delegation sub.x.test, which NSEC3 leaves out.
	proofsWith := func(alg, optOut byte, iterations uint16) (out []dnsmsg.RR) {
		n3 := func(owner, next string, types ...uint16) {
			data := append(append([]byte{alg, optOut, byte(iterations >> 8), byte(iterations), 0, 20}, hash(next)...), dnsmsg.TypeBitmap(types)...)
			out = append(out, sign(dnsmsg.LowerName(dnsmsg.Base32Hex(hash(owner)))+".x.test", dnsmsg.TypeNSEC3, data)...)
		}
		n3("x.test", "*.x.test", dnsmsg.TypeSOA, dnsmsg.TypeNS, dnsmsg.TypeDNSKEY, dnsmsg.TypeRRSIG)
		n3("*.x.test", "x.test", dnsmsg.TypeA, dnsmsg.TypeRRSIG)
		return out
	}
	proofs := func(optOut byte) []dnsmsg.RR { return proofsWith(1, optOut, 0) }
	nsec := func(name string, types ...uint16) []dnsmsg.RR {
		next, err := dnsmsg.PackName("zz.x.test")
		if err != nil {
			t.Fatal(err)
		}
		return sign(name, dnsmsg.TypeNSEC, append(next, dnsmsg.TypeBitmap(types)...))
	}
	wildcard := func(name string) []dnsmsg.RR {
		out := sign("*.x.test", dnsmsg.TypeA, []byte{192, 0, 2, 66})
		for i := range out {
			out[i].Name = name
		}
		return out
	}
	digest, _ := dnsmsg.DSDigest("sub.x.test", key.Key.Raw, 2)
	ds := sign("sub.x.test", dnsmsg.TypeDS, append([]byte{byte(key.Key.Tag >> 8), byte(key.Key.Tag), key.Key.Algorithm, 2}, digest...))
	anchors, err := ParseAnchors(dsText(key.Key, 2, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, name           string
		typ                  uint16
		answers, authorities []dnsmsg.RR
		dsProof              []dnsmsg.RR
		want                 Status
	}{
		{"opt-out wildcard, DS proof withheld", "sub.x.test", dnsmsg.TypeA, wildcard("sub.x.test"), proofs(1), nil, Bogus},
		{"the same below", "www.sub.x.test", dnsmsg.TypeA, wildcard("www.sub.x.test"), proofs(1), nil, Bogus},
		{"opt-out wildcard, DS proof given", "sub.x.test", dnsmsg.TypeA, wildcard("sub.x.test"), proofs(1), proofs(1), Insecure},
		{"wildcard without opt-out", "sub.x.test", dnsmsg.TypeA, wildcard("sub.x.test"), proofs(0), nil, Secure},
		// What this program does not compute may be good for others.
		{"wildcard, too many iterations", "sub.x.test", dnsmsg.TypeA, wildcard("sub.x.test"), proofsWith(1, 0, dnssec.MaxIterations+1), proofsWith(1, 0, dnssec.MaxIterations+1), Indeterminate},
		{"wildcard, unknown hash algorithm", "sub.x.test", dnsmsg.TypeA, wildcard("sub.x.test"), proofsWith(2, 0, 0), proofsWith(2, 0, 0), Indeterminate},
		{"no records, too many iterations", "x.test", dnsmsg.TypeTXT, nil, proofsWith(1, 0, dnssec.MaxIterations+1), nil, Indeterminate},
		{"no records, unknown hash algorithm", "x.test", dnsmsg.TypeTXT, nil, proofsWith(2, 0, 0), nil, Indeterminate},
		{"no records", "x.test", dnsmsg.TypeTXT, nil, proofs(0), nil, Secure},
		{"DS as the answer to ANY", "sub.x.test", dnsmsg.TypeANY, ds, nil, nil, Bogus},
		{"NSEC of the delegation", "sub.x.test", dnsmsg.TypeNSEC, nsec("sub.x.test", dnsmsg.TypeNS, dnsmsg.TypeDS, dnsmsg.TypeRRSIG, dnsmsg.TypeNSEC), nil, nil, Bogus},
		{"NSEC of a plain name", "www.x.test", dnsmsg.TypeNSEC, nsec("www.x.test", dnsmsg.TypeA, dnsmsg.TypeRRSIG, dnsmsg.TypeNSEC), nil, nil, Secure},
		{"empty ANY of a name with records", "www.x.test", dnsmsg.TypeANY, nil, nsec("www.x.test", dnsmsg.TypeA, dnsmsg.TypeRRSIG, dnsmsg.TypeNSEC), nil, Bogus},
	} {
		v := &Validator{Anchors: anchors, Ask: func(_, name string, typ uint16) (*dnsmsg.Message, error) {
			m := &dnsmsg.Message{Flags: dnsmsg.FlagQR | dnsmsg.FlagAA, Questions: []dnsmsg.Question{{Name: name, Type: typ, Class: 1}}}
			switch {
			case typ == dnsmsg.TypeDNSKEY && name == "x.test":
				m.Answers = sign("x.test", typ, key.Key.Raw)
			case typ == dnsmsg.TypeDS:
				m.Authorities = c.dsProof
			case typ == c.typ:
				m.Answers, m.Authorities = c.answers, c.authorities
			}
			return m, nil
		}}
		if a := v.Validate(c.name, c.typ); a.Status != c.want {
			t.Errorf("%s: %s (%s), want %s", c.what, a.Status, a.Reason, c.want)
		}
	}
}
