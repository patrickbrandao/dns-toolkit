package dnssec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"dnstoolkit/internal/dnsmsg"
)

// Denial is one NSEC or NSEC3 record, whose signature the caller verified.
type Denial struct {
	Owner string // lowercase
	Next  string // NSEC: next name, lowercase
	Types map[uint16]bool

	// NSEC3 only.
	Hash, NextHash []byte
	Salt           []byte
	Iterations     uint16
	Algorithm      uint8
	OptOut         bool
}

// ParseDenial reads NSEC or NSEC3 RDATA.
func ParseDenial(typ uint16, owner string, data []byte) (Denial, error) {
	d := Denial{Owner: dnsmsg.LowerName(owner), Types: map[uint16]bool{}}
	if err := dnsmsg.CheckRDATA(typ, data); err != nil {
		return d, err
	}
	var bitmap []byte
	if typ == dnsmsg.TypeNSEC {
		next, n, err := dnsmsg.DecodeName(data, 0)
		if err != nil {
			return d, err
		}
		d.Next, bitmap = dnsmsg.LowerName(next), data[n:]
	} else {
		d.Algorithm, d.OptOut, d.Iterations = data[0], data[1]&1 != 0, binary.BigEndian.Uint16(data[2:])
		salt := 5 + int(data[4])
		d.Salt = data[5:salt]
		end := salt + 1 + int(data[salt])
		d.NextHash, bitmap = data[salt+1:end], data[end:]
		labels := dnsmsg.Labels(d.Owner)
		if len(labels) == 0 {
			return d, errors.New("the owner of an NSEC3 is the root, not a hash")
		}
		var err error
		if d.Hash, err = dnsmsg.ParseBase32Hex(labels[0]); err != nil {
			return d, fmt.Errorf("the owner of an NSEC3 is not a hash: %w", err)
		}
	}
	for _, t := range dnsmsg.BitmapTypes(bitmap) {
		d.Types[t] = true
	}
	return d, nil
}

// Covers reports whether name falls strictly between the NSEC's owner and next
// name; the last one of a zone points back to the apex.
func (d Denial) Covers(name string) bool {
	if Compare(d.Owner, d.Next) < 0 {
		return Compare(d.Owner, name) < 0 && Compare(name, d.Next) < 0
	}
	return Compare(d.Owner, name) < 0 || Compare(name, d.Next) < 0
}

// CoversHash is Covers for NSEC3.
func (d Denial) CoversHash(h []byte) bool {
	if bytes.Compare(d.Hash, d.NextHash) < 0 {
		return bytes.Compare(d.Hash, h) < 0 && bytes.Compare(h, d.NextHash) < 0
	}
	return bytes.Compare(d.Hash, h) < 0 || bytes.Compare(h, d.NextHash) < 0
}

// Proof is what a set of denial records proves about a name.
type Proof struct {
	Text string // how it was proved
	// OptOut means that an unsigned delegation may exist there (RFC 5155 section 6).
	OptOut bool
	// Cut means that the name is a delegation without DS.
	Cut bool
	// NoName means that the name does not exist.
	NoName bool
}

var (
	errNoProof = errors.New("the NSEC/NSEC3 records do not prove it")
	errMixed   = fmt.Errorf("NSEC3 records with an unknown hash algorithm or over %d iterations: %w", MaxIterations, ErrUnsupported)
	errParams  = errors.New("NSEC3 records with too many different parameters")
)

// MaxIterations is the highest NSEC3 iteration count this package computes;
// validators refuse far lower values (RFC 9276 section 3.2). It is a limit of
// this package, so more than that is ErrUnsupported and not a broken proof.
const MaxIterations = 2500

// maxParams bounds the different NSEC3 parameters in one answer: a zone has one
// chain, or two during a change, and each costs its own hashes.
const maxParams = 2

type hashKey struct {
	name, salt string
	iterations uint16
}

// hasher remembers the hashes made for one proof, so that the work does not grow
// with the number of records, which a hostile zone chooses (CVE-2023-50868).
type hasher map[hashKey][]byte

// hash is nil for a name that cannot be encoded.
func (h hasher) hash(name string, d Denial) []byte {
	k := hashKey{name, string(d.Salt), d.Iterations}
	sum, done := h[k]
	if !done {
		sum, _ = NSEC3Hash(name, d.Salt, d.Iterations)
		h[k] = sum
	}
	return sum
}

func tooManyParams(ds []Denial) bool {
	seen := map[hashKey]bool{}
	for _, d := range ds {
		if d.Hash != nil {
			seen[hashKey{salt: string(d.Salt), iterations: d.Iterations}] = true
		}
	}
	return len(seen) > maxParams
}

func ancestor(name string, labels int) string {
	l := dnsmsg.Labels(name)
	if labels == 0 {
		return "."
	}
	return strings.Join(l[len(l)-labels:], ".")
}

func child(label, parent string) string {
	if parent == "." {
		return label
	}
	return label + "." + parent
}

// Prove looks for a proof that name does not exist, or that it has no records
// of qtype. Records of other zones must have been left out.
func Prove(ds []Denial, name string, qtype uint16) (Proof, error) {
	name = dnsmsg.LowerName(name)
	if tooManyParams(ds) {
		return Proof{}, errParams
	}
	var nsec, nsec3 []Denial
	for _, d := range ds {
		if d.Hash == nil {
			nsec = append(nsec, d)
		} else if d.Algorithm == 1 && d.Iterations <= MaxIterations {
			nsec3 = append(nsec3, d)
		} else {
			return Proof{}, errMixed
		}
	}
	if len(nsec) > 0 {
		if p, err := proveNSEC(nsec, name, qtype); err == nil {
			return p, nil
		}
	}
	if len(nsec3) > 0 {
		return proveNSEC3(nsec3, name, qtype)
	}
	return Proof{}, errNoProof
}

// absent checks the bitmap of a record that matches the name.
func absent(d Denial, qtype uint16) (cut bool, err error) {
	if d.Types[qtype] {
		return false, fmt.Errorf("the denial record of %s lists %s", d.Owner, dnsmsg.TypeName(qtype))
	}
	if d.Types[dnsmsg.TypeCNAME] {
		return false, fmt.Errorf("the denial record of %s lists CNAME", d.Owner)
	}
	if qtype == dnsmsg.TypeANY {
		for t := range d.Types {
			if t != dnsmsg.TypeRRSIG && t != dnsmsg.TypeNSEC {
				return false, fmt.Errorf("the denial record of %s lists %s", d.Owner, dnsmsg.TypeName(t))
			}
		}
	}
	cut = d.Types[dnsmsg.TypeNS] && !d.Types[dnsmsg.TypeSOA]
	if cut && qtype != dnsmsg.TypeDS {
		return false, fmt.Errorf("the denial record of %s comes from the parent zone", d.Owner)
	}
	if qtype == dnsmsg.TypeDS && d.Types[dnsmsg.TypeSOA] && d.Owner != "." {
		return false, fmt.Errorf("the denial record of %s comes from the child zone", d.Owner)
	}
	return cut, nil
}

func proveNSEC(ds []Denial, name string, qtype uint16) (Proof, error) {
	for _, d := range ds {
		if d.Owner == name {
			cut, err := absent(d, qtype)
			return Proof{Text: "NSEC of " + name, Cut: cut}, err
		}
	}
	for _, d := range ds {
		if !d.Covers(name) {
			continue
		}
		// A record of a parent or of a name above a delegation says nothing
		// about what is below it (RFC 6840 section 4.1).
		if d.Types[dnsmsg.TypeDNAME] || d.Types[dnsmsg.TypeNS] && !d.Types[dnsmsg.TypeSOA] {
			if dnsmsg.SubdomainOf(name, d.Owner) {
				continue
			}
		}
		if dnsmsg.SubdomainOf(d.Next, name) {
			return Proof{Text: "NSEC of " + d.Owner + ", empty non-terminal"}, nil
		}
		wild := child("*", enclosing(name, d))
		for _, w := range ds {
			if w.Owner == wild {
				if _, err := absent(w, qtype); err != nil {
					return Proof{}, err
				}
				return Proof{Text: "NSEC of " + d.Owner + " and of the wildcard " + wild}, nil
			}
			if w.Covers(wild) {
				return Proof{Text: "NSEC of " + d.Owner + " and " + w.Owner, NoName: true}, nil
			}
		}
		return Proof{}, fmt.Errorf("nothing proves that the wildcard %s does not apply", wild)
	}
	return Proof{}, errNoProof
}

// enclosing is the longest existing ancestor of name that d shows.
func enclosing(name string, d Denial) string {
	best := 0
	for _, other := range []string{d.Owner, d.Next} {
		for n := len(dnsmsg.Labels(name)); n > best; n-- {
			if dnsmsg.SubdomainOf(other, ancestor(name, n)) {
				best = n
			}
		}
	}
	return ancestor(name, best)
}

func proveNSEC3(ds []Denial, name string, qtype uint16) (Proof, error) {
	hashes := hasher{}
	match := func(n string) *Denial {
		for i, d := range ds {
			if h := hashes.hash(n, d); h != nil && bytes.Equal(h, d.Hash) {
				return &ds[i]
			}
		}
		return nil
	}
	covering := func(n string) *Denial {
		for i, d := range ds {
			if h := hashes.hash(n, d); h != nil && d.CoversHash(h) {
				return &ds[i]
			}
		}
		return nil
	}
	if d := match(name); d != nil {
		cut, err := absent(*d, qtype)
		return Proof{Text: "NSEC3 of " + name, Cut: cut}, err
	}
	labels := len(dnsmsg.Labels(name))
	for n := labels - 1; n >= 0; n-- {
		enc := match(ancestor(name, n))
		if enc == nil {
			continue
		}
		if enc.Types[dnsmsg.TypeDNAME] || enc.Types[dnsmsg.TypeNS] && !enc.Types[dnsmsg.TypeSOA] {
			return Proof{}, fmt.Errorf("the closest encloser %s is a delegation or a DNAME", ancestor(name, n))
		}
		closer := covering(ancestor(name, n+1))
		if closer == nil {
			return Proof{}, fmt.Errorf("nothing covers %s", ancestor(name, n+1))
		}
		text := "NSEC3, closest encloser " + ancestor(name, n)
		if qtype == dnsmsg.TypeDS && closer.OptOut {
			return Proof{Text: text + ", opt-out", OptOut: true}, nil
		}
		wild := child("*", ancestor(name, n))
		if w := match(wild); w != nil {
			if _, err := absent(*w, qtype); err != nil {
				return Proof{}, err
			}
			return Proof{Text: text + " and the wildcard " + wild, OptOut: closer.OptOut}, nil
		}
		if covering(wild) == nil {
			return Proof{}, fmt.Errorf("nothing proves that the wildcard %s does not apply", wild)
		}
		return Proof{Text: text, OptOut: closer.OptOut, NoName: true}, nil
	}
	return Proof{}, errNoProof
}

// ProveExpansion checks that name itself does not exist and that wildcard is
// the one below its closest encloser, which allows an answer expanded from it
// (RFC 4035 section 5.3.4, RFC 4592 section 3.3.1, RFC 5155 section 8.8). With
// optOut the name may still be an unsigned delegation (RFC 5155 section 6), so the
// answer is not secure (section 9.2).
func ProveExpansion(ds []Denial, name, wildcard string) (optOut bool, err error) {
	if tooManyParams(ds) {
		return false, errParams
	}
	hashes := hasher{}
	closest := strings.TrimPrefix(wildcard, "*.")
	n := len(dnsmsg.Labels(closest))
	if wildcard == "*" {
		n = 0
	}
	for _, d := range ds {
		if d.Hash == nil {
			// The NSEC also shows the closest existing ancestor of name. When
			// it is below the parent of wildcard, the wildcard does not apply.
			if d.Covers(name) && enclosing(name, d) == ancestor(name, n) {
				return false, nil
			}
			continue
		}
		if d.Algorithm != 1 || d.Iterations > MaxIterations {
			return false, errMixed
		}
		if h := hashes.hash(ancestor(name, n+1), d); h != nil && d.CoversHash(h) {
			return d.OptOut, nil
		}
	}
	return false, fmt.Errorf("nothing proves that %s does not exist, so the wildcard may not apply", name)
}
