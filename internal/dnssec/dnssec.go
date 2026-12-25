// Package dnssec verifies signatures and proofs of non-existence (RFC 4034,
// RFC 4035, RFC 5155). It does no I/O: internal/validate follows the chain of
// trust and internal/zonecheck checks whole zones on top of it.
package dnssec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256" // hashes used through crypto.Hash
	_ "crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Key is a DNSKEY record.
type Key struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	Public    []byte
	Tag       uint16
	Raw       []byte
}

// DNSKEY flags (RFC 4034 section 2.1.1, RFC 5011 section 3).
const (
	FlagZone   = 0x0100
	FlagRevoke = 0x0080
	FlagSEP    = 0x0001
)

// ParseKey reads DNSKEY or CDNSKEY RDATA.
func ParseKey(data []byte) (Key, error) {
	if len(data) < 5 {
		return Key{}, dnsmsg.ErrTruncated
	}
	return Key{binary.BigEndian.Uint16(data), data[2], data[3], data[4:], dnsmsg.KeyTag(data), data}, nil
}

// Usable reports whether the key may verify signatures of the zone.
func (k Key) Usable() bool { return k.Flags&FlagZone != 0 && k.Protocol == 3 }

// SEP reports whether the key is marked as a key-signing key.
func (k Key) SEP() bool { return k.Flags&FlagSEP != 0 }

// Revoked reports whether the key was revoked (RFC 5011 section 2.1).
func (k Key) Revoked() bool { return k.Flags&FlagRevoke != 0 }

func (k Key) String() string {
	return fmt.Sprintf("%s/%d", dnsmsg.AlgorithmName(k.Algorithm), k.Tag)
}

// Bits is the size of the key, or 0 when it cannot be read.
func (k Key) Bits() int {
	switch k.Algorithm {
	case 5, 7, 8, 10:
		if _, n, err := rsaParts(k.Public); err == nil {
			return n.BitLen()
		}
		return 0
	}
	return map[uint8]int{13: 256, 14: 384, 15: 256, 16: 456}[k.Algorithm]
}

// Supported reports whether signatures of the algorithm can be verified here.
// Resolvers treat zones signed only with others that they do not know as unsigned
// (RFC 4035 section 5.2); here that only means that nothing can be said.
func Supported(algorithm uint8) bool {
	switch algorithm {
	case 5, 7, 8, 10, 13, 14, 15:
		return true
	}
	return false
}

// Verifiable reports whether signatures made with the key can be verified here:
// the standard library also refuses RSA exponents of more than 31 bits.
func (k Key) Verifiable() bool {
	if !Supported(k.Algorithm) {
		return false
	}
	switch k.Algorithm {
	case 5, 7, 8, 10:
		_, err := rsaKey(k.Public)
		return !errors.Is(err, ErrUnsupported)
	}
	return true
}

// MayVouch reports whether a DS refers to the key with a digest that is not
// supported here, so that nothing can be said about it.
func MayVouch(ds [][]byte, k Key) bool {
	for _, d := range ds {
		if len(d) < 5 || binary.BigEndian.Uint16(d) != k.Tag || d[2] != k.Algorithm {
			continue
		}
		if _, known := dnsmsg.DSMatches(".", d, k.Raw); !known {
			return true
		}
	}
	return false
}

// ActiveDS leaves out the SHA-1 records of a DS set that also has SHA-2, which a
// validator should not follow: otherwise whoever can forge a SHA-1 digest would
// get around the better one. RFC 4509 section 3 says so about SHA-256; SHA-384 is
// treated in the same way.
func ActiveDS(ds [][]byte) [][]byte {
	better := slices.ContainsFunc(ds, func(d []byte) bool { return len(d) > 4 && (d[3] == 2 || d[3] == 4) && Supported(d[2]) })
	if !better {
		return ds
	}
	var out [][]byte
	for _, d := range ds {
		if len(d) > 4 && d[3] != 1 {
			out = append(out, d)
		}
	}
	return out
}

// Sig is an RRSIG record.
type Sig struct {
	Covered    uint16
	Algorithm  uint8
	Labels     uint8
	OrigTTL    uint32
	Expiration uint32
	Inception  uint32
	Tag        uint16
	Signer     string
	Signature  []byte
	TTL        uint32 // of the RRSIG itself
	head       []byte // RDATA up to the signature, canonical
}

// ParseSig reads RRSIG RDATA that is not compressed.
func ParseSig(data []byte) (Sig, error) {
	if len(data) < 19 {
		return Sig{}, dnsmsg.ErrTruncated
	}
	signer, n, err := dnsmsg.DecodeName(data, 18)
	if err != nil {
		return Sig{}, err
	}
	head, err := dnsmsg.EncodeName(append([]byte(nil), data[:18]...), dnsmsg.LowerName(signer))
	be := binary.BigEndian
	return Sig{
		Covered: be.Uint16(data), Algorithm: data[2], Labels: data[3], OrigTTL: be.Uint32(data[4:]),
		Expiration: be.Uint32(data[8:]), Inception: be.Uint32(data[12:]), Tag: be.Uint16(data[16:]),
		Signer: dnsmsg.LowerName(signer), Signature: data[n:], head: head,
	}, err
}

// Expires is when the signature stops being valid.
func (s Sig) Expires() time.Time { return time.Unix(int64(s.Expiration), 0).UTC() }

func (s Sig) String() string {
	return fmt.Sprintf("%s/%d", dnsmsg.AlgorithmName(s.Algorithm), s.Tag)
}

// CheckTime tells whether now is within the validity period, with the serial
// arithmetic of RFC 4034 section 3.1.5.
func (s Sig) CheckTime(now time.Time) error {
	t := uint32(now.Unix())
	if int32(t-s.Expiration) > 0 {
		return fmt.Errorf("signature expired on %s", s.Expires().Format(time.RFC3339))
	}
	if int32(s.Inception-t) > 0 {
		return fmt.Errorf("signature is only valid from %s", time.Unix(int64(s.Inception), 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// RRset is the records of one name and type, with their signatures.
type RRset struct {
	Name  string // lowercase
	Type  uint16
	Class uint16
	TTL   uint32
	Data  [][]byte // not compressed
	Sigs  []Sig
}

func (s *RRset) String() string { return s.Name + " " + dnsmsg.TypeName(s.Type) }

// Group turns records into RRsets, in order of appearance. RDATA must not be
// compressed. Signatures without records are returned in a set without Data.
func Group(rrs []dnsmsg.RR) ([]*RRset, error) {
	type id struct {
		name string
		typ  uint16
	}
	sets := map[id]*RRset{}
	var out []*RRset
	get := func(rr dnsmsg.RR, typ uint16) *RRset {
		k := id{dnsmsg.LowerName(rr.Name), typ}
		if sets[k] == nil {
			sets[k] = &RRset{Name: k.name, Type: typ, Class: rr.Class, TTL: rr.TTL}
			out = append(out, sets[k])
		}
		return sets[k]
	}
	for _, rr := range rrs {
		switch rr.Type {
		case dnsmsg.TypeOPT, dnsmsg.TypeTSIG:
		case dnsmsg.TypeRRSIG:
			sig, err := ParseSig(rr.Data)
			if err != nil {
				return nil, fmt.Errorf("RRSIG of %s: %w", rr.Name, err)
			}
			sig.TTL = rr.TTL
			set := get(rr, sig.Covered)
			set.Sigs = append(set.Sigs, sig)
		default:
			set := get(rr, rr.Type)
			if len(set.Data) == 0 {
				set.TTL = rr.TTL
			}
			set.Data = append(set.Data, rr.Data)
		}
	}
	return out, nil
}

// Sets is Group for a section of a message.
func Sets(m *dnsmsg.Message, section []dnsmsg.RR) ([]*RRset, error) {
	rrs := make([]dnsmsg.RR, 0, len(section))
	for _, rr := range section {
		if rr.Type == dnsmsg.TypeOPT {
			continue
		}
		data, err := m.Expand(rr)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", rr.Name, dnsmsg.TypeName(rr.Type), err)
		}
		rr.Data = data
		rrs = append(rrs, rr)
	}
	return Group(rrs)
}

// LabelCount is the number of labels as an RRSIG counts them, without the root
// and a leading wildcard.
func LabelCount(name string) int {
	l := dnsmsg.Labels(name)
	if len(l) > 0 && l[0] == "*" {
		return len(l) - 1
	}
	return len(l)
}

// Expanded reports whether the signature shows that the set comes from a
// wildcard, and which one.
func (s *RRset) Expanded(sig Sig) (wildcard string, ok bool) {
	labels := dnsmsg.Labels(s.Name)
	if int(sig.Labels) >= LabelCount(s.Name) {
		return "", false
	}
	return strings.Join(append([]string{"*"}, labels[len(labels)-int(sig.Labels):]...), "."), true
}

// ErrUnsupported means that the algorithm is not implemented here, so nothing
// can be said about the signature.
var ErrUnsupported = errors.New("algorithm not supported")

// MaxVerify bounds the signatures verified for one set. Real sets need one or
// two; a hostile zone can offer hundreds of thousands (CVE-2023-50387).
const MaxVerify = 32

// ErrTooMany means that MaxVerify attempts were not enough.
var ErrTooMany = errors.New("too many signatures and keys to verify")

// Verify checks sig over the set with key. It does not look at dates.
func (s *RRset) Verify(sig Sig, key Key) error {
	if sig.Tag != key.Tag || sig.Algorithm != key.Algorithm {
		return fmt.Errorf("signature is from key %s, not %s", sig, key)
	}
	if !key.Usable() {
		return errors.New("the key is not a zone key")
	}
	if int(sig.Labels) > LabelCount(s.Name) {
		return errors.New("the signature has more labels than the name (RFC 4035 section 5.3.1)")
	}
	data, err := s.signedData(sig)
	if err != nil {
		return err
	}
	return verify(key, data, sig.Signature)
}

func (s *RRset) signedData(sig Sig) ([]byte, error) {
	owner := s.Name
	if w, ok := s.Expanded(sig); ok {
		owner = w
	}
	head, err := dnsmsg.EncodeName(nil, owner)
	if err != nil {
		return nil, err
	}
	head = binary.BigEndian.AppendUint16(head, s.Type)
	head = binary.BigEndian.AppendUint16(head, s.Class)
	head = binary.BigEndian.AppendUint32(head, sig.OrigTTL)
	canon := make([][]byte, len(s.Data))
	for i, d := range s.Data {
		if canon[i], err = dnsmsg.CanonicalRDATA(s.Type, d); err != nil {
			return nil, err
		}
	}
	sort.Slice(canon, func(i, j int) bool { return bytes.Compare(canon[i], canon[j]) < 0 })
	out := append([]byte(nil), sig.head...)
	for i, d := range canon {
		if i > 0 && bytes.Equal(d, canon[i-1]) {
			continue
		}
		out = append(out, head...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(d)))
		out = append(out, d...)
	}
	return out, nil
}

// rsaParts reads the exponent and the modulus of a key.
func rsaParts(b []byte) (e, n *big.Int, err error) {
	bad := errors.New("malformed RSA key")
	if len(b) < 3 {
		return nil, nil, bad
	}
	size, off := int(b[0]), 1
	if size == 0 {
		size, off = int(binary.BigEndian.Uint16(b[1:])), 3
	}
	if size == 0 || off+size >= len(b) {
		return nil, nil, bad
	}
	return new(big.Int).SetBytes(b[off : off+size]), new(big.Int).SetBytes(b[off+size:]), nil
}

func rsaKey(b []byte) (*rsa.PublicKey, error) {
	e, n, err := rsaParts(b)
	if err != nil {
		return nil, err
	}
	if e.BitLen() > 31 {
		return nil, fmt.Errorf("RSA exponent of %d bits: %w", e.BitLen(), ErrUnsupported)
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func verify(key Key, data, sig []byte) error {
	bad := errors.New("the signature does not match the data")
	sum := func(h crypto.Hash) []byte { w := h.New(); w.Write(data); return w.Sum(nil) }
	switch key.Algorithm {
	case 5, 7, 8, 10:
		pub, err := rsaKey(key.Public)
		if err != nil {
			return err
		}
		h := map[uint8]crypto.Hash{5: crypto.SHA1, 7: crypto.SHA1, 8: crypto.SHA256, 10: crypto.SHA512}[key.Algorithm]
		if rsa.VerifyPKCS1v15(pub, h, sum(h), sig) != nil {
			return bad
		}
		return nil
	case 13, 14:
		curve, h, size := elliptic.P256(), crypto.SHA256, 32
		if key.Algorithm == 14 {
			curve, h, size = elliptic.P384(), crypto.SHA384, 48
		}
		if len(key.Public) != 2*size {
			return errors.New("malformed ECDSA key")
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(key.Public[:size]), Y: new(big.Int).SetBytes(key.Public[size:])}
		if len(sig) != 2*size || !ecdsa.Verify(pub, sum(h), new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])) {
			return bad
		}
		return nil
	case 15:
		if len(key.Public) != ed25519.PublicKeySize {
			return errors.New("malformed Ed25519 key")
		}
		if !ed25519.Verify(key.Public, data, sig) {
			return bad
		}
		return nil
	}
	return fmt.Errorf("%s: %w", dnsmsg.AlgorithmName(key.Algorithm), ErrUnsupported)
}

// Compare orders names canonically (RFC 4034 section 6.1).
func Compare(a, b string) int {
	x, y := dnsmsg.Labels(dnsmsg.LowerName(a)), dnsmsg.Labels(dnsmsg.LowerName(b))
	for i := 1; i <= len(x) && i <= len(y); i++ {
		p, _ := dnsmsg.Unescape(x[len(x)-i])
		q, _ := dnsmsg.Unescape(y[len(y)-i])
		if c := bytes.Compare(p, q); c != 0 {
			return c
		}
	}
	return len(x) - len(y)
}

// NSEC3Hash hashes a name (RFC 5155 section 5).
func NSEC3Hash(name string, salt []byte, iterations uint16) ([]byte, error) {
	wire, err := dnsmsg.EncodeName(nil, dnsmsg.LowerName(name))
	if err != nil {
		return nil, err
	}
	h := sha1.Sum(append(wire, salt...))
	for i := 0; i < int(iterations); i++ {
		h = sha1.Sum(append(h[:], salt...))
	}
	return h[:], nil
}
