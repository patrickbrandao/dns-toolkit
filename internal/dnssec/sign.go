package dnssec

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Signer signs zones with one Ed25519 key, for the lab and for tests. Real
// zones need key management, which this project does not do.
type Signer struct {
	private ed25519.PrivateKey
	Key     Key
	From    time.Time
	To      time.Time
}

// NewSigner derives the key from seed, so that a lab always has the same one.
func NewSigner(seed string, from, to time.Time) *Signer {
	sum := sha256.Sum256([]byte(seed))
	private := ed25519.NewKeyFromSeed(sum[:])
	raw := append([]byte{1, 1, 3, 15}, private.Public().(ed25519.PublicKey)...)
	key, _ := ParseKey(raw)
	return &Signer{private, key, from, to}
}

// WithFlags is the same key with other flags, and so with another tag: FlagZone makes it
// a ZSK, and FlagZone|FlagSEP|FlagRevoke a KSK that was revoked (RFC 5011).
func (s *Signer) WithFlags(flags uint16) *Signer {
	out := *s
	out.Key, _ = ParseKey(append([]byte{byte(flags >> 8), byte(flags)}, s.Key.Raw[2:]...))
	return &out
}

// Sign returns the RRSIG of a set, whose Data must not be compressed.
func (s *Signer) Sign(set *RRset, zone string) (dnsmsg.RR, error) {
	b := binary.BigEndian.AppendUint16(nil, set.Type)
	b = append(b, s.Key.Algorithm, byte(LabelCount(set.Name)))
	b = binary.BigEndian.AppendUint32(b, set.TTL)
	b = binary.BigEndian.AppendUint32(b, uint32(s.To.Unix()))
	b = binary.BigEndian.AppendUint32(b, uint32(s.From.Unix()))
	b = binary.BigEndian.AppendUint16(b, s.Key.Tag)
	b, err := dnsmsg.EncodeName(b, dnsmsg.LowerName(zone))
	if err != nil {
		return dnsmsg.RR{}, err
	}
	sig, err := ParseSig(append(b[:len(b):len(b)], 0))
	if err != nil {
		return dnsmsg.RR{}, err
	}
	data, err := set.signedData(sig)
	if err != nil {
		return dnsmsg.RR{}, err
	}
	return dnsmsg.RR{Name: set.Name, Type: dnsmsg.TypeRRSIG, Class: set.Class, TTL: set.TTL,
		Data: append(b, ed25519.Sign(s.private, data)...)}, nil
}

// SignZone adds the DNSKEY, NSEC and RRSIG records to a zone. Delegations and
// what is below them are left unsigned, as RFC 4035 section 2 requires.
func (s *Signer) SignZone(zone string, rrs []dnsmsg.RR, negativeTTL uint32) ([]dnsmsg.RR, error) {
	zone = dnsmsg.LowerName(zone)
	rrs = append(append([]dnsmsg.RR(nil), rrs...), dnsmsg.RR{Name: zone, Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300, Data: s.Key.Raw})
	sets, err := Group(rrs)
	if err != nil {
		return nil, err
	}
	cuts := map[string]bool{}
	for _, set := range sets {
		if set.Type == dnsmsg.TypeNS && set.Name != zone {
			cuts[set.Name] = true
		}
	}
	types := map[string][]uint16{}
	var names []string
	for _, set := range sets {
		if Occluded(set.Name, zone, cuts) {
			continue
		}
		if types[set.Name] == nil {
			names = append(names, set.Name)
			types[set.Name] = []uint16{dnsmsg.TypeRRSIG, dnsmsg.TypeNSEC}
		}
		if !cuts[set.Name] || set.Type == dnsmsg.TypeNS || set.Type == dnsmsg.TypeDS {
			types[set.Name] = append(types[set.Name], set.Type)
		}
	}
	sort.Slice(names, func(i, j int) bool { return Compare(names[i], names[j]) < 0 })
	for i, name := range names {
		next, err := dnsmsg.EncodeName(nil, names[(i+1)%len(names)])
		if err != nil {
			return nil, err
		}
		nsec := dnsmsg.RR{Name: name, Type: dnsmsg.TypeNSEC, Class: dnsmsg.ClassIN, TTL: negativeTTL, Data: append(next, dnsmsg.TypeBitmap(types[name])...)}
		rrs = append(rrs, nsec)
		sets = append(sets, &RRset{Name: name, Type: nsec.Type, Class: nsec.Class, TTL: nsec.TTL, Data: [][]byte{nsec.Data}})
	}
	for _, set := range sets {
		if Occluded(set.Name, zone, cuts) || cuts[set.Name] && set.Type != dnsmsg.TypeDS && set.Type != dnsmsg.TypeNSEC {
			continue
		}
		sig, err := s.Sign(set, zone)
		if err != nil {
			return nil, err
		}
		rrs = append(rrs, sig)
	}
	return rrs, nil
}

// Occluded reports whether name is below one of the delegations of zone.
func Occluded(name, zone string, cuts map[string]bool) bool {
	labels := dnsmsg.Labels(name)
	for n := len(dnsmsg.Labels(zone)) + 1; n < len(labels); n++ {
		if cuts[ancestor(name, n)] {
			return true
		}
	}
	return false
}
