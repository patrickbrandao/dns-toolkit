package dnsmsg

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"strings"
	"time"
)

// KeyTag computes the key tag of a DNSKEY RDATA (RFC 4034 appendix B).
func KeyTag(dnskey []byte) uint16 {
	var ac uint32
	for i, b := range dnskey {
		if i&1 == 0 {
			ac += uint32(b) << 8
		} else {
			ac += uint32(b)
		}
	}
	ac += ac >> 16 & 0xFFFF
	return uint16(ac)
}

// DSDigest computes the digest of a DNSKEY as published in a DS record (RFC
// 4034 section 5.1.4). ok is false for digest types it does not implement.
func DSDigest(owner string, dnskey []byte, digestType uint8) (digest []byte, ok bool) {
	name, err := EncodeName(nil, strings.ToLower(owner))
	if err != nil {
		return nil, false
	}
	data := append(name, dnskey...)
	switch digestType {
	case 1:
		d := sha1.Sum(data)
		return d[:], true
	case 2:
		d := sha256.Sum256(data)
		return d[:], true
	case 4:
		d := sha512.Sum384(data)
		return d[:], true
	}
	return nil, false
}

// DSMatches reports whether the DS RDATA ds refers to the given DNSKEY.
// known is false when the digest type is not implemented.
func DSMatches(owner string, ds, dnskey []byte) (match, known bool) {
	if len(ds) < 5 || len(dnskey) < 5 {
		return false, true
	}
	want, ok := DSDigest(owner, dnskey, ds[3])
	if !ok {
		return false, false
	}
	return binary.BigEndian.Uint16(ds) == KeyTag(dnskey) && ds[2] == dnskey[3] && bytes.Equal(ds[4:], want), true
}

// Signature is the part of an RRSIG that tells what it covers and when.
type Signature struct {
	Covered    uint16
	Inception  time.Time
	Expiration time.Time
}

// ParseRRSIG decodes the fixed fields of an RRSIG record. Dates are correct
// until 2106, when the 32-bit fields wrap.
func ParseRRSIG(rr RR) (Signature, error) {
	if rr.Type != TypeRRSIG || len(rr.Data) < 18 {
		return Signature{}, ErrTruncated
	}
	return Signature{
		Covered:    binary.BigEndian.Uint16(rr.Data),
		Expiration: time.Unix(int64(binary.BigEndian.Uint32(rr.Data[8:])), 0).UTC(),
		Inception:  time.Unix(int64(binary.BigEndian.Uint32(rr.Data[12:])), 0).UTC(),
	}, nil
}

// SubdomainOf reports whether name is zone or lies below it.
func SubdomainOf(name, zone string) bool {
	name, zone = strings.ToLower(Fqdn(name)), strings.ToLower(Fqdn(zone))
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone) && !escapedAt(name, len(name)-len(zone)-1)
}
