package rrcheck

import (
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// der reports whether b is one whole structure in DER, as a certificate and a public key are.
func der(b []byte) bool {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	return err == nil && len(rest) == 0 && v.Tag == asn1.TagSequence && v.IsCompound
}

// mailbox reports whether the first label is the hash of the user of a mail address.
func (s *set) mailbox(service, rfc string) {
	labels := dnsmsg.Labels(s.name)
	if i := slices.Index(labels, service); i < 0 {
		s.add(warn, report.None(rfc), "the name does not have the label %s: nobody asks for it", service)
	} else if raw, err := hex.DecodeString(labels[0]); i != 1 || labels[0] != "*" && (err != nil || len(raw) != 28) {
		s.add(warn, report.None(rfc), "before %s goes the hash of the user, with 56 hexadecimal digits", service)
	}
}

func tlsa(s *set, d []byte) {
	usage, selector, matching, sum := d[0], d[1], d[2], d[3:]
	ref := report.None("RFC 6698 §2.1")
	if s.typ == typeSMIMEA {
		ref = report.None("RFC 8162 §2, RFC 6698 §2.1")
	}
	if usage > 3 && usage != 255 {
		s.add(fail, ref, "the usage %d does not exist: it goes from 0 to 3", usage)
	}
	if selector > 1 && selector != 255 {
		s.add(fail, ref, "the selector %d does not exist: it is 0 or 1", selector)
	}
	size, known := map[byte]int{1: 32, 2: 64}[matching]
	switch {
	case known && len(sum) != size:
		s.add(fail, ref, "a hash of type %d has %d bytes, and this one has %d", matching, size, len(sum))
	case matching == 0 && selector <= 1 && !der(sum):
		s.add(fail, ref, "with matching type 0 goes the whole certificate or key, and this cannot be read")
	case matching > 2 && matching != 255:
		s.add(fail, ref, "the matching type %d does not exist: it goes from 0 to 2", matching)
	}
	if s.typ == typeSMIMEA {
		s.mailbox("_smimecert", "RFC 8162 §3")
		return
	}
	if usage <= 1 && strings.HasPrefix(s.name, "_25._tcp.") {
		s.add(warn, report.Should("RFC 7672 §3.1.3"), "mail servers do not use the usage %d: it should be 3, or 2", usage)
	}
	// Records that others reach by a CNAME may have any name, but it is usual to mark them.
	labels := append(dnsmsg.Labels(s.name), "")
	port, err := strconv.ParseUint(strings.TrimPrefix(labels[0], "_"), 10, 16)
	switch {
	case !underscored(s.name):
		s.add(warn, report.None("RFC 6698 §3"), "the name does not have the port and the protocol, as in _443._tcp: it only serves as the target of a CNAME")
	case strings.HasPrefix(labels[0], "_") && slices.Contains([]string{"_tcp", "_udp", "_sctp", "_dccp"}, labels[1]) && (err != nil || port == 0):
		s.add(warn, report.None("RFC 6698 §3"), "%s is not a port", labels[0])
	}
}

var sshAlgorithms = map[byte]string{1: "RSA", 2: "DSA", 3: "ECDSA", 4: "Ed25519", 6: "Ed448"}

func sshfp(s *set, d []byte) {
	ref := report.None("RFC 4255 §3.1, RFC 6594 §3")
	name, known := sshAlgorithms[d[0]]
	if !known {
		s.add(fail, report.None("RFC 4255 §3.1.1"), "the algorithm %d does not exist", d[0])
	} else if d[0] == 2 {
		s.add(warn, ref, "%s keys are not accepted any more by OpenSSH", name)
	}
	switch size := map[byte]int{1: 20, 2: 32}[d[1]]; {
	case size == 0:
		s.add(fail, ref, "the kind of fingerprint %d does not exist: it is 1 (SHA-1) or 2 (SHA-256)", d[1])
	case len(d)-2 != size:
		s.refused(ref, "a fingerprint of kind %d has %d bytes, and this one has %d", d[1], size, len(d)-2)
	}
}

func sshfpSet(s *set) {
	kinds := map[byte]byte{}
	for _, d := range s.data {
		if len(d) > 2 && (d[1] == 1 || d[1] == 2) {
			kinds[d[0]] |= d[1]
		}
	}
	for alg := byte(0); alg < 8; alg++ {
		if kinds[alg] == 1 {
			s.add(warn, report.None("RFC 6594 §7"), "the key %s only has a SHA-1 fingerprint: publish the SHA-256 one", sshAlgorithms[alg])
		}
	}
}

func openpgpkey(s *set, d []byte) {
	// The first packet is a public key, tag 6 (RFC 9580 section 4.2).
	if len(d) < 10 || d[0]&0x80 == 0 || d[0]&0x40 != 0 && d[0]&0x3F != 6 || d[0]&0x40 == 0 && d[0]>>2&0x0F != 6 {
		why := ""
		if strings.HasPrefix(string(d), "-----BEGIN") {
			why = ": it is the text form, and the binary one goes there"
		}
		s.add(fail, report.None("RFC 7929 §2.1"), "it is not an OpenPGP public key%s", why)
	}
	s.mailbox("_openpgpkey", "RFC 7929 §3")
}

func cert(s *set, d []byte) {
	ref := report.None("RFC 4398 §2.1")
	kind, data := u16(d), d[5:]
	switch {
	case kind == 0 || kind > 8 && kind < 253 || kind == 255 || kind > 65279:
		s.add(warn, ref, "the type of certificate %d is not assigned", kind)
	case kind <= 2 && !der(data) || kind == 7 && !der(data):
		s.add(fail, ref, "the certificate cannot be read")
	case kind == 3 && (len(data) < 10 || data[0]&0x80 == 0):
		s.add(fail, ref, "it is not an OpenPGP packet")
	}
}

func dhcid(s *set, d []byte) {
	switch {
	case len(d) < 4:
		s.add(fail, report.None("RFC 4701 §3.1"), "it has %d bytes: too short", len(d))
	case u16(d) > 2:
		s.add(warn, report.None("RFC 4701 §3.3"), "the kind of identifier %d is not assigned", u16(d))
	case d[2] != 1:
		s.add(warn, report.None("RFC 4701 §3.4"), "the kind of digest %d is not assigned", d[2])
	case len(d) != 35:
		s.add(fail, report.None("RFC 4701 §3.4"), "a SHA-256 has 32 bytes, and this one has %d", len(d)-3)
	}
}

func ipseckey(s *set, d []byte) {
	ref := report.None("RFC 4025 §2.4")
	key := len(d) - 3 - map[byte]int{1: 4, 2: 16}[d[1]]
	if d[1] == 3 {
		_, n, _ := dnsmsg.DecodeName(d, 3)
		key = len(d) - n
	}
	switch {
	case d[2] == 0 && key > 0:
		s.add(fail, ref, "the algorithm 0 means that there is no key, but there is one")
	case d[2] != 0 && key == 0:
		s.refused(ref, "there is no key, and then the algorithm is 0")
	case d[2] > 4:
		s.add(warn, ref, "the algorithm %d is not assigned", d[2])
	}
}

func hip(s *set, d []byte) {
	if n := int(d[0]); n != 16 {
		s.add(fail, report.None("RFC 8005 §5"), "a host identity tag has 16 bytes, and this one has %d", n)
	} else if hit := binary.BigEndian.Uint32(d[4:]) >> 4; hit != 0x2001002 && hit != 0x2001001 {
		s.add(warn, report.None("RFC 7401 §3.2"), "the host identity tag does not begin with 2001:20::/28")
	}
}
