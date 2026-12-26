package rrcheck

import (
	"bytes"
	"encoding/binary"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// The one record that asks the parent to remove the DS (RFC 8078 section 4).
var (
	removeCDS     = []byte{0, 0, 0, 0, 0}
	removeCDNSKEY = []byte{0, 0, 3, 0, 0}
)

// digestSizes are the bytes of each digest of a DS record (the IANA registry).
var digestSizes = map[byte]int{1: 20, 2: 32, 3: 32, 4: 48, 5: 32, 6: 32}

func ds(s *set, d []byte) {
	if s.typ == dnsmsg.TypeCDS && bytes.Equal(d, removeCDS) {
		return
	}
	ref := report.None("RFC 4034 §5.1")
	size, known := digestSizes[d[3]]
	switch {
	case d[2] == 0 && s.typ == dnsmsg.TypeCDS:
		s.refused(report.Must("RFC 8078 §4"), "what asks to remove the DS is written \"0 0 0 00\"")
		return
	case d[2] == 0:
		s.add(fail, ref, "the algorithm 0 is not of any key")
	case !known:
		s.add(warn, ref, "the kind of digest %d is not assigned: resolvers ignore it", d[3])
	case len(d)-4 != size:
		s.refused(ref, "a digest of kind %d has %d bytes, and this one has %d", d[3], size, len(d)-4)
	}
}

// dsSet looks for a delegation that only old digests hold.
func dsSet(s *set) {
	old := 0
	for _, d := range s.data {
		if len(d) > 4 && d[2] != 0 && (d[3] == 1 || d[3] == 3) {
			old++
		}
	}
	if old > 0 && old == len(s.data) {
		s.add(warn, report.Must("RFC 9904 §4, RFC 9905 §2"), "the only digests are SHA-1 or GOST, which must not be used any more")
	}
	if s.typ == dnsmsg.TypeCDS {
		removal(s)
	}
}

func cdnskey(s *set, d []byte) {
	if bytes.Equal(d, removeCDNSKEY) {
		return
	}
	switch flags := u16(d); {
	case d[3] == 0:
		s.refused(report.Must("RFC 8078 §4"), "what asks to remove the DS is written \"0 3 0 AA==\"")
	case d[2] != 3 || flags&0x100 == 0:
		s.refused(report.Must("RFC 4034 §2.1.1, §2.1.2"), "flags %d and protocol %d are not of a key of a zone", flags, d[2])
	}
}

func removal(s *set) {
	for _, d := range s.data {
		if len(s.data) > 1 && (bytes.Equal(d, removeCDS) || bytes.Equal(d, removeCDNSKEY)) {
			s.refused(report.Must("RFC 8078 §4"), "one record asks to remove the DS, and there are others: it must be alone")
			return
		}
	}
}

func nsec3param(s *set, d []byte) {
	if d[1] != 0 {
		s.add(fail, report.Must("RFC 5155 §4.1.2"), "the flags are %d, and must be 0: the record is ignored", d[1])
	}
	if n := u16(d[2:]); n > 0 {
		s.add(warn, report.Must("RFC 9276 §3.1"), "%d extra iterations: they must be 0, and resolvers may refuse the zone", n)
	}
	if d[4] > 0 {
		s.add(warn, report.Should("RFC 9276 §3.1"), "it has a salt, which should be empty")
	}
}

func csync(s *set, d []byte) {
	if flags := binary.BigEndian.Uint16(d[4:]); flags&^3 != 0 {
		s.add(fail, report.Must("RFC 7477 §2.1.1.2"), "the flags %d are not all known, so the parent ignores the record", flags)
	}
	types := dnsmsg.BitmapTypes(d[6:])
	if len(types) == 0 {
		s.add(warn, report.None("RFC 7477 §2.1.1.2.1"), "it lists no types, so it asks for nothing")
	}
	var other []string
	for _, t := range types {
		if t != dnsmsg.TypeNS && t != dnsmsg.TypeA && t != dnsmsg.TypeAAAA {
			other = append(other, dnsmsg.TypeName(t))
		}
	}
	if len(other) > 0 {
		s.add(warn, report.Must("RFC 7477 §2"), "parents only have to know NS, A and AAAA, and ignore a record with others: %s", strings.Join(other, ", "))
	}
}

func csyncSet(s *set) {
	if len(s.data) > 1 {
		s.add(fail, report.Must("RFC 7477 §2"), "there are %d records, so the parent ignores all", len(s.data))
	}
}

func dsync(s *set, d []byte) {
	ref := report.None("RFC 9859 §2.1")
	typ, scheme, port, t := u16(d), d[2], u16(d[3:]), nameAt(d, 5)
	if typ != dnsmsg.TypeCDS && typ != typeCSYNC {
		s.add(warn, ref, "notifications are of CDS or CSYNC, not of %s", dnsmsg.TypeName(typ))
	}
	switch {
	case scheme == 0:
		s.add(warn, ref, "the scheme 0 is ignored")
		return
	case scheme > 1 && scheme < 128:
		s.add(warn, ref, "the scheme %d is not assigned", scheme)
	}
	if port == 0 || t == "." {
		s.add(fail, report.Must("RFC 9859 §2.1"), "it does not say where to send notifications: port %d, target %s", port, dnsmsg.Dotted(t))
	}
	s.target(t)
	if !strings.HasPrefix(s.name, "_dsync.") && !strings.Contains(s.name, "._dsync.") {
		s.add(warn, report.None("RFC 9859 §3"), "the name does not have the label _dsync: nobody asks for it")
	}
}

func zonemd(s *set, d []byte) {
	hash, n := d[5], len(d)-6
	size, known := map[byte]int{1: 48, 2: 64}[hash]
	switch {
	case known && n != size:
		s.refused(report.Must("RFC 8976 §2.2"), "a digest of kind %d has %d bytes, and this one has %d", hash, size, n)
	case !known && n < 12:
		s.refused(report.Must("RFC 8976 §2.2.4"), "a digest has at least 12 bytes, and this one has %d", n)
	}
}

func zonemdSet(s *set) {
	seen := map[[2]byte]bool{}
	for _, d := range s.data {
		if len(d) < 6 {
			continue
		}
		k := [2]byte{d[4], d[5]}
		if seen[k] {
			s.add(fail, report.Must("RFC 8976 §2.5"), "two records have the scheme %d and the hash %d, so none counts", k[0], k[1])
		}
		seen[k] = true
	}
}
