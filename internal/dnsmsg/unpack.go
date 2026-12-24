package dnsmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrTooLarge is returned when a message exceeds the 65535-octet wire limit.
var ErrTooLarge = errors.New("dns: message exceeds 65535 octets")

// Unpack parses a DNS message and retains a copy of the wire bytes so names
// inside RDATA can be decompressed later.
func Unpack(b []byte) (*Message, error) { return UnpackLimit(b, 4096) }

// UnpackLimit is Unpack for messages with up to max records, as those of a
// zone transfer may have.
func UnpackLimit(b []byte, max int) (*Message, error) {
	if len(b) < 12 {
		return nil, ErrTruncated
	}
	m := &Message{Wire: b}
	m.ID = binary.BigEndian.Uint16(b[0:2])
	m.Flags = binary.BigEndian.Uint16(b[2:4])
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	ns := int(binary.BigEndian.Uint16(b[8:10]))
	ar := int(binary.BigEndian.Uint16(b[10:12]))
	if qd > 64 || an+ns+ar > max {
		return nil, fmt.Errorf("dns: implausible section counts %d/%d/%d/%d", qd, an, ns, ar)
	}
	off := 12
	for i := 0; i < qd; i++ {
		name, next, err := DecodeName(b, off)
		if err != nil {
			return nil, fmt.Errorf("question %d: %w", i, err)
		}
		if next+4 > len(b) {
			return nil, ErrTruncated
		}
		q := Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(b[next : next+2]),
			Class: binary.BigEndian.Uint16(b[next+2 : next+4]),
		}
		m.Questions = append(m.Questions, q)
		off = next + 4
	}
	for _, sec := range []struct {
		n    int
		dst  *[]RR
		name string
	}{
		{an, &m.Answers, "answer"},
		{ns, &m.Authorities, "authority"},
		{ar, &m.Additionals, "additional"},
	} {
		for i := 0; i < sec.n; i++ {
			name, next, err := DecodeName(b, off)
			if err != nil {
				return nil, fmt.Errorf("%s %d: %w", sec.name, i, err)
			}
			if next+10 > len(b) {
				return nil, ErrTruncated
			}
			rr := RR{
				Offset: off,
				Name:   name,
				Type:   binary.BigEndian.Uint16(b[next : next+2]),
				Class:  binary.BigEndian.Uint16(b[next+2 : next+4]),
				TTL:    binary.BigEndian.Uint32(b[next+4 : next+8]),
			}
			rdlen := int(binary.BigEndian.Uint16(b[next+8 : next+10]))
			dataOff := next + 10
			if dataOff+rdlen > len(b) {
				return nil, fmt.Errorf("%s %d: rdata %w", sec.name, i, ErrTruncated)
			}
			rr.DataOffset = dataOff
			rr.Data = append([]byte(nil), b[dataOff:dataOff+rdlen]...)
			*sec.dst = append(*sec.dst, rr)
			off = dataOff + rdlen
		}
	}
	return m, nil
}
