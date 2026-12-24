package dnsmsg

import (
	"encoding/binary"
)

// Pack serialises m into wire format. Names inside RDATA are emitted as
// supplied by the caller (uncompressed); the checker only builds queries and
// the mock server builds simple answers, so compression is unnecessary.
func (m *Message) Pack() ([]byte, error) {
	var b []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], m.ID)
	binary.BigEndian.PutUint16(hdr[2:4], m.Flags)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(m.Authorities)))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(m.Additionals)))
	b = append(b, hdr[:]...)

	var err error
	for _, q := range m.Questions {
		b, err = EncodeName(b, q.Name)
		if err != nil {
			return nil, err
		}
		var qb [4]byte
		binary.BigEndian.PutUint16(qb[0:2], q.Type)
		binary.BigEndian.PutUint16(qb[2:4], q.Class)
		b = append(b, qb[:]...)
	}
	for _, section := range [][]RR{m.Answers, m.Authorities, m.Additionals} {
		for _, rr := range section {
			b, err = EncodeName(b, rr.Name)
			if err != nil {
				return nil, err
			}
			var fixed [10]byte
			binary.BigEndian.PutUint16(fixed[0:2], rr.Type)
			binary.BigEndian.PutUint16(fixed[2:4], rr.Class)
			binary.BigEndian.PutUint32(fixed[4:8], rr.TTL)
			binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rr.Data)))
			b = append(b, fixed[:]...)
			b = append(b, rr.Data...)
		}
	}
	if len(b) > 65535 {
		return nil, ErrTooLarge
	}
	return b, nil
}

// PackName appends the wire form of a name. Helper for building RDATA such as
// CNAME targets and MX exchanges in the mock server.
func PackName(name string) ([]byte, error) { return EncodeName(nil, name) }
