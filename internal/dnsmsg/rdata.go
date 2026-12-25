package dnsmsg

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
)

// SOA is a decoded SOA record.
type SOA struct {
	MName   string
	RName   string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32
}

// nameAt decompresses a name located at absolute offset off in the wire.
func (m *Message) nameAt(off int) (string, int, error) {
	if m.Wire == nil {
		return "", 0, ErrTruncated
	}
	return DecodeName(m.Wire, off)
}

func (m *Message) rdataName(rr RR, rel int) (string, int, error) {
	name, next, err := m.nameAt(rr.DataOffset + rel)
	if err != nil {
		return "", 0, err
	}
	if next -= rr.DataOffset; next > len(rr.Data) {
		return "", 0, ErrTruncated // it goes on into the next record
	}
	return name, next, nil
}

func (m *Message) rdataNameOrRaw(rr RR, rel int) string {
	name, _, err := m.rdataName(rr, rel)
	if err != nil {
		return "<bad-name>"
	}
	return name
}

// ParseSOA decodes an SOA record.
func (m *Message) ParseSOA(rr RR) (SOA, error) {
	var soa SOA
	if rr.Type != TypeSOA {
		return soa, fmt.Errorf("not an SOA record")
	}
	var off int
	var err error
	if soa.MName, off, err = m.rdataName(rr, 0); err != nil {
		return soa, err
	}
	if soa.RName, off, err = m.rdataName(rr, off); err != nil {
		return soa, err
	}
	if off+20 > len(rr.Data) {
		return soa, ErrTruncated
	}
	p := rr.Data[off:]
	soa.Serial = binary.BigEndian.Uint32(p[0:4])
	soa.Refresh = binary.BigEndian.Uint32(p[4:8])
	soa.Retry = binary.BigEndian.Uint32(p[8:12])
	soa.Expire = binary.BigEndian.Uint32(p[12:16])
	soa.Minimum = binary.BigEndian.Uint32(p[16:20])
	return soa, nil
}

// charString reads a length-prefixed character-string from b at off.
func charString(b []byte, off int) (string, int, error) {
	if off >= len(b) {
		return "", off, ErrTruncated
	}
	l := int(b[off])
	if off+1+l > len(b) {
		return "", off, ErrTruncated
	}
	return string(b[off+1 : off+1+l]), off + 1 + l, nil
}

func quoteCharStrings(b []byte, off int) string {
	var parts []string
	for off < len(b) {
		s, next, err := charString(b, off)
		if err != nil {
			return strings.Join(parts, " ") + " <truncated>"
		}
		parts = append(parts, fmt.Sprintf("%q", s))
		off = next
	}
	return strings.Join(parts, " ")
}

// RRText renders the RDATA of rr in a dig-like presentation form.
func (m *Message) RRText(rr RR) string {
	switch rr.Type {
	case TypeA:
		if len(rr.Data) == 4 {
			return net.IP(rr.Data).String()
		}
	case TypeAAAA:
		if len(rr.Data) == 16 {
			return net.IP(rr.Data).String()
		}
	case TypeCNAME, TypeNS, TypePTR:
		return m.rdataNameOrRaw(rr, 0)
	case TypeMX:
		if len(rr.Data) >= 3 {
			return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(rr.Data[0:2]), m.rdataNameOrRaw(rr, 2))
		}
	case TypeSRV:
		if len(rr.Data) >= 7 {
			return fmt.Sprintf("%d %d %d %s",
				binary.BigEndian.Uint16(rr.Data[0:2]),
				binary.BigEndian.Uint16(rr.Data[2:4]),
				binary.BigEndian.Uint16(rr.Data[4:6]),
				m.rdataNameOrRaw(rr, 6))
		}
	case TypeSOA:
		if soa, err := m.ParseSOA(rr); err == nil {
			return fmt.Sprintf("%s %s %d %d %d %d %d", soa.MName, soa.RName,
				soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum)
		}
	case TypeTXT:
		return quoteCharStrings(rr.Data, 0)
	case TypeHINFO:
		if s, off, err := charString(rr.Data, 0); err == nil {
			if t, _, err := charString(rr.Data, off); err == nil {
				return fmt.Sprintf("%q %q", s, t)
			}
		}
	case TypeCAA:
		if len(rr.Data) >= 2 {
			tagLen := int(rr.Data[1])
			if 2+tagLen <= len(rr.Data) {
				return fmt.Sprintf("%d %s %q", rr.Data[0],
					escapeLabel(rr.Data[2:2+tagLen]), string(rr.Data[2+tagLen:]))
			}
		}
	case TypeNAPTR:
		if len(rr.Data) >= 4 {
			off := 4
			var fields []string
			for i := 0; i < 3; i++ {
				s, next, err := charString(rr.Data, off)
				if err != nil {
					return "<truncated NAPTR>"
				}
				fields = append(fields, fmt.Sprintf("%q", s))
				off = next
			}
			return fmt.Sprintf("%d %d %s %s", binary.BigEndian.Uint16(rr.Data[0:2]),
				binary.BigEndian.Uint16(rr.Data[2:4]), strings.Join(fields, " "),
				m.rdataNameOrRaw(rr, off))
		}
	case TypeDS:
		if len(rr.Data) >= 4 {
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rr.Data[0:2]),
				rr.Data[2], rr.Data[3], strings.ToUpper(hex.EncodeToString(rr.Data[4:])))
		}
	case TypeDNSKEY:
		if len(rr.Data) >= 4 {
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rr.Data[0:2]),
				rr.Data[2], rr.Data[3], base64.StdEncoding.EncodeToString(rr.Data[4:]))
		}
	case TypeRRSIG:
		if len(rr.Data) >= 18 {
			signer, sig, err := m.rdataName(rr, 18)
			if err != nil || sig > len(rr.Data) {
				return "<bad RRSIG>"
			}
			return fmt.Sprintf("%s %d %d %d %d %d %d %s %s",
				TypeName(binary.BigEndian.Uint16(rr.Data[0:2])),
				rr.Data[2], rr.Data[3],
				binary.BigEndian.Uint32(rr.Data[4:8]),
				binary.BigEndian.Uint32(rr.Data[8:12]),
				binary.BigEndian.Uint32(rr.Data[12:16]),
				binary.BigEndian.Uint16(rr.Data[16:18]),
				signer, base64.StdEncoding.EncodeToString(rr.Data[sig:]))
		}
	case TypeTLSA:
		if len(rr.Data) >= 3 {
			return fmt.Sprintf("%d %d %d %s", rr.Data[0], rr.Data[1], rr.Data[2],
				strings.ToUpper(hex.EncodeToString(rr.Data[3:])))
		}
	case TypeSVCB, TypeHTTPS:
		if len(rr.Data) >= 2 {
			// Parameter offset depends on the uncompressed target length.
			target, rel, err := m.rdataName(rr, 2)
			if err == nil && rel <= len(rr.Data) {
				if params, ok := svcParams(rr.Data[rel:]); ok {
					return fmt.Sprintf("%d %s%s", binary.BigEndian.Uint16(rr.Data[0:2]), target, params)
				}
			}
		}
	case TypeOPT:
		if info, err := ParseOPT(rr); err == nil {
			var opts []string
			for _, o := range info.Options {
				opts = append(opts, fmt.Sprintf("opt%d[%d]", o.Code, len(o.Data)))
			}
			return fmt.Sprintf("udp=%d ver=%d do=%v options=%s",
				info.UDPSize, info.Version, info.DO, strings.Join(opts, ","))
		}
	}
	if data, err := m.Expand(rr); err == nil && !hasOwnText[rr.Type] {
		if text, ok := rdataText(rr.Type, data, false); ok {
			return text
		}
	}
	return "\\# " + itoa(len(rr.Data)) + " " + strings.ToUpper(hex.EncodeToString(truncate(rr.Data, 32)))
}

// hasOwnText has the types RRText renders itself. When it could not, the record
// is malformed and only the generic form is honest.
var hasOwnText = map[uint16]bool{
	TypeA: true, TypeAAAA: true, TypeCNAME: true, TypeNS: true, TypePTR: true, TypeMX: true, TypeSRV: true, TypeSOA: true,
	TypeTXT: true, TypeHINFO: true, TypeCAA: true, TypeNAPTR: true, TypeDS: true, TypeDNSKEY: true, TypeRRSIG: true,
	TypeTLSA: true, TypeSVCB: true, TypeHTTPS: true, TypeOPT: true,
}

func truncate(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}
