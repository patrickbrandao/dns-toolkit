package dnsmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Header flag masks (RFC 1035 section 4.1.1).
const (
	FlagQR = 1 << 15
	FlagAA = 1 << 10
	FlagTC = 1 << 9
	FlagRD = 1 << 8
	FlagRA = 1 << 7
	FlagAD = 1 << 5
	FlagCD = 1 << 4
)

// Question is a single entry of the question section.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// RR is a resource record. Data holds the raw RDATA; DataOffset is the offset
// of RDATA inside the containing *Message's Wire bytes, which allows names
// inside RDATA to be decompressed. Offset is where the record starts.
type RR struct {
	Name       string
	Type       uint16
	Class      uint16
	TTL        uint32
	Data       []byte
	DataOffset int
	Offset     int
}

// Message is a DNS message. Wire retains the bytes the message was unpacked
// from so that compressed names inside RDATA can be resolved.
type Message struct {
	ID          uint16
	Flags       uint16
	Questions   []Question
	Answers     []RR
	Authorities []RR
	Additionals []RR
	Wire        []byte
}

// NewQuery builds a recursion-desired query for a single question.
func NewQuery(id uint16, name string, qtype uint16) (*Message, error) {
	if _, err := EncodeName(nil, name); err != nil {
		return nil, err
	}
	return &Message{
		ID:    id,
		Flags: FlagRD,
		Questions: []Question{{
			Name:  name,
			Type:  qtype,
			Class: ClassIN,
		}},
	}, nil
}

// QR, Opcode, AA, TC, RD, RA, AD, CD, Rcode accessors.
func (m *Message) QR() bool    { return m.Flags&FlagQR != 0 }
func (m *Message) Opcode() int { return int(m.Flags>>11) & 0xF }
func (m *Message) AA() bool    { return m.Flags&FlagAA != 0 }
func (m *Message) TC() bool    { return m.Flags&FlagTC != 0 }
func (m *Message) RD() bool    { return m.Flags&FlagRD != 0 }
func (m *Message) RA() bool    { return m.Flags&FlagRA != 0 }
func (m *Message) AD() bool    { return m.Flags&FlagAD != 0 }
func (m *Message) CD() bool    { return m.Flags&FlagCD != 0 }
func (m *Message) Rcode() int  { return int(m.Flags & 0xF) }
func (m *Message) FirstQuestion() (Question, bool) {
	if len(m.Questions) == 0 {
		return Question{}, false
	}
	return m.Questions[0], true
}

// OPT returns the EDNS0 OPT pseudo-record and whether it was present.
func (m *Message) OPT() (RR, bool) {
	for _, rr := range m.Additionals {
		if rr.Type == TypeOPT {
			return rr, true
		}
	}
	return RR{}, false
}

// ExtRcode combines the header RCODE with the extended RCODE bits from the
// OPT record (RFC 6891 section 6.1.3).
func (m *Message) ExtRcode() int {
	rc := m.Rcode()
	if opt, ok := m.OPT(); ok {
		rc |= int(opt.TTL>>24) << 4
	}
	return rc
}

// ExtendedRcodeName is RcodeName applied to ExtRcode.
func (m *Message) ExtendedRcodeName() string { return RcodeName(m.ExtRcode()) }

// EDNSOption is one option inside the OPT RDATA.
type EDNSOption struct {
	Code uint16
	Data []byte
}

// OPTInfo is the decoded payload of an OPT record.
type OPTInfo struct {
	UDPSize  uint16
	ExtRcode uint8
	Version  uint8
	DO       bool
	Z        uint16
	Options  []EDNSOption
}

// SubnetScope returns the scope prefix length of an answer to a query with a
// client subnet (RFC 7871); ok is false when the server ignored the option.
func (m *Message) SubnetScope() (scope int, ok bool) {
	rr, ok := m.OPT()
	if !ok {
		return 0, false
	}
	info, err := ParseOPT(rr)
	d, found := info.Option(EDNSOptionSubnet)
	if err != nil || !found || len(d) < 4 {
		return 0, false
	}
	return int(d[3]), true
}

// ParseOPT decodes an OPT pseudo-record.
func ParseOPT(rr RR) (OPTInfo, error) {
	if rr.Type != TypeOPT {
		return OPTInfo{}, errors.New("not an OPT record")
	}
	info := OPTInfo{
		UDPSize:  uint16(rr.Class),
		ExtRcode: uint8(rr.TTL >> 24),
		Version:  uint8(rr.TTL >> 16),
		DO:       rr.TTL&0x8000 != 0,
		Z:        uint16(rr.TTL & 0x7FFF),
	}
	data := rr.Data
	for len(data) > 0 {
		if len(data) < 4 {
			return info, errors.New("truncated EDNS option header")
		}
		code := binary.BigEndian.Uint16(data[0:2])
		l := int(binary.BigEndian.Uint16(data[2:4]))
		data = data[4:]
		if l > len(data) {
			return info, errors.New("truncated EDNS option data")
		}
		info.Options = append(info.Options, EDNSOption{Code: code, Data: data[:l]})
		data = data[l:]
	}
	return info, nil
}

// HasOption reports whether the OPT record carries code.
func (o OPTInfo) HasOption(code uint16) bool {
	for _, opt := range o.Options {
		if opt.Code == code {
			return true
		}
	}
	return false
}

// Option returns the data of the first option with the given code.
func (o OPTInfo) Option(code uint16) ([]byte, bool) {
	for _, opt := range o.Options {
		if opt.Code == code {
			return opt.Data, true
		}
	}
	return nil, false
}

// AddOPT appends an OPT pseudo-record advertising udpSize bytes. If options is
// non-nil it becomes the RDATA; extRcode and version are placed in the TTL.
func (m *Message) AddOPT(udpSize uint16, do bool, extRcode uint8, version uint8, options []EDNSOption) {
	var data []byte
	for _, opt := range options {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], opt.Code)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(opt.Data)))
		data = append(data, hdr[:]...)
		data = append(data, opt.Data...)
	}
	var ttl uint32
	ttl |= uint32(extRcode) << 24
	ttl |= uint32(version) << 16
	if do {
		ttl |= 0x8000
	}
	m.Additionals = append(m.Additionals, RR{
		Name:  ".",
		Type:  TypeOPT,
		Class: udpSize,
		TTL:   ttl,
		Data:  data,
	})
}

// SetRcode sets the low four RCODE bits of the header.
func (m *Message) SetRcode(rc int) { m.Flags = (m.Flags &^ 0xF) | uint16(rc&0xF) }

// SetFlags replaces the header flags wholesale.
func (m *Message) SetFlags(f uint16) { m.Flags = f }

// String returns a compact one-line summary, useful in logs.
func (m *Message) String() string {
	q, _ := m.FirstQuestion()
	return fmt.Sprintf("id=%d rcode=%s q=%s/%s an=%d ns=%d ar=%d tc=%v aa=%v ra=%v ad=%v",
		m.ID, RcodeName(m.ExtRcode()), q.Name, TypeName(q.Type),
		len(m.Answers), len(m.Authorities), len(m.Additionals),
		m.TC(), m.AA(), m.RA(), m.AD())
}
