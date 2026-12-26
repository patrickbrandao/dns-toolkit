// Package capture reads DNS messages from captured traffic (pcap, pcapng or
// dnstap) and counts them.
package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Event is one DNS message seen on the wire.
type Event struct {
	Time     time.Time
	Src, Dst netip.AddrPort
	Proto    string // udp, tcp, or what dnstap says
	Size     int
	Msg      *dnsmsg.Message // nil when it cannot be parsed
	Err      error
}

// Counters tells what was read besides DNS.
type Counters struct {
	Packets   int `json:"packets"`
	Other     int `json:"other"`     // not IP, or neither UDP nor TCP on the DNS ports
	Fragments int `json:"fragments"` // not put together
	Cut       int `json:"cut"`       // DNS captured only in part, not read
	Lost      int `json:"tcp_gaps"`  // TCP streams with missing parts

	// Dropped is how many packets, DNS or not, the kernel discarded in a live capture
	// because they were not read in time.
	Dropped int `json:"kernel_drops,omitempty"`
}

// maxPacket bounds what a record of a file may ask to allocate.
const maxPacket = 1 << 20

// Read calls f for each message of a pcap, pcapng or dnstap stream. A file cut
// at the end gives an error after the messages before it.
func Read(r io.Reader, ports []uint16, f func(Event)) (Counters, error) {
	d := newDecoder(ports, f)
	br := bufio.NewReaderSize(r, 1<<16)
	magic, err := br.Peek(4)
	if err != nil {
		return d.Counters, errors.New("the capture is empty or too short")
	}
	be := binary.BigEndian.Uint32(magic)
	switch {
	case be == 0x0A0D0D0A:
		err = d.pcapng(br)
	case be == 0: // the escape before a control frame
		err = d.dnstap(br)
	case be == 0xA1B2C3D4 || be == 0xA1B23C4D:
		err = d.pcap(br, binary.BigEndian, be == 0xA1B23C4D)
	case be == 0xD4C3B2A1 || be == 0x4D3CB2A1:
		err = d.pcap(br, binary.LittleEndian, be == 0x4D3CB2A1)
	default:
		return d.Counters, fmt.Errorf("unknown format: it starts with %08X, which is not pcap, pcapng nor dnstap", be)
	}
	if err == io.EOF {
		err = nil
	}
	return d.finish(), err
}

// finish counts the streams that were left waiting for a part.
func (d *decoder) finish() Counters {
	for _, s := range d.streams {
		if len(s.pending) > 0 {
			d.Lost++
		}
	}
	return d.Counters
}

func full(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, errors.New("the capture ends in the middle of a record")
	}
	return b, nil
}

func (d *decoder) pcap(r io.Reader, o binary.ByteOrder, nano bool) error {
	head, err := full(r, 24)
	if err != nil {
		return err
	}
	link := o.Uint32(head[20:]) & 0xFFFF
	if !linkKnown(link) {
		return fmt.Errorf("link type %d is not supported", link)
	}
	unit := time.Microsecond
	if nano {
		unit = time.Nanosecond
	}
	for {
		h, err := full(r, 16)
		if err != nil {
			return err
		}
		n, orig := o.Uint32(h[8:]), o.Uint32(h[12:])
		if n > maxPacket {
			return fmt.Errorf("a packet of %d bytes: the capture is damaged", n)
		}
		data, err := full(r, int(n))
		if err != nil {
			return errors.New("the capture ends in the middle of a packet")
		}
		d.packet(time.Unix(int64(o.Uint32(h)), 0).Add(time.Duration(o.Uint32(h[4:]))*unit), link, data, orig > n)
	}
}

func (d *decoder) pcapng(r io.Reader) error {
	type iface struct {
		link uint32
		unit float64 // seconds
	}
	var ifaces []iface
	var o binary.ByteOrder = binary.LittleEndian
	for {
		h, err := full(r, 8)
		if err != nil {
			return err
		}
		var body []byte
		if binary.BigEndian.Uint32(h) == 0x0A0D0D0A {
			bom, err := full(r, 4)
			if err != nil {
				return errors.New("the capture ends in the middle of a block")
			}
			o = binary.LittleEndian
			if binary.BigEndian.Uint32(bom) == 0x1A2B3C4D {
				o = binary.BigEndian
			}
			ifaces = nil
			n := o.Uint32(h[4:])
			if n < 16 || n > maxPacket {
				return errors.New("a block with an invalid size: the capture is damaged")
			}
			if _, err := full(r, int(n)-12); err != nil {
				return errors.New("the capture ends in the middle of a block")
			}
			continue
		}
		n := o.Uint32(h[4:])
		if n < 12 || n%4 != 0 || n > maxPacket+64 {
			return errors.New("a block with an invalid size: the capture is damaged")
		}
		if body, err = full(r, int(n)-8); err != nil {
			return errors.New("the capture ends in the middle of a block")
		}
		body = body[:len(body)-4]
		switch o.Uint32(h) {
		case 1: // interface description
			if len(body) < 8 {
				return errors.New("a damaged interface block")
			}
			in := iface{uint32(o.Uint16(body)), 1e-6}
			for opts := body[8:]; len(opts) >= 4; {
				code, size := o.Uint16(opts), int(o.Uint16(opts[2:]))
				if code == 0 || 4+size > len(opts) {
					break
				}
				if code == 9 && size == 1 { // if_tsresol
					in.unit = 1
					base := 10.0
					if opts[4]&0x80 != 0 {
						base = 2
					}
					for i := 0; i < int(opts[4]&0x7F); i++ {
						in.unit /= base
					}
				}
				opts = opts[min(4+(size+3)/4*4, len(opts)):]
			}
			ifaces = append(ifaces, in)
		case 6: // enhanced packet
			if len(body) < 20 {
				return errors.New("a damaged packet block")
			}
			id, size := o.Uint32(body), o.Uint32(body[12:])
			if int(id) >= len(ifaces) || int(size) > len(body)-20 {
				return errors.New("a damaged packet block")
			}
			in := ifaces[id]
			if !linkKnown(in.link) {
				d.Packets++
				d.Other++
				continue
			}
			ticks := uint64(o.Uint32(body[4:]))<<32 | uint64(o.Uint32(body[8:]))
			secs := float64(ticks) * in.unit
			at := time.Unix(int64(secs), int64((secs-float64(int64(secs)))*1e9))
			if in.unit == 1e-6 || in.unit > 0.99e-6 && in.unit < 1.01e-6 {
				at = time.UnixMicro(int64(ticks))
			} else if in.unit > 0.99e-9 && in.unit < 1.01e-9 {
				at = time.Unix(0, int64(ticks))
			}
			d.packet(at, in.link, body[20:20+size], o.Uint32(body[16:]) > size)
		case 3: // simple packet: no time
			if len(body) < 4 || len(ifaces) == 0 || !linkKnown(ifaces[0].link) {
				continue
			}
			orig := o.Uint32(body)
			data := body[4:]
			if int(orig) < len(data) {
				data = data[:orig]
			}
			d.packet(time.Time{}, ifaces[0].link, data, int(orig) > len(data))
		}
	}
}

// Link types (https://www.tcpdump.org/linktypes.html).
const (
	linkNull     = 0
	linkEthernet = 1
	linkRaw      = 101
	linkLoop     = 108
	linkSLL      = 113
	linkSLL2     = 276
	linkIPv4     = 228
	linkIPv6     = 229
)

func linkKnown(l uint32) bool {
	switch l {
	case linkNull, linkEthernet, 12, 14, linkRaw, linkLoop, linkSLL, linkSLL2, linkIPv4, linkIPv6:
		return true
	}
	return false
}

type flow struct{ src, dst netip.AddrPort }

type decoder struct {
	Counters
	ports   map[uint16]bool
	f       func(Event)
	streams map[flow]*stream
	swept   time.Time // the last pass over streams
}

func newDecoder(ports []uint16, f func(Event)) *decoder {
	d := &decoder{ports: map[uint16]bool{}, f: f, streams: map[flow]*stream{}}
	for _, p := range ports {
		d.ports[p] = true
	}
	return d
}

func (d *decoder) packet(at time.Time, link uint32, b []byte, cut bool) {
	d.Packets++
	if !d.link(at, link, b, cut) {
		d.Other++
	}
}

// link removes the link layer. It returns false for packets without DNS.
func (d *decoder) link(at time.Time, link uint32, b []byte, cut bool) bool {
	skip := 0
	switch link {
	case linkNull, linkLoop:
		skip = 4
	case linkEthernet:
		skip = 14
		for len(b) >= skip && (b[skip-2] == 0x81 && b[skip-1] == 0 || b[skip-2] == 0x88 && b[skip-1] == 0xA8) {
			skip += 4
		}
	case linkSLL:
		skip = 16
	case linkSLL2:
		skip = 20
	}
	if len(b) <= skip {
		return false
	}
	return d.ip(at, b[skip:], cut)
}

// cut is whether the file says that the packet was longer. What counts is what
// the IP header says, since only padding may be missing.
func (d *decoder) ip(at time.Time, b []byte, cut bool) bool {
	var src, dst netip.Addr
	var proto byte
	switch b[0] >> 4 {
	case 4:
		head := int(b[0]&15) * 4
		if len(b) < 20 || head < 20 || len(b) < head {
			return false
		}
		if n := int(binary.BigEndian.Uint16(b[2:])); n >= head {
			cut = n > len(b)
			b = b[:min(n, len(b))] // Ethernet pads short packets
		} else if n != 0 { // 0 when the network card splits it
			return false
		}
		src, _ = netip.AddrFromSlice(b[12:16])
		dst, _ = netip.AddrFromSlice(b[16:20])
		proto = b[9]
		frag := binary.BigEndian.Uint16(b[6:])
		b = b[head:]
		if frag&0x3FFF != 0 { // more fragments, or an offset
			return d.fragment(proto, frag&0x1FFF == 0, b)
		}
	case 6:
		if len(b) < 40 {
			return false
		}
		if n := 40 + int(binary.BigEndian.Uint16(b[4:])); n > 40 {
			cut = n > len(b)
			b = b[:min(n, len(b))]
		}
		src, _ = netip.AddrFromSlice(b[8:24])
		dst, _ = netip.AddrFromSlice(b[24:40])
		proto, b = b[6], b[40:]
		for {
			if proto == 44 {
				if len(b) < 8 {
					return false
				}
				frag := binary.BigEndian.Uint16(b[2:])
				if frag&0xFFF9 != 0 {
					return d.fragment(b[0], frag>>3 == 0, b[8:])
				}
				proto, b = b[0], b[8:]
				continue
			}
			if proto != 0 && proto != 43 && proto != 60 {
				break
			}
			if len(b) < 8 || len(b) < 8+int(b[1])*8 {
				return false
			}
			proto, b = b[0], b[8+int(b[1])*8:]
		}
	default:
		return false
	}
	if len(b) < 8 {
		return false
	}
	sp, dp := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
	if !d.ports[sp] && !d.ports[dp] {
		return false
	}
	from, to := netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp)
	if cut && (proto == 17 || proto == 6) {
		d.Cut++
		if f := (flow{from, to}); d.streams[f] != nil { // what follows does not fit any more
			d.Lost++
			delete(d.streams, f)
		}
		return true
	}
	switch proto {
	case 17:
		n := int(binary.BigEndian.Uint16(b[4:]))
		if n == 0 { // the packet says it, as in IPv6 jumbograms (RFC 2675)
			n = len(b)
		}
		if n < 8 || n > len(b) {
			return false // the receiver discards it too
		}
		d.message(at, from, to, "udp", b[8:n])
	case 6:
		head := int(b[min(12, len(b)-1)]>>4) * 4
		if len(b) < 20 || head < 20 || len(b) < head {
			return false
		}
		d.tcp(at, flow{from, to}, binary.BigEndian.Uint32(b[4:]), b[13], b[head:])
	default:
		return false
	}
	return true
}

// fragment counts the pieces of packets that may carry DNS. They are not put
// together: only the first has the ports.
func (d *decoder) fragment(proto byte, first bool, b []byte) bool {
	if proto != 17 || first && (len(b) < 4 || !d.ports[binary.BigEndian.Uint16(b)] && !d.ports[binary.BigEndian.Uint16(b[2:])]) {
		return false
	}
	d.Fragments++
	return true
}

func (d *decoder) message(at time.Time, src, dst netip.AddrPort, proto string, b []byte) {
	m, err := dnsmsg.UnpackLimit(b, 65535)
	if err != nil {
		m = nil
	}
	d.f(Event{Time: at, Src: src, Dst: dst, Proto: proto, Size: len(b), Msg: m, Err: err})
}

// stream puts one direction of a TCP connection together.
type stream struct {
	next    uint32
	buf     []byte
	pending map[uint32][]byte // segments that came early
	size    int
	last    time.Time
}

const (
	maxStreams  = 65536
	maxPending  = 1 << 18
	maxSegments = 1024 // waiting in one stream
	streamIdle  = 2 * time.Minute
)

// open starts a stream. When there are too many, the ones without traffic for
// long are forgotten: their end may not have been captured.
func (d *decoder) open(at time.Time, f flow, next uint32) *stream {
	if len(d.streams) >= maxStreams && at.Sub(d.swept).Abs() >= streamIdle/10 {
		d.swept = at // a pass for each new stream would be too slow
		for k, s := range d.streams {
			if at.Sub(s.last) >= streamIdle {
				if len(s.pending) > 0 {
					d.Lost++
				}
				delete(d.streams, k)
			}
		}
	}
	if len(d.streams) >= maxStreams {
		return nil
	}
	s := &stream{next: next, pending: map[uint32][]byte{}}
	d.streams[f] = s
	return s
}

// take removes the segment that continues the stream. It may have started
// before, when segments overlap.
func (s *stream) take() []byte {
	if seg, ok := s.pending[s.next]; ok {
		delete(s.pending, s.next)
		s.size -= len(seg)
		return seg
	}
	for seq, seg := range s.pending {
		old := int32(s.next - seq)
		if old <= 0 {
			continue // still early
		}
		delete(s.pending, seq)
		s.size -= len(seg)
		if int(old) < len(seg) {
			return seg[old:]
		}
	}
	return nil
}

func (d *decoder) tcp(at time.Time, f flow, seq uint32, flags byte, b []byte) {
	const fin, syn, rst = 1, 2, 4
	s := d.streams[f]
	switch {
	case flags&rst != 0:
		delete(d.streams, f)
		return
	case flags&syn != 0:
		if s != nil && len(s.pending) > 0 {
			d.Lost++
		}
		delete(d.streams, f)
		if s = d.open(at, f, seq+1); s == nil {
			return
		}
		seq++
	case s == nil:
		// The capture started in the middle: a segment that starts with a
		// whole message is where to begin.
		if len(b) < 14 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
			return
		}
		if s = d.open(at, f, seq); s == nil {
			return
		}
	}
	s.last = at
	if len(b) > 0 && s.size+len(b) < maxPending && len(s.pending) < maxSegments {
		if old := -int64(int32(seq - s.next)); old > 0 {
			// Sent again, maybe with something new at the end.
			if old >= int64(len(b)) {
				b = nil
			} else {
				b, seq = b[old:], s.next
			}
		}
		if old := s.pending[seq]; len(b) > len(old) {
			s.pending[seq] = append([]byte(nil), b...)
			s.size += len(b) - len(old)
		}
	} else if len(b) > 0 {
		d.Lost++
		delete(d.streams, f)
		return
	}
	for seg := s.take(); len(seg) > 0; seg = s.take() {
		s.next += uint32(len(seg))
		s.buf = append(s.buf, seg...)
	}
	read := 0
	for len(s.buf)-read >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(s.buf[read:]))
		if len(s.buf)-read < n {
			break
		}
		d.message(at, f.src, f.dst, "tcp", s.buf[read+2:read+n])
		read += n
	}
	if read > 0 {
		s.buf = append([]byte(nil), s.buf[read:]...) // the messages keep the old one
	}
	if flags&fin != 0 && len(s.pending) == 0 {
		delete(d.streams, f)
	}
}
