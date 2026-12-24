package capture

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"time"
)

var errProto = errors.New("a damaged dnstap frame")

// dnstap reads a Frame Streams file with dnstap payloads (https://dnstap.info).
func (d *decoder) dnstap(r io.Reader) error {
	for {
		h, err := full(r, 4)
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(h)
		if n == 0 { // control frame
			if h, err = full(r, 4); err != nil {
				return errors.New("the capture ends in the middle of a frame")
			}
			n = binary.BigEndian.Uint32(h)
			if n < 4 || n > 4096 {
				return errProto
			}
			body, err := full(r, int(n))
			if err != nil {
				return errors.New("the capture ends in the middle of a frame")
			}
			if binary.BigEndian.Uint32(body) == 3 { // STOP
				return nil
			}
			continue
		}
		if n > maxPacket {
			return errProto
		}
		body, err := full(r, int(n))
		if err != nil {
			return errors.New("the capture ends in the middle of a frame")
		}
		d.Packets++
		if err := d.frame(body); err != nil {
			return err
		}
	}
}

// fields calls f for each field of a protocol buffer.
func fields(b []byte, f func(num int, val uint64, data []byte)) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 > 1<<28 {
			return errProto
		}
		b = b[n:]
		num := int(tag >> 3)
		switch tag & 7 {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return errProto
			}
			f(num, v, nil)
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return errProto
			}
			f(num, binary.LittleEndian.Uint64(b), nil)
			b = b[8:]
		case 2:
			v, n := binary.Uvarint(b)
			if n <= 0 || v > uint64(len(b)-n) {
				return errProto
			}
			f(num, 0, b[n:n+int(v)])
			b = b[n+int(v):]
		case 5:
			if len(b) < 4 {
				return errProto
			}
			f(num, uint64(binary.LittleEndian.Uint32(b)), nil)
			b = b[4:]
		default:
			return errProto
		}
	}
	return nil
}

var tapProtos = map[uint64]string{1: "udp", 2: "tcp", 3: "dot", 4: "doh", 5: "dnscrypt-udp", 6: "dnscrypt-tcp", 7: "doq"}

func (d *decoder) frame(b []byte) error {
	var message []byte
	if err := fields(b, func(num int, _ uint64, data []byte) {
		if num == 14 {
			message = data
		}
	}); err != nil {
		return err
	}
	if message == nil {
		d.Other++
		return nil
	}
	var qAddr, rAddr netip.Addr
	var qPort, rPort uint16
	var qTime, rTime [2]int64
	var query, response []byte
	proto := "udp"
	if err := fields(message, func(num int, v uint64, data []byte) {
		switch num {
		case 3:
			if p, ok := tapProtos[v]; ok {
				proto = p
			}
		case 4:
			qAddr, _ = netip.AddrFromSlice(data)
		case 5:
			rAddr, _ = netip.AddrFromSlice(data)
		case 6:
			qPort = uint16(v)
		case 7:
			rPort = uint16(v)
		case 8:
			qTime[0] = int64(v)
		case 9:
			qTime[1] = int64(v)
		case 10:
			query = data
		case 12:
			rTime[0] = int64(v)
		case 13:
			rTime[1] = int64(v)
		case 14:
			response = data
		}
	}); err != nil {
		return err
	}
	from, to := netip.AddrPortFrom(qAddr, qPort), netip.AddrPortFrom(rAddr, rPort)
	if query != nil {
		d.message(time.Unix(qTime[0], qTime[1]), from, to, proto, query)
	}
	if response != nil {
		d.message(time.Unix(rTime[0], rTime[1]), to, from, proto, response)
	}
	if query == nil && response == nil {
		d.Other++
	}
	return nil
}
