// Package capturetest writes small captures, for the tests of what reads them.
package capturetest

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Packet is a DNS message over UDP and IPv4.
type Packet struct {
	Src, Dst netip.AddrPort
	Payload  []byte
}

// Pcap returns a pcap file with the packets, one per millisecond.
func Pcap(start time.Time, packets ...Packet) []byte {
	le, be := binary.LittleEndian, binary.BigEndian
	const linkRaw = 101
	b := le.AppendUint32(nil, 0xA1B2C3D4)
	b = le.AppendUint16(b, 2)
	b = le.AppendUint16(b, 4)
	b = append(b, make([]byte, 8)...)
	b = le.AppendUint32(b, 65535)
	b = le.AppendUint32(b, linkRaw)
	for i, p := range packets {
		at := start.Add(time.Duration(i) * time.Millisecond)
		n := 28 + len(p.Payload)
		b = le.AppendUint32(b, uint32(at.Unix()))
		b = le.AppendUint32(b, uint32(at.Nanosecond()/1000))
		b = le.AppendUint32(b, uint32(n))
		b = le.AppendUint32(b, uint32(n))
		b = append(b, 0x45, 0)
		b = be.AppendUint16(b, uint16(n))
		b = append(b, 0, 0, 0, 0, 64, 17, 0, 0)
		b = append(b, p.Src.Addr().AsSlice()...)
		b = append(b, p.Dst.Addr().AsSlice()...)
		b = be.AppendUint16(b, p.Src.Port())
		b = be.AppendUint16(b, p.Dst.Port())
		b = be.AppendUint16(b, uint16(8+len(p.Payload)))
		b = append(b, 0, 0)
		b = append(b, p.Payload...)
	}
	return b
}

// The addresses of the conversations: documentation ones, which nothing may be
// sent to.
var (
	Client = netip.MustParseAddrPort("192.0.2.1:40000")
	Server = netip.MustParseAddrPort("198.51.100.53:53")
)

// Ask adds the query to the packets, and the answer when there is one.
func Ask(packets []Packet, query, answer []byte) []Packet {
	packets = append(packets, Packet{Client, Server, query})
	if answer != nil {
		packets = append(packets, Packet{Server, Client, answer})
	}
	return packets
}
