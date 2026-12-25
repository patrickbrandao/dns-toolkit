package capture

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

var (
	client  = netip.MustParseAddrPort("192.0.2.1:40000")
	srvAddr = netip.MustParseAddrPort("198.51.100.53:53")
	epoch   = time.Unix(1700000000, 0)
	ports   = []uint16{53}
)

func message(t testing.TB, id uint16, name string, typ uint16, response bool, rcode int) []byte {
	t.Helper()
	m, err := dnsmsg.NewQuery(id, name, typ)
	if err != nil {
		t.Fatal(err)
	}
	if response {
		m.Flags |= dnsmsg.FlagQR
		m.SetRcode(rcode)
	}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ipPacket(src, dst netip.AddrPort, proto byte, transport []byte) []byte {
	var b []byte
	if src.Addr().Is4() {
		b = []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0}
		binary.BigEndian.PutUint16(b[2:], uint16(20+len(transport)))
	} else {
		b = []byte{0x60, 0, 0, 0, 0, 0, proto, 64}
		binary.BigEndian.PutUint16(b[4:], uint16(len(transport)))
	}
	b = append(b, src.Addr().AsSlice()...)
	b = append(b, dst.Addr().AsSlice()...)
	return append(b, transport...)
}

func udp(src, dst netip.AddrPort, payload []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(payload)))
	return ipPacket(src, dst, 17, append(append(b, 0, 0), payload...))
}

func tcp(src, dst netip.AddrPort, seq uint32, flags byte, payload []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint32(b, seq)
	b = append(b, 0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0)
	return ipPacket(src, dst, 6, append(b, payload...))
}

// pcap writes packets, one per millisecond, with a link header in front.
func pcap(o binary.AppendByteOrder, link uint32, header []byte, packets ...[]byte) []byte {
	b := o.AppendUint32(nil, 0xA1B2C3D4)
	b = o.AppendUint16(b, 2)
	b = o.AppendUint16(b, 4)
	b = append(b, make([]byte, 8)...)
	b = o.AppendUint32(b, 65535)
	b = o.AppendUint32(b, link)
	for i, p := range packets {
		p = append(append([]byte(nil), header...), p...)
		b = o.AppendUint32(b, uint32(epoch.Unix()))
		b = o.AppendUint32(b, uint32(i*1000))
		b = o.AppendUint32(b, uint32(len(p)))
		b = o.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func pcapng(packets ...[]byte) []byte {
	le := binary.LittleEndian
	block := func(typ uint32, body []byte) []byte {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		n := uint32(12 + len(body))
		return le.AppendUint32(append(le.AppendUint32(le.AppendUint32(nil, typ), n), body...), n)
	}
	out := block(0x0A0D0D0A, append([]byte{0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0}, bytes.Repeat([]byte{255}, 8)...))
	out = append(out, block(1, []byte{linkRaw, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0})...) // nanoseconds
	for i, p := range packets {
		ns := uint64(epoch.UnixNano()) + uint64(i)*1e6
		b := le.AppendUint32(nil, 0)
		b = le.AppendUint32(b, uint32(ns>>32))
		b = le.AppendUint32(b, uint32(ns))
		b = le.AppendUint32(b, uint32(len(p)))
		b = le.AppendUint32(b, uint32(len(p)))
		out = append(out, block(6, append(b, p...))...)
	}
	return out
}

func tapFile(t testing.TB) []byte {
	be := binary.BigEndian
	field := func(b []byte, num int, data []byte) []byte {
		return append(binary.AppendUvarint(binary.AppendUvarint(b, uint64(num<<3|2)), uint64(len(data))), data...)
	}
	number := func(b []byte, num int, v uint64) []byte {
		return binary.AppendUvarint(binary.AppendUvarint(b, uint64(num<<3)), v)
	}
	frame := func(typ uint64, ms uint32, query, response []byte) []byte {
		m := number(nil, 1, typ)
		m = number(m, 3, 3) // DoT
		m = field(m, 4, client.Addr().AsSlice())
		m = field(m, 5, srvAddr.Addr().AsSlice())
		m = number(number(m, 6, uint64(client.Port())), 7, 853)
		sec, nsec, msg, data := 8, 9, 10, query
		if response != nil {
			sec, nsec, msg, data = 12, 13, 14, response
		}
		m = number(m, sec, uint64(epoch.Unix()))
		m = binary.LittleEndian.AppendUint32(binary.AppendUvarint(m, uint64(nsec<<3|5)), ms*1e6)
		m = field(m, msg, data)
		tap := number(field(nil, 14, m), 15, 1)
		return append(be.AppendUint32(nil, uint32(len(tap))), tap...)
	}
	out := []byte{0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2}
	out = append(out, frame(5, 0, message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0), nil)...)
	out = append(out, frame(6, 7, nil, message(t, 1, "www.example.com", dnsmsg.TypeA, true, 0))...)
	return append(out, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3)
}

func read(t testing.TB, data []byte) ([]Event, Counters, error) {
	t.Helper()
	var out []Event
	c, err := Read(bytes.NewReader(data), ports, func(e Event) { out = append(out, e) })
	return out, c, err
}

func TestFormats(t *testing.T) {
	q, r := message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0), message(t, 1, "www.example.com", dnsmsg.TypeA, true, 0)
	a, b := udp(client, srvAddr, q), udp(srvAddr, client, r)
	c6, s6 := netip.MustParseAddrPort("[2001:db8::1]:40000"), netip.MustParseAddrPort("[2001:db8::53]:53")
	eth := append(make([]byte, 12), 8, 0)
	for name, data := range map[string][]byte{
		"pcap":            pcap(binary.LittleEndian, linkRaw, nil, a, b),
		"big-endian pcap": pcap(binary.BigEndian, linkRaw, nil, a, b),
		"Ethernet":        pcap(binary.LittleEndian, linkEthernet, eth, a, b),
		"VLAN":            pcap(binary.LittleEndian, linkEthernet, append(make([]byte, 12), 0x81, 0, 0, 5, 8, 0), a, b),
		"Linux cooked":    pcap(binary.LittleEndian, linkSLL, make([]byte, 16), a, b),
		"Linux cooked 2":  pcap(binary.LittleEndian, linkSLL2, make([]byte, 20), a, b),
		"BSD loopback":    pcap(binary.LittleEndian, linkNull, []byte{2, 0, 0, 0}, a, b),
		"IPv6":            pcap(binary.LittleEndian, linkRaw, nil, udp(c6, s6, q), udp(s6, c6, r)),
		"pcapng":          pcapng(a, b),
		"dnstap":          tapFile(t),
	} {
		events, _, err := read(t, data)
		if err != nil || len(events) != 2 || events[0].Msg == nil || events[0].Msg.QR() || !events[1].Msg.QR() {
			t.Errorf("%s: %d events, %v", name, len(events), err)
			continue
		}
		if events[0].Src.Port() != 40000 || events[1].Dst != events[0].Src || !events[0].Time.Equal(epoch) || !events[1].Time.After(epoch) {
			t.Errorf("%s: %+v %+v", name, events[0], events[1])
		}
		// Cut anywhere, it must end in an error or in fewer messages.
		for n := 0; n < len(data); n += 7 {
			if events, _, err := read(t, data[:n]); err == nil && len(events) == 2 && name != "dnstap" {
				t.Errorf("%s cut at %d: nothing noticed", name, n)
			}
		}
	}
	if _, _, err := read(t, []byte("not a capture")); err == nil {
		t.Error("text was accepted")
	}
}

func TestTCP(t *testing.T) {
	framed := func(id uint16) []byte {
		m := message(t, id, "www.example.com", dnsmsg.TypeA, false, 0)
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)
	}
	data := append(append(framed(1), framed(2)...), framed(3)...)
	const syn = 2
	for name, tc := range map[string]struct {
		packets [][]byte
		want    int
		lost    int
	}{
		"in one piece":   {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 10, 0, data)}, 3, 0},
		"in pieces":      {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 10, 0, data[:1]), tcp(client, srvAddr, 11, 0, data[1:50]), tcp(client, srvAddr, 60, 0, data[50:])}, 3, 0},
		"out of order":   {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 60, 0, data[50:]), tcp(client, srvAddr, 10, 0, data[:50])}, 3, 0},
		"sent again":     {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 10, 0, data[:50]), tcp(client, srvAddr, 10, 0, data)}, 3, 0},
		"late start":     {[][]byte{tcp(client, srvAddr, 500, 0, framed(7))}, 1, 0},
		"a hole":         {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 60, 0, data[50:])}, 0, 1},
		"overlapping":    {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 50, 0, data[40:]), tcp(client, srvAddr, 10, 0, data[:60])}, 3, 0},
		"inside another": {[][]byte{tcp(client, srvAddr, 9, syn, nil), tcp(client, srvAddr, 30, 0, data[20:25]), tcp(client, srvAddr, 10, 0, data)}, 3, 0},
		"wraps around":   {[][]byte{tcp(client, srvAddr, 0xFFFFFFF0, syn, nil), tcp(client, srvAddr, 0xFFFFFFF1, 0, data[:50]), tcp(client, srvAddr, 35, 0, data[50:])}, 3, 0},
	} {
		events, c, err := read(t, pcap(binary.LittleEndian, linkRaw, nil, tc.packets...))
		if err != nil || len(events) != tc.want || c.Lost != tc.lost {
			t.Errorf("%s: %d events, %d lost, %v", name, len(events), c.Lost, err)
		}
	}
}

// Connections whose end was not captured give way to new ones.
func TestIdleStreams(t *testing.T) {
	d := newDecoder(ports, func(Event) {})
	from := func(i int) flow {
		return flow{netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 4000), srvAddr}
	}
	for i := range maxStreams {
		d.tcp(epoch, from(i), 1, 2, nil)
	}
	d.tcp(epoch.Add(time.Second), from(maxStreams), 1, 2, nil)
	if len(d.streams) != maxStreams {
		t.Fatalf("%d streams", len(d.streams))
	}
	d.tcp(epoch.Add(streamIdle), from(maxStreams), 1, 2, nil)
	if len(d.streams) != 1 {
		t.Errorf("%d streams after a long silence", len(d.streams))
	}
}

// A message captured only in part is not a malformed one.
func TestCutPackets(t *testing.T) {
	q := message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0)
	whole := udp(client, srvAddr, q)
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	stream := tcp(client, srvAddr, 10, 0, framed)
	web := netip.MustParseAddrPort("192.0.2.1:80")
	for name, tc := range map[string]struct {
		packets            [][]byte
		events, cut, other int
	}{
		"UDP":     {[][]byte{whole[:len(whole)-9], whole}, 1, 1, 0},
		"TCP":     {[][]byte{tcp(client, srvAddr, 9, 2, nil), stream[:len(stream)-3], tcp(client, srvAddr, 10+uint32(len(framed)), 0, framed)}, 1, 1, 0},
		"not DNS": {[][]byte{udp(web, web, q)[:40]}, 0, 0, 1},
		"padded":  {[][]byte{append(append([]byte(nil), whole...), 0, 0, 0)}, 1, 0, 0},
	} {
		events, c, err := read(t, pcap(binary.LittleEndian, linkRaw, nil, tc.packets...))
		if err != nil || len(events) != tc.events || c.Cut != tc.cut || c.Other != tc.other {
			t.Errorf("%s: %d events, %+v, %v", name, len(events), c, err)
		}
		for _, e := range events {
			if e.Msg == nil {
				t.Errorf("%s: %v", name, e.Err)
			}
		}
	}
}

// With a filter about the answer no query is chosen, so the answers tell who
// asked what.
func TestStatsByResponse(t *testing.T) {
	s := &Stats{Levels: 2, Timeout: time.Second, ByResponse: OnlyResponses("servfail")}
	raw := message(t, 1, "www.example.com", dnsmsg.TypeA, true, dnsmsg.RcodeServFail)
	m, err := dnsmsg.Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	s.Add(Event{Time: epoch, Src: srvAddr, Dst: client, Proto: "udp", Size: len(raw), Msg: m})
	v := s.View(0)
	if v.Responses != 1 || v.Unmatched != 0 || v.Queries != 0 {
		t.Errorf("%+v", v)
	}
	for table, want := range map[string]string{"clients": client.Addr().String(), "servers": srvAddr.Addr().String(), "names": "example.com", "types": "A", "rcodes": "SERVFAIL"} {
		if c := v.Tables[table]; len(c) != 1 || c[0].Key != want {
			t.Errorf("%s: %+v, want %s", table, c, want)
		}
	}
	for f := range Filters {
		q := dnsmsg.Question{Name: "10.0.0.1", Type: dnsmsg.TypeA}
		if OnlyResponses(f) && Filters[f].Match(q, dnsmsg.RcodeServFail, false) {
			t.Errorf("%s matches a query", f)
		}
	}
}

func TestStats(t *testing.T) {
	other := netip.MustParseAddrPort("192.0.2.77:40000")
	at := func(ms int) time.Time { return epoch.Add(time.Duration(ms) * time.Millisecond) }
	s := &Stats{Levels: 2, Timeout: time.Second}
	send := func(ms int, src, dst netip.AddrPort, raw []byte) {
		m, err := dnsmsg.Unpack(raw)
		s.Add(Event{Time: at(ms), Src: src, Dst: dst, Proto: "udp", Size: len(raw), Msg: m, Err: err})
	}
	send(0, client, srvAddr, message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0))
	send(10, srvAddr, client, message(t, 1, "WWW.example.com", dnsmsg.TypeA, true, 0))
	send(20, other, srvAddr, message(t, 2, "a.b.printer", dnsmsg.TypeA, false, 0))
	send(50, srvAddr, other, message(t, 2, "a.b.printer", dnsmsg.TypeA, true, dnsmsg.RcodeNXDomain))
	send(60, client, srvAddr, message(t, 3, "10.1.2.3", dnsmsg.TypeA, false, 0))
	send(70, client, srvAddr, message(t, 3, "10.1.2.3", dnsmsg.TypeA, false, 0)) // again
	send(80, srvAddr, client, message(t, 9, "nobody.asked", dnsmsg.TypeA, true, 0))
	send(90, client, srvAddr, []byte("x"))
	send(5000, client, srvAddr, message(t, 4, "1.0.168.192.in-addr.arpa", dnsmsg.TypePTR, false, 0))
	v := s.View(1)
	if v.Queries != 5 || v.Responses != 3 || v.Malformed != 1 || v.Repeated != 1 || v.Unanswered != 1 || v.Undecided != 1 || v.Unmatched != 1 {
		t.Errorf("%+v", v)
	}
	if len(v.Latency) != 1 || v.Latency[0].MinMS != 10 || v.Latency[0].MaxMS != 30 || v.Slowest[0].Lost != 1 || v.Slowest[0].AvgMS != 20 {
		t.Errorf("latency %+v, servers %+v", v.Latency, v.Slowest)
	}
	if c := v.Tables["clients"]; len(c) != 2 || c[0] != (Count{"192.0.2.1", 4, 80}) || c[1].Key != "(1 others)" {
		t.Errorf("clients: %+v", c)
	}
	all := s.View(0)
	suspects := map[string]int{}
	for _, c := range all.Tables["suspects"] {
		f, _, _ := strings.Cut(c.Key, ":")
		suspects[f] = c.Count
	}
	if suspects["a-for-a"] != 2 || suspects["rfc1918-ptr"] != 1 || suspects["unknown-tlds"] != 3 {
		t.Errorf("suspects: %v", suspects)
	}
	if n := all.Tables["names"]; n[0].Key != "2.3" || Level("www.example.com", 0) != "www.example.com" || Level(".", 3) != "." {
		t.Errorf("names: %+v", n)
	}
	masked := &Stats{Mask: true}
	if l := masked.Describe(Event{Src: client, Dst: srvAddr, Proto: "udp", Msg: &dnsmsg.Message{}}); l.Src != "192.0.2.0/24" || l.Dst != srvAddr.String() {
		t.Errorf("masked: %+v", l)
	}
}

// Which end is the client is only known when the message can be read.
func TestMask(t *testing.T) {
	c6, s6 := netip.MustParseAddrPort("[2001:db8:1:2::1]:40000"), netip.MustParseAddrPort("[2001:db8:3:4::53]:53")
	s := &Stats{Mask: true, Timeout: time.Second}
	for _, tc := range []struct {
		src, dst         netip.AddrPort
		wantSrc, wantDst string
	}{
		{client, srvAddr, "192.0.2.0/24", "198.51.100.0/24"},
		{srvAddr, client, "198.51.100.0/24", "192.0.2.0/24"},
		{s6, c6, "2001:db8:3::/48", "2001:db8:1::/48"},
	} {
		l := s.Describe(Event{Src: tc.src, Dst: tc.dst, Proto: "udp", Err: dnsmsg.ErrTruncated})
		if l.Kind != "malformed" || l.Src != tc.wantSrc || l.Dst != tc.wantDst {
			t.Errorf("%+v", l)
		}
	}
	// Servers are not clients: two in the same /24 stay apart.
	second := netip.MustParseAddrPort("198.51.100.54:53")
	for i, srv := range []netip.AddrPort{srvAddr, second} {
		m, err := dnsmsg.Unpack(message(t, uint16(i), "www.example.com", dnsmsg.TypeA, false, 0))
		if err != nil {
			t.Fatal(err)
		}
		s.Add(Event{Time: epoch, Src: client, Dst: srv, Proto: "udp", Msg: m})
	}
	v := s.View(0)
	if len(v.Tables["servers"]) != 2 || len(v.Slowest) != 2 || v.Tables["clients"][0].Key != "192.0.2.0/24" {
		t.Errorf("servers %+v, clients %+v", v.Tables["servers"], v.Tables["clients"])
	}
}

// The QR bit may be wrong: when the ports disagree, no end is shown in full.
func TestMaskWithWrongQR(t *testing.T) {
	c6, s6 := netip.MustParseAddrPort("[2001:db8:1:2::1]:40000"), netip.MustParseAddrPort("[2001:db8:3:4::53]:53")
	fromServer := netip.AddrPortFrom(client.Addr(), 53)
	for name, tc := range map[string]struct {
		src, dst netip.AddrPort
		qr       bool
		server   string // as it is shown
	}{
		"query":                     {client, srvAddr, false, "198.51.100.53"},
		"answer":                    {srvAddr, client, true, "198.51.100.53"},
		"port 53 at both ends":      {fromServer, srvAddr, false, "198.51.100.53"},
		"answer from the client":    {client, srvAddr, true, "198.51.100.0/24"},
		"query from the server":     {srvAddr, client, false, "198.51.100.0/24"},
		"answer from the client, 6": {c6, s6, true, "2001:db8:3::/48"},
		"query from the server, 6":  {s6, c6, false, "2001:db8:3::/48"},
	} {
		m, err := dnsmsg.Unpack(message(t, 1, "www.example.com", dnsmsg.TypeA, tc.qr, 0))
		if err != nil {
			t.Fatal(err)
		}
		e := Event{Time: epoch, Src: tc.src, Dst: tc.dst, Proto: "udp", Msg: m}
		for _, byResponse := range []bool{false, true} {
			s := &Stats{Mask: true, Timeout: time.Second, Ports: []uint16{53}, ByResponse: byResponse}
			s.Add(e)
			l := s.Describe(e)
			all := fmt.Sprintf("%+v %+v", l, s.View(0))
			for _, a := range []netip.AddrPort{client, c6} {
				if strings.Contains(all, a.Addr().String()+" ") || strings.Contains(all, a.Addr().String()+":") || strings.Contains(all, a.Addr().String()+"]") {
					t.Errorf("%s: the client is shown: %s", name, all)
				}
			}
			if !strings.HasPrefix(l.Src, tc.server) && !strings.HasPrefix(l.Dst, tc.server) {
				t.Errorf("%s: server in %+v, want %s", name, l, tc.server)
			}
		}
	}
}

func TestLateAnswers(t *testing.T) {
	question, err := dnsmsg.Unpack(message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := dnsmsg.Unpack(message(t, 1, "www.example.com", dnsmsg.TypeA, true, 0))
	if err != nil {
		t.Fatal(err)
	}
	at := func(ms int) time.Time { return epoch.Add(time.Duration(ms) * time.Millisecond) }
	s := &Stats{Timeout: time.Second}
	s.Add(Event{Time: at(0), Src: client, Dst: srvAddr, Proto: "udp", Msg: question})
	s.Add(Event{Time: at(1500), Src: srvAddr, Dst: client, Proto: "udp", Msg: reply})
	if v := s.View(0); v.Unanswered != 1 || v.Unmatched != 1 || len(v.Latency) != 0 || v.Slowest[0].Lost != 1 || v.Slowest[0].Answers != 0 {
		t.Errorf("late answer: %+v", v)
	}
	s = &Stats{Timeout: time.Second}
	s.Add(Event{Time: at(0), Src: client, Dst: srvAddr, Proto: "udp", Msg: question})
	s.Add(Event{Time: at(5000), Src: client, Dst: srvAddr, Proto: "udp", Msg: question})
	s.Add(Event{Time: at(5010), Src: srvAddr, Dst: client, Proto: "udp", Msg: reply})
	if v := s.View(0); v.Repeated != 0 || v.Unanswered != 1 || len(v.Latency) != 1 || v.Latency[0].MaxMS != 10 {
		t.Errorf("asked again later: %+v", v)
	}
}

// RFC 5936 §2.2: after the first message of a zone transfer the question may be
// missing, and there may be any number of messages. Errors may lack it too.
func TestAnswersWithoutQuestion(t *testing.T) {
	msg := func(id, typ uint16, response, question bool, rcode int) *dnsmsg.Message {
		m, err := dnsmsg.Unpack(message(t, id, "example.com", typ, response, rcode))
		if err != nil {
			t.Fatal(err)
		}
		if !question {
			m.Questions = nil
		}
		return m
	}
	const axfr, a = dnsmsg.TypeAXFR, dnsmsg.TypeA
	type step struct {
		ms int
		m  *dnsmsg.Message
	}
	for name, tc := range map[string]struct {
		proto                          string
		steps                          []step
		answers, unmatched, unanswered int
	}{
		"transfer": {"tcp", []step{{0, msg(1, axfr, false, true, 0)}, {10, msg(1, axfr, true, true, 0)}, {900, msg(1, axfr, true, false, 0)},
			{1800, msg(1, axfr, true, true, 0)}, {2700, msg(1, axfr, true, false, 0)}}, 1, 0, 0},
		"transfer, silent for too long": {"tcp", []step{{0, msg(1, axfr, false, true, 0)}, {10, msg(1, axfr, true, true, 0)}, {1500, msg(1, axfr, true, false, 0)}}, 1, 1, 0},
		"another transfer":              {"tcp", []step{{0, msg(1, axfr, false, true, 0)}, {10, msg(1, axfr, true, true, 0)}, {20, msg(2, axfr, true, false, 0)}}, 1, 1, 0},
		"ID in use again":               {"tcp", []step{{0, msg(1, axfr, false, true, 0)}, {10, msg(1, axfr, true, true, 0)}, {20, msg(1, a, false, true, 0)}, {30, msg(1, a, true, true, 0)}, {40, msg(1, a, true, false, 0)}}, 2, 1, 0},
		"answered twice":                {"tcp", []step{{0, msg(1, a, false, true, 0)}, {10, msg(1, a, true, true, 0)}, {20, msg(1, a, true, true, 0)}}, 1, 1, 0},
		"UDP has one answer":            {"udp", []step{{0, msg(1, axfr, false, true, 0)}, {10, msg(1, axfr, true, true, 0)}, {20, msg(1, axfr, true, true, 0)}}, 1, 1, 0},
		"error": {"udp", []step{{0, msg(1, a, false, true, 0)}, {10, msg(1, a, true, false, dnsmsg.RcodeFormErr)}, {2000, msg(2, a, false, true, 0)},
			{2010, msg(2, a, true, true, 0)}}, 2, 0, 0},
		"late error": {"udp", []step{{0, msg(1, a, false, true, 0)}, {1500, msg(1, a, true, false, dnsmsg.RcodeFormErr)}}, 0, 1, 1},
	} {
		s := &Stats{Timeout: time.Second}
		for _, st := range tc.steps {
			e := Event{Time: epoch.Add(time.Duration(st.ms) * time.Millisecond), Src: client, Dst: srvAddr, Proto: tc.proto, Msg: st.m}
			if st.m.QR() {
				e.Src, e.Dst = e.Dst, e.Src
			}
			s.Add(e)
		}
		v := s.View(0)
		if v.Slowest[0].Answers != tc.answers || v.Unmatched != tc.unmatched || v.Unanswered != tc.unanswered {
			t.Errorf("%s: %d answers, %d without a query, %d unanswered", name, v.Slowest[0].Answers, v.Unmatched, v.Unanswered)
		}
		if len(s.asked) != len(s.waiting) {
			t.Errorf("%s: %d kept for %d waiting", name, len(s.asked), len(s.waiting))
		}
	}
}

// With the table full, each query must not cost a pass over all of it.
func TestFullTable(t *testing.T) {
	m, err := dnsmsg.Unpack(message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0))
	if err != nil {
		t.Fatal(err)
	}
	s := &Stats{Timeout: time.Second}
	add := func(i int, at time.Time) {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 40000)
		s.Add(Event{Time: at, Src: src, Dst: srvAddr, Proto: "udp", Msg: m})
	}
	for i := 0; i < maxKeys; i++ {
		add(i, epoch)
	}
	start := time.Now()
	for i := 0; i < 20000; i++ {
		add(maxKeys+i, epoch.Add(-time.Duration(i%3)*time.Microsecond)) // slightly out of order
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("20000 queries took %s", d)
	}
	add(maxKeys+20000, epoch.Add(2*time.Second))
	if len(s.waiting) != 1 || s.unanswered != maxKeys {
		t.Errorf("%d waiting, %d unanswered", len(s.waiting), s.unanswered)
	}
}

func TestSelect(t *testing.T) {
	ev := func(name string, typ uint16, response bool, rcode int) Event {
		m, err := dnsmsg.Unpack(message(t, 1, name, typ, response, rcode))
		return Event{Src: client, Dst: srvAddr, Msg: m, Err: err}
	}
	e := ev("www.example.com", dnsmsg.TypeA, false, 0)
	for _, tc := range []struct {
		sel  Select
		e    Event
		want bool
	}{
		{Select{}, Event{}, true},
		{Select{Name: "example.com"}, e, true},
		{Select{Name: "example.org"}, e, false},
		{Select{Type: dnsmsg.TypeA}, e, true},
		{Select{Type: dnsmsg.TypeMX}, e, false},
		{Select{Host: netip.MustParsePrefix("192.0.2.0/24")}, e, true},
		{Select{Host: netip.MustParsePrefix("10.0.0.0/8")}, e, false},
		{Select{Filter: "refused"}, e, false},
		{Select{Filter: "refused"}, ev("x.com", dnsmsg.TypeA, true, dnsmsg.RcodeRefused), true},
		{Select{Filter: "unknown-tlds"}, ev("x.localdomain", dnsmsg.TypeA, false, 0), true},
		{Select{Filter: "unknown-tlds"}, e, false},
		{Select{Filter: "qtype-any"}, ev("x.com", dnsmsg.TypeANY, false, 0), true},
		{Select{Name: "example.com"}, Event{Src: client, Dst: srvAddr}, false},
	} {
		if got := tc.sel.Match(tc.e); got != tc.want {
			t.Errorf("%+v: %v", tc.sel, got)
		}
	}
}

// broken was written by hand: files that were cut, or whose lengths lie.
func broken(t testing.TB) map[string][]byte {
	le, be := binary.LittleEndian, binary.BigEndian
	q := message(t, 1, "www.example.com", dnsmsg.TypeA, false, 0)
	good := pcap(le, linkRaw, nil, udp(client, srvAddr, q))
	set := func(b []byte, at int, bytes ...byte) []byte {
		b = append([]byte(nil), b...)
		copy(b[at:], bytes)
		return b
	}
	block := func(typ, length uint32, body ...byte) []byte {
		return append(le.AppendUint32(le.AppendUint32(nil, typ), length), body...)
	}
	section := pcapng()
	v6 := netip.MustParseAddrPort("[2001:db8::1]:40000")
	withOptions := udp(v6, netip.MustParseAddrPort("[2001:db8::53]:53"), q)
	withOptions[6] = 0 // the UDP header is read as a hop-by-hop header
	return map[string][]byte{
		"pcap cut in its header":            good[:20],
		"pcap cut in a packet header":       good[:30],
		"pcap cut in a packet":              good[:len(good)-5],
		"pcap packet of 4 GiB":              set(good, 32, 255, 255, 255, 255),
		"pcap packet of no bytes":           set(good, 32, 0, 0, 0, 0),
		"pcap of an unknown link":           set(good, 20, 250),
		"pcap in nanoseconds, big-endian":   set(pcap(be, linkRaw, nil, udp(client, srvAddr, q)), 0, 0xa1, 0xb2, 0x3c, 0x4d),
		"IPv4 header longer than the data":  pcap(le, linkRaw, nil, set(udp(client, srvAddr, q), 0, 0x4f)[:30]),
		"IPv4 header of 0 bytes":            pcap(le, linkRaw, nil, set(udp(client, srvAddr, q), 0, 0x40)),
		"IPv4 total length of 1":            pcap(le, linkRaw, nil, set(udp(client, srvAddr, q), 2, 0, 1)),
		"IP version 7":                      pcap(le, linkRaw, nil, set(udp(client, srvAddr, q), 0, 0x75)),
		"IPv6 extension header past":        pcap(le, linkRaw, nil, set(withOptions, 41, 255)),
		"UDP length of 7":                   pcap(le, linkRaw, nil, set(udp(client, srvAddr, q), 24, 0, 7)),
		"UDP length past the end":           pcap(le, linkRaw, nil, set(udp(client, srvAddr, q), 24, 255, 255)),
		"TCP header longer than the data":   pcap(le, linkRaw, nil, set(tcp(client, srvAddr, 1, 2, nil), 32, 0xf0)),
		"TCP message longer than the rest":  pcap(le, linkRaw, nil, tcp(client, srvAddr, 1, 2, nil), tcp(client, srvAddr, 2, 0, []byte{255, 255, 1})),
		"TCP messages of no bytes":          pcap(le, linkRaw, nil, tcp(client, srvAddr, 1, 2, nil), tcp(client, srvAddr, 2, 0, make([]byte, 9))),
		"TCP segment half the numbers away": pcap(le, linkRaw, nil, tcp(client, srvAddr, 1, 2, nil), tcp(client, srvAddr, 2+1<<31, 0, []byte{0, 9, 1})),
		"Ethernet with a cut VLAN":          pcap(le, linkEthernet, nil, append(make([]byte, 12), 0x81, 0, 0, 1)),
		"pcapng cut in its first block":     section[:14],
		"pcapng with a block of 0 bytes":    append(append([]byte(nil), section...), block(6, 0)...),
		"pcapng with a block of 4 GiB":      append(append([]byte(nil), section...), block(6, 0xfffffffc)...),
		"pcapng packet without interface":   append(append([]byte(nil), section...), append(block(6, 32, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), 32, 0, 0, 0)...),
		"pcapng packet longer than its own": append(append([]byte(nil), section...), append(block(6, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0), 32, 0, 0, 0)...),
		"dnstap cut in a frame":             tapFile(t)[:40],
		"dnstap frame of 4 GiB":             {0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2, 255, 255, 255, 255},
		"dnstap number without end":         append([]byte{0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, 12}, bytes.Repeat([]byte{255}, 12)...),
		"dnstap field past the end":         {0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, 3, 14<<3 | 2, 200, 1},
	}
}

// Nothing in a broken file may be taken for a message, nor stop the reader
// from ending.
func TestBroken(t *testing.T) {
	for name, data := range broken(t) {
		events, _, _ := read(t, data)
		good := 0
		for _, e := range events {
			if e.Msg != nil {
				good++
			}
		}
		if want := map[bool]int{true: 1}[strings.HasPrefix(name, "pcap in nano")]; good != want {
			t.Errorf("%s: %d messages", name, good)
		}
	}
}

func FuzzRead(f *testing.F) {
	q := message(f, 1, "www.example.com", dnsmsg.TypeA, false, 0)
	f.Add(pcap(binary.LittleEndian, linkEthernet, append(make([]byte, 12), 8, 0), udp(client, srvAddr, q)))
	f.Add(pcap(binary.BigEndian, linkRaw, nil, tcp(client, srvAddr, 1, 2, nil), tcp(client, srvAddr, 2, 0, append([]byte{0, byte(len(q))}, q...))))
	f.Add(pcapng(udp(client, srvAddr, q)))
	f.Add(tapFile(f))
	for _, data := range broken(f) {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s := &Stats{Levels: 2, Timeout: time.Second}
		_, _ = Read(bytes.NewReader(data), ports, func(e Event) {
			_ = s.Describe(e)
			s.Add(e)
		})
		s.View(5)
	})
}
