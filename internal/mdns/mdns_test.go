package mdns

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/zonefile"
)

// lan answers from several devices, each with its own records.
type lan map[string]string

func (lan) Close() {}

func (l lan) Ask(queries [][]byte, _ time.Duration) ([]Packet, error) {
	var out []Packet
	for _, raw := range queries {
		got, err := l.ask(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, got...)
	}
	return out, nil
}

func (l lan) ask(raw []byte) ([]Packet, error) {
	q, err := dnsmsg.Unpack(raw)
	if err != nil {
		return nil, err
	}
	out := []Packet{{netip.MustParseAddr("192.0.2.250"), []byte("noise")}, {netip.MustParseAddr("192.0.2.251"), raw}}
	for addr, text := range l {
		records, errs := zonefile.Parse(strings.NewReader("$TTL 10\n"+text), "lan", "local", false)
		if len(errs) > 0 {
			return nil, errs[0]
		}
		m := &dnsmsg.Message{ID: q.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagAA, Questions: q.Questions}
		for _, r := range records {
			for _, x := range q.Questions {
				if dnsmsg.EqualName(x.Name, r.Name) && x.Type == r.Type {
					rr := r.RR
					rr.Class |= 0x8000
					m.Answers = append(m.Answers, rr)
				}
			}
		}
		if len(m.Answers) == 0 {
			continue
		}
		b, err := m.Pack()
		if err != nil {
			return nil, err
		}
		out = append(out, Packet{netip.MustParseAddr(addr), b})
	}
	return out, nil
}

const printer = `_services._dns-sd._udp PTR _ipp._tcp
_ipp._tcp PTR Front\032Desk\.._ipp._tcp
Front\032Desk\.._ipp._tcp SRV 0 0 631 printer
Front\032Desk\.._ipp._tcp TXT "txtvers=1" "ty=Some Printer"
printer A 192.0.2.10
printer AAAA 2001:db8::10
`

func TestDiscover(t *testing.T) {
	s := &Session{Net: lan{"192.0.2.10": printer, "192.0.2.20": "_services._dns-sd._udp PTR _ssh._tcp\n_ssh._tcp PTR gone._ssh._tcp\n"}}
	found, err := s.Discover(nil)
	if err != nil || len(found) != 2 {
		t.Fatalf("%+v, %v", found, err)
	}
	p := found[0]
	if p.Instance != "Front Desk." || p.Host != "printer.local." || p.Port != 631 || strings.Join(p.Addresses, " ") != "192.0.2.10 2001:db8::10" ||
		len(p.Text) != 2 || p.From[0] != "192.0.2.10" || p.Problem != "" {
		t.Errorf("%+v", p)
	}
	if found[1].Problem == "" {
		t.Errorf("%+v", found[1])
	}
	if len(s.Malformed) == 0 {
		t.Error("the noise was not noticed")
	}
	if c := s.Conflicts(); len(c) != 0 {
		t.Errorf("conflicts: %v", c)
	}
}

func TestConflicts(t *testing.T) {
	ask := func(l lan) []string {
		s := &Session{Net: l}
		for _, typ := range []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA} {
			if err := s.Ask(dnsmsg.Question{Name: "nas.local", Type: typ}); err != nil {
				t.Fatal(err)
			}
		}
		return s.Conflicts()
	}
	if c := ask(lan{"192.0.2.1": "nas A 192.0.2.1", "192.0.2.2": "nas A 192.0.2.2"}); len(c) != 1 || !strings.Contains(c[0], "nas.local A") || !strings.Contains(c[0], "several interfaces") {
		t.Errorf("two devices: %v", c)
	}
	// The same device, on two networks.
	same := "nas A 192.0.2.1\nnas A 198.51.100.1"
	if c := ask(lan{"192.0.2.1": same, "198.51.100.1": same}); len(c) != 0 {
		t.Errorf("one device: %v", c)
	}
}

func TestClean(t *testing.T) {
	if got := clean([]byte("a\x1b[31mé\xff")); got != "a?[31mé?" {
		t.Errorf("%q", got)
	}
}

// A device that announces too much cannot hold the program for long.
func TestDiscoverIsBounded(t *testing.T) {
	var zone strings.Builder
	for i := range 700 { // two questions for each
		fmt.Fprintf(&zone, "_x._tcp PTR i%d._x._tcp\n", i)
	}
	s := &Session{Net: lan{"192.0.2.10": zone.String()}}
	found, err := s.Discover([]string{"_x._tcp.local"})
	if err != nil || len(found) != 700 || s.asked != maxQuestions || s.Skipped != 1401-maxQuestions {
		t.Errorf("%d services, %d asked, %d skipped, %v", len(found), s.asked, s.Skipped, err)
	}
}

// Answers from another port than the one that was asked are ignored.
func TestAnswersFromAnotherPort(t *testing.T) {
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	right, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	wrong, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			_, from, err := right.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = wrong.WriteToUDPAddrPort([]byte("wrong"), from)
			_, _ = right.WriteToUDPAddrPort([]byte("right"), from)
		}
	}()
	n, err := Unicast(right.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	got, err := n.Ask([][]byte{[]byte("q")}, 200*time.Millisecond)
	if err != nil || len(got) == 0 {
		t.Fatalf("%v, %v", got, err)
	}
	for _, p := range got {
		if string(p.Data) != "right" {
			t.Errorf("%s: %q", p.From, p.Data)
		}
	}
}
