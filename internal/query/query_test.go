package query

import (
	"net/netip"
	"testing"

	"dnstoolkit/internal/dnsmsg"
)

func TestBuild(t *testing.T) {
	raw, _, err := Query{Name: "x.test", Type: dnsmsg.TypeA, Flags: dnsmsg.FlagRD | dnsmsg.FlagCD, Opcode: dnsmsg.OpcodeNotify, PadTo: 128,
		OPT: dnsmsg.OPTInfo{DO: true, Options: []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionNSID}}}}.Build()
	if err != nil || len(raw) != 128 {
		t.Fatalf("%d bytes, %v", len(raw), err)
	}
	m, err := dnsmsg.Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := m.OPT()
	info, _ := dnsmsg.ParseOPT(rr)
	if m.Opcode() != dnsmsg.OpcodeNotify || m.Flags&dnsmsg.FlagCD == 0 || !info.DO || info.UDPSize != 1232 || len(info.Options) != 2 {
		t.Errorf("%+v %+v", m, info)
	}
}

func TestSubnet(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.77": "192.0.2.0/24/0", "0": "0.0.0.0/0/0", "10.1.2.3/12": "10.0.0.0/12/0", "2001:db8:1:2::9": "2001:db8:1::/56/0"} {
		p, err := ParseSubnet(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if _, got := OptionText(SubnetOption(p)); got != want {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
	if _, err := ParseSubnet("192.0.2.0/33"); err == nil {
		t.Error("/33 was accepted")
	}
}

func TestReverseName(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":   "1.2.0.192.in-addr.arpa",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
	} {
		if got := ReverseName(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s = %s", in, got)
		}
	}
}

func TestOptionText(t *testing.T) {
	for _, tc := range []struct {
		code uint16
		data string
		want string
	}{
		{dnsmsg.EDNSOptionEDE, "\x00\x07late", `EDE 7 (Signature Expired): "late"`},
		{dnsmsg.EDNSOptionEDE, "\xff\xff", "EDE 65535"}, {dnsmsg.EDNSOptionEDE, "\x00\x23", "EDE 35 (Blocked by Upstream DNS Server)"},
		{dnsmsg.EDNSOptionEDE, "\x00\x24", "EDE 36"},
		{dnsmsg.EDNSOptionNSID, "ab", `NSID 6162 ("ab")`},
		{dnsmsg.EDNSOptionTCPKeep, "\x00\x64", "TCP-KEEPALIVE 10.0 s"},
		{dnsmsg.EDNSOptionSubnet, "\x00\x01\x18", "CLIENT-SUBNET 000118"},
		{4242, "\x01", "OPT4242 01"},
	} {
		if n, text := OptionText(dnsmsg.EDNSOption{Code: tc.code, Data: []byte(tc.data)}); n+" "+text != tc.want {
			t.Errorf("%s %s, want %s", n, text, tc.want)
		}
	}
}
