package dnsmsg

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"
)

const hipKey = "AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D"

// The bytes are those that named-rrchecker of BIND 9.20.32 gives, except for CLA and IPN,
// which it does not know.
func TestOtherFormats(t *testing.T) {
	for _, tc := range []struct{ text, wire, back string }{
		{"WKS 10.0.0.1 tcp smtp domain http", "0A000001060000004000000400000080", "10.0.0.1 6 25 53 80"},
		{"WKS 10.0.0.1 6", "0A00000106", ""},
		{"APL 1:192.168.32.0/21", "00011503C0A820", ""},
		{"APL !1:192.168.38.0/28 2:FF00::/8", "00011C83C0A82600020801FF", "!1:192.168.38.0/28 2:ff00::/8"},
		{"APL 1:0.0.0.0/0", "00010000", ""},
		{"APL", "", ""},
		{"IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG", "0A0102C00002260103515379" + "86", ""},
		{"IPSECKEY 10 0 0 .", "0A0000", ""},
		{"IPSECKEY 10 2 2 2001:db8::1 AQNR", "0A020220010DB8000000000000000000000001010351", ""},
		{"IPSECKEY 10 3 2 Gw AQNR", "0A03020247770578746573740001" + "0351", "10 3 2 Gw.xtest. AQNR"},
		{"HIP 2 200100107B1A74DF365639CC39F1D578 AwEA rvs a.b.", "10020003200100107B1A74DF365639CC39F1D57803010003727673057874657374000161016200", "2 200100107B1A74DF365639CC39F1D578 AwEA rvs.xtest. a.b."},
		{"AMTRELAY 10 0 1 203.0.113.15", "0A01CB00710F", ""},
		{"AMTRELAY 10 1 2 2001:db8::15", "0A8220010DB8000000000000000000000015", ""},
		{"AMTRELAY 128 1 3 a.", "8083016100", ""},
		{"AMTRELAY 0 0 0 .", "0000", ""},
		{"CERT PKIX 65535 5 AAAA", "0001FFFF05000000", "1 65535 5 AAAA"},
		{"CERT oid 1 RSASHA256 AAAA", "00FE000108000000", "254 1 8 AAAA"},
		{"NSAP 0x47.0005.80", "47000580", "0x47000580"},
		{"NSAP-PTR a.", "016100", ""},
		{"GPOS -22.6882 116.8652 250.0", "082D32322E36383832083131362E38363532053235302E30", `"-22.6882" "116.8652" "250.0"`},
		{"NIMLOC 12 89 AB", "1289AB", "1289AB"},
		{"TALINK a. b.", "016100016200", ""},
		{"HHIT gwppM2ZmOCAwMTIz", "830A69336666382030313233", ""},
		{`WALLET "BTC" "abc"`, "0342544303616263", ""},
		{`CLA "TCP-v4"`, "065443502D7634", ""},
		{"IPN 3735928559", "00000000DEADBEEF", ""},
		{"DSYNC CDS notify 53 a.", "003B010035016100", "CDS NOTIFY 53 a."},
		{"DSYNC CDS 9 53 a.", "003B090035016100", ""},
	} {
		name, rest, _ := strings.Cut(tc.text, " ")
		typ, _ := TypeByName(name)
		data, err := ParseRDATA(typ, Tokens(strings.Fields(rest)...), "xtest")
		want, _ := hex.DecodeString(tc.wire)
		if err != nil || !bytes.Equal(data, want) {
			t.Errorf("%s: %X, %v; want %s", tc.text, data, err, tc.wire)
			continue
		}
		if tc.back == "" {
			tc.back = rest
		}
		if got := RDATAText(typ, data); got != tc.back && len(data) > 0 {
			t.Errorf("%s: written as %q", tc.text, got)
		}
	}
	for _, text := range []string{
		"WKS 10.0.0.1", "WKS 10.0.0.1 xyz", "WKS 10.0.0.1 6 nope", "WKS ::1 6", "APL 192.0.2.0/24", "APL 1:192.0.2.0/33", "APL 2:192.0.2.0/24", "APL 1:192.0.2.0",
		"IPSECKEY 10 1 2", "IPSECKEY 10 0 2 x. AQNR", "IPSECKEY 10 1 2 ::1 AQNR", "IPSECKEY 10 4 2 . AQNR", "IPSECKEY 256 0 0 .", "IPSECKEY 10 0 2 . !",
		"HIP 2 xx AwEA", "HIP 2 20", "HIP 2 20 !", "HIP 2 20 AwEA ..", "AMTRELAY 10 2 1 192.0.2.1", "AMTRELAY 10 0 1", "AMTRELAY 10 0 9 .", "AMTRELAY 10 0 0 . x",
		"CERT NOPE 1 1 AAAA", "NSAP 4700", "NSAP 0x4", "IPN x", "DHCID AAB=", // bits left over at the end
	} {
		name, rest, _ := strings.Cut(text, " ")
		typ, _ := TypeByName(name)
		if data, err := ParseRDATA(typ, Tokens(strings.Fields(rest)...), "."); err == nil {
			t.Errorf("%s was accepted: %X", text, data)
		}
	}
}

// Whatever comes from the network and has a format gives back the same bytes when its text
// is read.
func TestOtherFormatsFromNetwork(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, typ := range []uint16{11, 22, 42, 45, 55, 260} {
		good := 0
		for i := 0; i < 60000; i++ {
			d := make([]byte, r.Intn(24))
			r.Read(d)
			for j := range d {
				if r.Intn(3) > 0 {
					d[j] &= 3
				}
			}
			if CheckRDATA(typ, d) != nil {
				continue
			}
			good++
			back, err := ParseRDATA(typ, Tokens(strings.Fields(RDATAText(typ, d))...), ".")
			if typ == 11 { // zeros at the end add no port
				d, back = bytes.TrimRight(d, "\x00"), bytes.TrimRight(back, "\x00")
			}
			if err != nil || !bytes.Equal(back, d) {
				t.Fatalf("%s %X: %q gives %X, %v", TypeName(typ), d, RDATAText(typ, d), back, err)
			}
		}
		if good < 100 {
			t.Errorf("%s: only %d", TypeName(typ), good)
		}
	}
}

func TestSvcParams(t *testing.T) {
	for wire, ok := range map[string]bool{
		"": true, "0003000200500004000401020304": true, "000300020050": true, "00030002": false, "000300": false,
		"00040004010203040003000200" + "50": false, "000300020050000300020050": false,
	} {
		b, _ := hex.DecodeString(wire)
		if _, got := SvcParams(b); got != ok {
			t.Errorf("%s: %v", wire, got)
		}
	}
	if CharStrings([]byte{1, 'a', 5}) != nil || len(CharStrings([]byte{1, 'a', 0})) != 2 {
		t.Error("CharStrings")
	}
}
