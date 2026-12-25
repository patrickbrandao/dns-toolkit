package dnsmsg

import (
	"encoding/hex"
	"testing"
)

// The first cases are test vectors of RFC 9460, appendix D.
func TestSVCBText(t *testing.T) {
	for _, tc := range []struct{ rdata, want string }{
		{"0010" + "03666f6f076578616d706c6503636f6d00" + "00030002" + "0035", "16 foo.example.com port=53"},
		{"0001" + "03666f6f076578616d706c6503636f6d00" + "029b0005" + "68656c6c6f", `1 foo.example.com key667="hello"`},
		{"0001" + "03666f6f076578616d706c6503636f6d00" + "029b0009" + "68656c6c6fd2716f6f", `1 foo.example.com key667="hello\210qoo"`},
		{"0001" + "03666f6f076578616d706c6503636f6d00" + "00060020" + "20010db8000000000000000000000001" + "20010db8000000000000000000530001",
			"1 foo.example.com ipv6hint=2001:db8::1,2001:db8::53:1"},
		{"0010" + "03666f6f076578616d706c65036f726700" + "00010009" + "026832", ""}, // shorter than it says
		{"0001" + "00" + "00010003" + "026832" + "00010003" + "056832", `1 . alpn="h2" key1="\005h2"`},
		{"0010" + "03666f6f076578616d706c65036f726700" + "0000000400010004" + "00010009" + "02683205" + "68332d3139" + "00040004" + "c0000201",
			`16 foo.example.org mandatory=alpn,ipv4hint alpn="h2,h3-19" ipv4hint=192.0.2.1`},
		{"0001" + "00" + "00010006" + "026832026833" + "00020000", `1 . alpn="h2,h3" no-default-alpn`},
		{"0001" + "00" + "00030001" + "35", `1 . key3="5"`},                                           // a port of one byte
		{"0001" + "00" + "0001000c" + "08665c6f6f2c626172" + "026832", `1 . alpn="f\\\\oo\\,bar,h2"`}, // RFC 9460, figure 10
		{"0001" + "00" + "00010003" + "022261", `1 . alpn="\"a"`},
		{"0000" + "03666f6f076578616d706c6503636f6d00", "0 foo.example.com"},
	} {
		data, err := hex.DecodeString(tc.rdata)
		if err != nil {
			t.Fatal(err)
		}
		m := &Message{Wire: data}
		got := m.RRText(RR{Name: "a.test", Type: TypeHTTPS, Data: data})
		if tc.want == "" { // malformed: the bytes, not a partial reading
			if len(got) < 2 || got[:2] != `\#` {
				t.Errorf("%s = %q, want the generic form", tc.rdata, got)
			}
		} else if got != tc.want {
			t.Errorf("%s = %q, want %q", tc.rdata, got, tc.want)
		}
	}
}
