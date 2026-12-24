package dnsmsg

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// Example from RFC 4034 section 5.4 (SHA-1) and RFC 4509 section 2.3 (SHA-256).
func TestDSMatchesRFCExample(t *testing.T) {
	key, err := base64.StdEncoding.DecodeString(
		"AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==")
	if err != nil {
		t.Fatal(err)
	}
	dnskey := append([]byte{1, 0, 3, 5}, key...)
	if tag := KeyTag(dnskey); tag != 60485 {
		t.Errorf("key tag = %d, want 60485", tag)
	}
	for digestType, want := range map[byte]string{
		1: "2BB183AF5F22588179A53B0A98631FAD1A292118",
		2: "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A",
	} {
		digest, _ := hex.DecodeString(want)
		ds := append([]byte{60485 >> 8, 60485 & 0xFF, 5, digestType}, digest...)
		if match, known := DSMatches("dskey.example.com", ds, dnskey); !match || !known {
			t.Errorf("digest type %d: match=%v known=%v", digestType, match, known)
		}
		ds[len(ds)-1] ^= 1
		if match, _ := DSMatches("dskey.example.com", ds, dnskey); match {
			t.Errorf("digest type %d: altered digest still matches", digestType)
		}
	}
	if _, known := DSMatches("dskey.example.com", []byte{0, 1, 5, 99, 1}, dnskey); known {
		t.Error("digest type 99 reported as known")
	}
	if match, _ := DSMatches("dskey.example.com", []byte{1}, dnskey); match {
		t.Error("truncated DS matches")
	}
}

func TestSubdomainOf(t *testing.T) {
	for _, c := range []struct {
		name, zone string
		want       bool
	}{
		{"www.Example.com", "example.COM.", true}, {"example.com", "example.com", true},
		{"badexample.com", "example.com", false}, {"com", "example.com", false}, {"com", ".", true},
	} {
		if got := SubdomainOf(c.name, c.zone); got != c.want {
			t.Errorf("SubdomainOf(%q, %q) = %v", c.name, c.zone, got)
		}
	}
}
