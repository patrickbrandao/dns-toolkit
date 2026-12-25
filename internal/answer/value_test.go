package answer

import (
	"testing"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/zonefile"
)

func TestMissing(t *testing.T) {
	for _, tc := range []struct {
		typ, got, want string
		missing        bool
	}{
		{"AAAA", "2001:db8::1", "2001:0DB8:0:0::1", false}, {"AAAA", "2001:db8::1", "2001:db8::2", true},
		{"A", "192.0.2.1", " 192.0.2.1 ", false},
		{"TXT", `"v=spf1 -all"`, "v=spf1 -all", false}, {"TXT", `"v=spf1 -all"`, `"v=spf1 -all"`, false},
		{"TXT", `"v=spf1 " "-all"`, "v=spf1 -all", false}, {"TXT", `"a\"b;c"`, `a"b;c`, false}, {"TXT", `"a"`, "b", true},
		{"MX", "10 mail.example.com", "10 Mail.Example.com.", false}, {"MX", "10 mail.example.com", "20 mail.example.com", true},
		{"CAA", `0 issue "ca.example"`, "0 issue ca.example", false},
		{"DS", "1 13 2 " + hex64, "1 13 2 " + hex64[:32] + " " + hex64[32:], false},
	} {
		if _, missing := Missing(tc.typ, []string{tc.got}, []string{tc.want}); missing != tc.missing {
			t.Errorf("%s %q in %q: missing %v", tc.typ, tc.want, tc.got, missing)
		}
	}
}

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestCheckValue(t *testing.T) {
	for _, v := range [][2]string{{"A", "192.0.2.1"}, {"AAAA", "2001:DB8::1"}, {"TXT", "any text; at all"}, {"MX", "10 mail"}, {"TYPE999", `\# 1 00`}} {
		if err := CheckValue(v[0], v[1]); err != nil {
			t.Error(err)
		}
	}
	for _, v := range [][2]string{{"A", "2001:db8::1"}, {"A", "www"}, {"AAAA", "192.0.2.1"}, {"MX", "mail.example"}, {"TXT", " "}, {"TXT", `"open`}, {"A", "192.0.2.1\nx A 192.0.2.2"}} {
		if CheckValue(v[0], v[1]) == nil {
			t.Errorf("%s %q accepted", v[0], v[1])
		}
	}
}

// The case of names is not a difference in any type; that of text is.
func TestCaseOfNamesInData(t *testing.T) {
	data := func(text string) string {
		rr, err := zonefile.ParseRecord("a.test. 0 IN "+text, ".", 0)
		if err != nil {
			t.Fatal(err)
		}
		m := &dnsmsg.Message{Flags: dnsmsg.FlagQR, Questions: []dnsmsg.Question{{Name: "a.test", Type: rr.Type, Class: 1}}, Answers: []dnsmsg.RR{rr}}
		raw, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if m, err = dnsmsg.Unpack(raw); err != nil {
			t.Fatal(err)
		}
		return FromMessage(m).Records[0].Data
	}
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"DNAME Other.Test.", "DNAME other.test.", true},
		{`NAPTR 1 1 "u" "E2U+sip" "" SIP.Test.`, `NAPTR 1 1 "u" "E2U+sip" "" sip.test.`, true},
		{`NAPTR 1 1 "u" "E2U+sip" "" sip.test.`, `NAPTR 1 1 "u" "e2u+sip" "" sip.test.`, false},
		{"SVCB 1 Svc.Test. port=1", "SVCB 1 svc.test. port=1", true}, {"HTTPS 1 Svc.Test.", "HTTPS 1 svc.test.", true},
		{"MX 1 Mail.Test.", "MX 1 mail.test.", true}, {"TXT Key", "TXT key", false}, {"HTTPS 1 a.test.", "HTTPS 1 b.test.", false},
	} {
		if a, b := data(tc.a), data(tc.b); (a == b) != tc.same {
			t.Errorf("%q and %q", a, b)
		}
	}
}
