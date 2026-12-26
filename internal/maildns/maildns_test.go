package maildns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

const key1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC5N3lnvvrYgPCRSoqn+awTpE+iGYcKBPpo8HHbcFfCIIV10Hwo4PhCoGZSaKVHOjDm4yefKXhQjM7iKzEPuBatE7O47hAx1CJpNuIdLxhILSbEmbMxJrJAG0HZVn8z6EAoOHZNaPHmK2h4UUrjOG8zA5BHfzJf7tGwI+K619fFUwIDAQAB"

const zone = `
@ SOA ns hostmaster 1 3600 600 86400 300
@ NS ns
ns A 192.0.2.53
good MX 10 mx1.good
good MX 20 mx2.good
good TXT "v=spf1 ip4:192.0.2.0/24 include:spf.good mx -all"
spf.good TXT "v=spf1 ip6:2001:db8::/32 a:out.good/28 ~all"
out.good A 198.51.100.17
mx1.good A 203.0.113.1
mx2.good A 203.0.113.2
s1._domainkey.good TXT "v=DKIM1; p=` + key1024 + `"
s2._domainkey.good TXT "v=DKIM1; p="
_dmarc.good TXT "v=DMARC1; p=reject; rua=mailto:a@good.test,mailto:b@reports.test"
good.test._report._dmarc.reports TXT "v=DMARC1;"
sub.good A 192.0.2.9
_mta-sts.good TXT "v=STSv1; id=1;"
_smtp._tls.good TXT "v=TLSRPTv1; rua=mailto:a@good.test"
null MX 0 .
null TXT "v=spf1 -all"
_dmarc.null TXT "v=DMARC1; p=reject; pct=50; foo=1; rua=mailto:x@other.test"
bad MX 10 gone.bad
bad MX 20 alias.bad
alias.bad CNAME mx1.good
bad TXT "v=spf1 include:l1 include:l2 include:nospf ptr ?all ip4:1.2.3.4"
_dmarc.bad TXT "v=DMARC1; p=none"
_dmarc.bad TXT "v=DMARC1; p=reject"
l1 TXT "v=spf1 a:out.good a:out.good mx:good exists:%{i}.x.test ~all"
l2 TXT "v=spf1 include:l1.test include:l1.test ~all"
l1 A 192.0.2.1
nospf TXT "hello"
two TXT "v=spf1 -all"
two TXT "v=spf1 +all"
loop TXT "v=spf1 include:loop.test -all"
redir TXT "v=spf1 redirect=good.test"
redirnone TXT "v=spf1 redirect=nospf.test"
macro TXT "v=spf1 exists:%{ir}.%{l1r-}.%{d2}.allow.test -all"
4.3.2.1.ann.macro.test.allow A 127.0.0.2
psd TXT "x"
_dmarc.co TXT "v=DMARC1; p=quarantine; psd=y; np=reject"
_dmarc.bank.co TXT "v=DMARC1; p=reject; sp=none"
a.b.bank.co A 192.0.2.1
shop.co A 192.0.2.1
`

func resolver(t *testing.T) *lookup.Resolver {
	t.Helper()
	z, err := mockdns.ZoneFrom("test", strings.NewReplacer("include:l1 ", "include:l1.test ", "include:l2", "include:l2.test", "include:nospf", "include:nospf.test",
		"include:spf.good", "include:spf.good.test", "a:out.good", "a:out.good.test", "mx:good", "mx:good.test").Replace(zone))
	if err != nil {
		t.Fatal(err)
	}
	a, err := mockdns.NewAuthority(z)
	if err != nil {
		t.Fatal(err)
	}
	return lookup.New(context.Background(), func(s client.QuerySpec) (*dnsmsg.Message, error) {
		if strings.Contains(s.Name, "servfail") {
			return nil, errors.New("timeout")
		}
		m, _, err := a.Exchange(s)
		return m, err
	}, 1000)
}

func TestEvaluate(t *testing.T) {
	r := resolver(t)
	for _, c := range []struct{ ip, sender, want, matched string }{
		{"192.0.2.1", "a@good.test", "pass", "ip4:192.0.2.0/24"},
		{"::ffff:192.0.2.1", "a@good.test", "pass", "ip4"},
		{"2001:db8::1", "a@good.test", "pass", "ip6:2001:db8::/32 of spf"},
		{"198.51.100.18", "a@good.test", "pass", "/28"},
		{"198.51.100.40", "a@good.test", "fail", "-all"},
		{"203.0.113.2", "a@good.test", "pass", "mx"},
		{"203.0.113.2", "a@redir.test", "pass", "mx of good"},
		{"203.0.113.2", "a@redirnone.test", "permerror", ""},
		{"203.0.113.2", "a@nospf.test", "none", ""},
		{"203.0.113.2", "a@two.test", "permerror", ""},
		{"203.0.113.2", "a@loop.test", "permerror", ""},
		{"203.0.113.2", "a@servfail.test", "temperror", ""},
		{"1.2.3.4", "ann-x@macro.test", "pass", "exists"},
		{"1.2.3.5", "ann-x@macro.test", "fail", "-all"},
		{"203.0.113.9", "a@bad.test", "permerror", ""},
		{"203.0.113.9", "", "fail", "-all"},
	} {
		got := Evaluate(r, netip.MustParseAddr(c.ip), c.sender, "null.test")
		if got.Result != c.want || !strings.Contains(got.Matched, c.matched) {
			t.Errorf("%s as %q: %s (%s) by %q after %d lookups\n%s", c.ip, c.sender, got.Result, got.Reason, got.Matched, got.Lookups, strings.Join(got.Steps, "\n"))
		}
	}
}

// The examples of RFC 7208 section 7.4.
func TestMacros(t *testing.T) {
	m := macros{netip.MustParseAddr("192.0.2.3"), "strong-bad@email.example.com", "email.example.com", "mx.example"}
	six := m
	six.ip = netip.MustParseAddr("2001:db8::cb01")
	for in, want := range map[string]string{
		"%{s}": "strong-bad@email.example.com", "%{o}": "email.example.com", "%{d}": "email.example.com",
		"%{d4}": "email.example.com", "%{d3}": "email.example.com", "%{d2}": "example.com", "%{d1}": "com",
		"%{dr}": "com.example.email", "%{d2r}": "example.email", "%{l}": "strong-bad", "%{l-}": "strong.bad",
		"%{lr}": "strong-bad", "%{lr-}": "bad.strong", "%{l1r-}": "strong",
		"%{ir}.%{v}._spf.%{d2}": "3.2.0.192.in-addr._spf.example.com",
		"%{lr-}.lp._spf.%{d2}":  "bad.strong.lp._spf.example.com",
		"%%%_%-":                "% %20",
	} {
		if got, err := expand(in, m); got != want || err != nil {
			t.Errorf("%s = %q, %v; want %q", in, got, err, want)
		}
	}
	if got, _ := expand("%{ir}.%{v}._spf.%{d2}", six); got != "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com" {
		t.Errorf("IPv6: %s", got)
	}
	for _, bad := range []string{"%", "%x", "%{", "%{}", "%{q}", "%{d0}", "%{d}%", "%{d2x}"} {
		if got, err := expand(bad, m); err == nil {
			t.Errorf("%s = %q", bad, got)
		}
	}
}

func TestParseSPF(t *testing.T) {
	for in, ok := range map[string]bool{
		"v=spf1": true, "v=spf1 a a:x.test/24//64 mx//64 -all": true, "v=spf1 IP4:192.0.2.1 INCLUDE:x.test": true, "v=spf1 foo=bar exp=x.test ~all": true,
		"v=spf1 ip4:2001:db8::1": false, "v=spf1 ip4:192.0.2.300": false, "v=spf1 ip4": false, "v=spf1 a:": false, "v=spf1 a/33": false, "v=spf1 include": false,
		"v=spf1 all:x": false, "v=spf1 foo": false, "v=spf1 redirect=a.test redirect=b.test": false, "v=spf1 -": false, "v=spf1 exists:%{z}": false, "v=spf1 ip4:192.0.2.0/24 ipv4:1.2.3.4": false,
	} {
		if _, err := ParseSPF(in); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestDiscover(t *testing.T) {
	r := resolver(t)
	for domain, want := range map[string]string{
		"good.test":        "good.test good.test reject",
		"sub.good.test":    "good.test good.test reject",
		"a.b.bank.co.test": "bank.co.test bank.co.test none",
		"shop.co.test":     "co.test shop.co.test quarantine", // of the public suffix, which has no sp
		"x.y.co.test":      "co.test y.co.test reject",        // the name does not exist: np
		"nospf.test":       " nospf.test ",
	} {
		p := Discover(r, domain)
		if got := fmt.Sprintf("%s %s %s", p.At, p.Org, p.Apply); got != want {
			t.Errorf("%s: %q, want %q; %v", domain, got, want, p.Walk)
		}
	}
	p := Discover(r, "a.b.c.d.e.f.g.h.i.j.mail.example.com")
	if len(p.Walk) != 8 || p.Walk[1] != "_dmarc.g.h.i.j.mail.example.com" || p.Walk[7] != "_dmarc.com" {
		t.Errorf("the walk of the RFC: %v", p.Walk)
	}
}

func TestCheck(t *testing.T) {
	sts := "version: STSv1\nmode: enforce\nmx: *.good.test\nmax_age: 604800\n"
	fetch := func(context.Context, string) (string, error) { return sts, nil }
	status := func(cfg Config) (map[string]string, *report.Report, Found) {
		cfg.Resolver = resolver(t)
		rep, found := Check(context.Background(), cfg)
		m := map[string]string{}
		for _, r := range rep.Results {
			m[r.ID] = string(r.Status)
			if !r.Level.Valid() || r.RFC == "" {
				t.Errorf("%s has no reference", r.ID)
			}
		}
		return m, rep, found
	}
	expect := func(name string, got map[string]string, want map[string]string) {
		t.Helper()
		for id, s := range want {
			if got[id] != s {
				t.Errorf("%s: %s is %q, want %s", name, id, got[id], s)
			}
		}
	}
	got, rep, found := status(Config{Domain: "Good.test.", Fetch: fetch})
	expect("good", got, map[string]string{"mail.mx": "PASS", "mail.mx-address": "PASS", "spf.record": "PASS", "spf.lookups": "PASS", "spf.includes": "PASS", "spf.all": "PASS",
		"dkim.key": "PASS", "dkim.size": "WARN", "dmarc.record": "PASS", "dmarc.policy": "PASS", "dmarc.reports": "PASS", "mta-sts.policy": "PASS", "tls-rpt.record": "PASS"})
	if rep.Summary.Fail != 0 || len(found.DKIM) != 2 || found.DKIM[0].Bits != 1024 || !found.DKIM[1].Revoked || len(found.Senders) != 5 {
		t.Errorf("good: %+v %+v", rep.Summary, found)
	}
	sts = strings.Replace(sts, "*.good.test", "mx1.good.test", 1)
	got, _, _ = status(Config{Domain: "good.test", Fetch: fetch, Selectors: []string{"nope"}})
	expect("good, other policy", got, map[string]string{"mta-sts.policy": "FAIL", "dkim.key": "FAIL"})
	got, _, _ = status(Config{Domain: "good.test", Only: []string{"SPF"}})
	if got["dmarc.record"] != "" || got["spf.record"] == "" {
		t.Errorf("only SPF: %v", got)
	}

	got, _, _ = status(Config{Domain: "null.test"})
	expect("null", got, map[string]string{"mail.mx": "PASS", "dmarc.obsolete": "INFO", "dmarc.unknown": "WARN", "dmarc.reports": "FAIL", "mta-sts.policy": "", "dkim.key": "INFO"})

	got, _, _ = status(Config{Domain: "bad.test"})
	expect("bad", got, map[string]string{"mail.mx-address": "FAIL", "mail.mx-cname": "FAIL", "spf.lookups": "FAIL", "spf.includes": "FAIL", "spf.ptr": "WARN", "spf.all": "WARN", "spf.order": "WARN", "dmarc.record": "FAIL", "mta-sts.policy": "INFO"})
	got, _, _ = status(Config{Domain: "servfail.test"})
	expect("servfail", got, map[string]string{"mail.mx": "SKIP", "spf.record": "SKIP", "dmarc.record": "SKIP", "dkim.key": "SKIP"})
	got, _, _ = status(Config{Domain: "nothere.test"})
	expect("nothere", got, map[string]string{"mail.mx": "FAIL", "spf.record": "FAIL"})
}

func TestParseDKIM(t *testing.T) {
	for in, want := range map[string]string{
		"v=DKIM1; k=rsa; p=" + key1024: "rsa 1024 ",
		"p=" + key1024[:100]:           "rsa 0 the RSA key cannot be read; the record may have been cut",
		"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=": "ed25519 256 ",
		"v=DKIM1; k=ed25519; p=AAAA":                                         "ed25519 0 an Ed25519 key has 32 bytes",
		"v=DKIM2; p=":                                                        `rsa 0 the version is "DKIM2"`,
		"hello":                                                              `rsa 0 "hello" is not a tag with a value`,
	} {
		k, err := ParseDKIM("s", in)
		if err == nil {
			err = errors.New("")
		}
		if got := fmt.Sprintf("%s %d %v", k.Kind, k.Bits, err); got != want {
			t.Errorf("%.40s: %s, want %s", in, got, want)
		}
	}
}
