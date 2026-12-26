package diagnose

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/zonefile"
)

func authority(t *testing.T, name, text string) *mockdns.Authority {
	t.Helper()
	z, err := mockdns.ZoneFrom(name, text)
	if err != nil {
		t.Fatal(err)
	}
	a, err := mockdns.NewAuthority(z)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func states(t *testing.T, r *report.Report) map[string]string {
	t.Helper()
	reporttest.Results(t, r.Results)
	m := map[string]string{}
	for _, x := range r.Results {
		if m[x.ID] != "FAIL" {
			m[x.ID] = string(x.Status)
		}
	}
	return m
}

func expect(t *testing.T, r *report.Report, want map[string]string) {
	t.Helper()
	got := states(t, r)
	for id, s := range want {
		if got[id] != s {
			t.Errorf("%s is %q, want %q", id, got[id], s)
		}
	}
	if t.Failed() {
		for _, x := range r.Results {
			t.Logf("%s %s %s: %s", x.Status, x.ID, x.Name, x.Detail)
		}
	}
}

// fakeResolver answers as a resolver would. lie and blind make it a bad one.
// It has the sentinel of RFC 8509 when it trusts some key of the root.
func fakeResolver(t *testing.T, lie, blind bool, trusted ...string) Exchange {
	a := authority(t, ".", `
@ SOA ns. h. 1 3600 600 86400 300
example.com A 192.0.2.1
ietf.org SOA ns. h. 1 2 3 4 5
dnssec-failed.org A 192.0.2.2
o-o.myaddr.l.google.com TXT "192.0.2.77"
o-o.myaddr.l.google.com TXT "edns0-client-subnet 198.51.100.0/24"
qnamemintest.internet.nl TXT "HOORAY - QNAME minimisation is enabled"
_dns.resolver.arpa SVCB 1 dns.example. alpn=dot
`)
	return func(transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		if spec.Class == dnsmsg.ClassCH {
			return nil, 0, errors.New("timeout")
		}
		m, _, err := a.Exchange(spec)
		if err != nil {
			return nil, 0, err
		}
		flags := m.Flags | 1<<7 // RA
		name := dnsmsg.LowerName(spec.Name)
		if name == "ietf.org" && !blind {
			flags |= 1 << 5 // AD
		}
		if strings.HasPrefix(name, "dnssec-failed.org") && !blind && !spec.CD {
			m.Additionals = nil
			m.Answers, flags = nil, flags&^15|uint16(dnsmsg.RcodeServFail)
			m.AddOPT(1232, false, 0, 0, []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionEDE, Data: []byte("\x00\x09no key")}})
		}
		if trusted != nil && !spec.CD {
			if label, tag, ok := strings.Cut(name, "-ta-"); ok && strings.HasPrefix(label, "root-key-sentinel-") {
				// The table of RFC 8509 section 2.2.
				if strings.HasSuffix(label, "-is") != slices.Contains(trusted, tag) {
					flags = flags&^15 | uint16(dnsmsg.RcodeServFail)
				}
			}
		}
		if lie && m.Rcode() == dnsmsg.RcodeNXDomain {
			flags &^= 15
			m.Answers = []dnsmsg.RR{{Name: spec.Name, Type: dnsmsg.TypeA, Class: 1, TTL: 60, Data: []byte{198, 51, 100, 1}}}
		}
		m.SetFlags(flags)
		wire, err := m.Pack()
		if err != nil {
			return nil, 0, err
		}
		m, err = dnsmsg.Unpack(wire)
		return m, time.Millisecond, err
	}
}

func TestResolver(t *testing.T) {
	r := Resolver("x", fakeResolver(t, false, false), DefaultProbes)
	expect(t, r, map[string]string{"resolver.answers": "PASS", "resolver.tcp": "PASS", "resolver.nxdomain": "PASS", "resolver.dnssec": "PASS", "resolver.ede": "PASS",
		"resolver.egress": "INFO", "resolver.subnet": "INFO", "resolver.minimisation": "PASS", "resolver.ddr": "PASS", "resolver.dns64": ""})
	if x := r.Find("resolver.ede"); x == nil || !strings.Contains(x.Detail, "DNSKEY Missing") {
		t.Errorf("EDE: %+v", x)
	}
	expect(t, Resolver("x", fakeResolver(t, true, true), DefaultProbes), map[string]string{"resolver.nxdomain": "FAIL", "resolver.dnssec": "WARN"})
	for _, tc := range []struct {
		trusted      []string
		want, detail string
	}{
		{nil, "INFO", "does not say"},
		{[]string{"20326", "38696"}, "PASS", "also trusts 20326"},
		{[]string{"38696"}, "PASS", "it trusts 38696"},
		{[]string{"20326"}, "FAIL", "does not trust 38696"},
	} {
		r := Resolver("x", fakeResolver(t, false, false, tc.trusted...), DefaultProbes)
		expect(t, r, map[string]string{"resolver.root-key": tc.want})
		x := r.Find("resolver.root-key")
		if !strings.Contains(x.Detail, tc.detail) || len(tc.trusted) == 1 && strings.Contains(x.Detail, "also") {
			t.Errorf("%v: %s", tc.trusted, x.Detail)
		}
		if r.ExitCode(false) != 0 {
			t.Errorf("%v: a DNSSEC finding changed the default exit code", tc.trusted)
		}
	}
	if x := Resolver("x", fakeResolver(t, true, true, "38696"), DefaultProbes).Find("resolver.root-key"); x != nil {
		t.Errorf("a resolver that does not validate has no anchor to judge: %+v", x)
	}
	dead := func(string, client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return nil, 0, errors.New("timeout")
	}
	if r := Resolver("x", dead, DefaultProbes); r.Inconclusive == "" || len(r.Results) != 1 {
		t.Errorf("no answer: %+v", r.Results)
	}
}

// resolverOf answers from the records of a text, following aliases, as a resolver
// would do with many zones.
func resolverOf(t *testing.T, text string) *lookup.Resolver {
	t.Helper()
	recs, errs := zonefile.Parse(strings.NewReader(text), "world", ".", false)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return lookup.New(context.Background(), func(s client.QuerySpec) (*dnsmsg.Message, error) {
		if strings.Contains(s.Name, "servfail") {
			return nil, errors.New("timeout")
		}
		m, _ := dnsmsg.NewQuery(1, dnsmsg.Fqdn(s.Name), s.Type)
		rcode := dnsmsg.RcodeNXDomain
		at := dnsmsg.Fqdn(dnsmsg.LowerName(s.Name))
		for hops := 0; hops < 5; hops++ {
			next := ""
			rcode = dnsmsg.RcodeNXDomain
			for _, r := range recs {
				name := dnsmsg.LowerName(r.Name)
				if name == at || strings.HasSuffix(name, "."+at) {
					rcode = dnsmsg.RcodeNoError
				}
				if name == at && (r.Type == s.Type || r.Type == dnsmsg.TypeCNAME) {
					m.Answers = append(m.Answers, dnsmsg.RR{Name: r.Name, Type: r.Type, Class: 1, TTL: r.TTL, Data: r.Data})
					if r.Type == dnsmsg.TypeCNAME && s.Type != dnsmsg.TypeCNAME {
						next = dnsmsg.LowerName(lookup.Name(r.Data, 0))
					}
				}
			}
			if at = next; next == "" {
				break
			}
		}
		m.SetFlags(0x8180 | uint16(rcode))
		wire, err := m.Pack()
		if err != nil {
			return nil, err
		}
		return dnsmsg.Unpack(wire)
	}, 5000)
}

const world = `$TTL 300
@ SOA ns. h. 1 3600 600 86400 300
com NS ns.
example.com SOA ns. h. 7 3600 600 86400 300
example.com 7200 NS ns1.example.com.
example.com NS kim.ns.cloudflare.com.
example.com MX 10 aspmx.l.google.com.
example.com MX 20 mail.gone-domain.com.
example.com A 192.0.2.1
example.com A 10.0.0.1
example.com CAA 0 issue "letsencrypt.org; validationmethods=dns-01"
example.com CAA 0 iodef "mailto:a@example.com"
example.com CAA 128 strange "x"
example.com HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1,192.0.2.99
example.com DNSKEY 257 3 13 AAAA
www.example.com CNAME example.com.
old.example.com CNAME me.gone-domain.com.
page.example.com CNAME nobody.github.io.
in.example.com CNAME gone.example.com.
empty.example.com CNAME ns1.example.com.
ns A 192.0.2.8
github.io NS ns.
sub.example.com NS ns.gone-domain.com.
ns1.example.com TXT "x"
kim.ns.cloudflare.com A 192.0.2.5
aspmx.l.google.com A 192.0.2.6
cloudflare.com NS ns.
google.com NS ns.
examp1e.com NS ns.
examp1e.com MX 10 mx.examp1e.com.
examp1e.com A 192.0.2.7
example.net NS ns1.example.com.
signed.com CAA 0 issue ";"
`

func TestLook(t *testing.T) {
	r := resolverOf(t, world)
	rep, o := Look(r, "Example.com.")
	expect(t, rep, map[string]string{"name.exists": "PASS", "name.dnssec": "WARN", "name.address": "WARN", "https.hints": "WARN"})
	if o.Zone != "example.com" || strings.Join(o.DNSProvider, ",") != "Cloudflare" || strings.Join(o.MailProvider, ",") != "Google Workspace" || o.TTLs["NS"] != 300 {
		t.Errorf("%+v", o)
	}
	rep, _ = Look(r, "nothere.example.com")
	expect(t, rep, map[string]string{"name.exists": "FAIL"})
	rep, _ = Look(r, "servfail.example.com")
	expect(t, rep, map[string]string{"name.exists": "FAIL"})
}

func TestCheckCAA(t *testing.T) {
	r := resolverOf(t, world)
	rep, c := CheckCAA(r, "*.a.b.example.com", "LetsEncrypt.org")
	expect(t, rep, map[string]string{"caa.records": "PASS", "caa.allowed": "PASS", "caa.critical": "FAIL"})
	if c.FoundAt != "example.com" || len(c.Report) != 1 {
		t.Errorf("%+v", c)
	}
	bound := resolverOf(t, `$TTL 60
limited.test CAA 0 issue "ca.test; accounturi=https://ca.test/1; validationmethods=dns-01"
limited.test CAA 0 issue "free.test"
nobody.test CAA 0 issue ";"
`)
	for ca, want := range map[string]string{"ca.test": "conditions that were not checked here: accounturi, validationmethods", "free.test": "free.test"} {
		rep, _ := CheckCAA(bound, "limited.test", ca)
		expect(t, rep, map[string]string{"caa.records": "PASS", "caa.allowed": "PASS"})
		if d := rep.Find("caa.allowed").Detail; !strings.HasSuffix(d, want) {
			t.Errorf("%s: %s", ca, d)
		}
		if d := rep.Find("caa.records").Detail; !strings.Contains(d, "not checked here: accounturi, validationmethods") {
			t.Errorf("%s", d)
		}
	}
	rep, _ = CheckCAA(bound, "nobody.test", "ca.test")
	expect(t, rep, map[string]string{"caa.allowed": "FAIL"})
	if d := rep.Find("caa.records").Detail; strings.Contains(d, "not checked") {
		t.Errorf("no parameter: %s", d)
	}
	rep, _ = CheckCAA(r, "signed.com", "letsencrypt.org")
	expect(t, rep, map[string]string{"caa.allowed": "FAIL"})
	rep, _ = CheckCAA(r, "google.com", "")
	expect(t, rep, map[string]string{"caa.records": "INFO"})
	rep, _ = CheckCAA(r, "servfail.com", "")
	expect(t, rep, map[string]string{"caa.records": "FAIL"})
}

func TestDangling(t *testing.T) {
	r := resolverOf(t, world)
	rep := Dangling(r, "example.com", []string{"www.example.com", "old.example.com", "page.example.com", "in.example.com", "empty.example.com", "sub.example.com", "none.example.com"})
	details := map[string]string{}
	for _, x := range rep.Results {
		details[x.Name+" "+x.ID] = string(x.Status) + " " + x.Detail
	}
	for k, want := range map[string]string{
		"old.example.com dangling.cname":   "FAIL alias to me.gone-domain.com, and the domain gone-domain.com is not registered",
		"page.example.com dangling.cname":  "FAIL alias to nobody.github.io, which does not exist at GitHub Pages",
		"in.example.com dangling.cname":    "FAIL alias to gone.example.com, which does not exist",
		"empty.example.com dangling.cname": "WARN alias to ns1.example.com, which has no address",
		"sub.example.com dangling.ns":      "FAIL the nameserver ns.gone-domain.com does not exist, and the domain gone-domain.com",
		"example.com dangling.mx":          "FAIL the mail server mail.gone-domain.com does not exist",
	} {
		if !strings.HasPrefix(details[k], want) {
			t.Errorf("%s: %q", k, details[k])
		}
	}
	if len(details) != 6 {
		t.Errorf("%d findings: %v", len(details), details)
	}
	expect(t, Dangling(r, "google.com", nil), map[string]string{"dangling.none": "PASS"})
}

func TestLookalikes(t *testing.T) {
	r := resolverOf(t, world)
	rep, found := Lookalikes(r, "example.com", 400)
	expect(t, rep, map[string]string{"lookalikes.registered": "WARN"})
	if len(found) != 2 || found[0].Domain != "examp1e.com" || !strings.Contains(found[1].Kind, "other ending") {
		t.Errorf("%+v", found)
	}
	for _, d := range []string{"", "com", "日本.com"} {
		if v := Variants(d); len(v) != 0 {
			t.Errorf("%q has %d variants", d, len(v))
		}
	}
	for _, v := range Variants("a-b.com.br") {
		if _, err := dnsmsg.PackName(v.Domain); err != nil || !strings.Contains(v.Domain, ".") || strings.HasPrefix(v.Domain, "-") {
			t.Errorf("%+v: %v", v, err)
		}
	}
}

func TestPunycode(t *testing.T) {
	for _, c := range punycode {
		if got := Punycode(c[0]); got != c[1] {
			t.Errorf("%s = %s, want %s", c[0], got, c[1])
		}
		if got := Unpunycode(c[1]); got != c[0] {
			t.Errorf("%s = %s, want %s", c[1], got, c[0])
		}
	}
	for _, bad := range []string{"xn--", "xn--9", "xn--99999999999", "xn--a-é", "plain", "xn--zzzzzzzzzzzzzzz"} {
		_ = Unpunycode(bad) // must end, and not panic
	}
	if w, s := IDN("www.Bücher.com"); w != "www.xn--bcher-kva.com" || s != "www.Bücher.com" {
		t.Errorf("%s %s", w, s)
	}
}

func FuzzUnpunycode(f *testing.F) {
	f.Add("xn--bcher-kva")
	f.Fuzz(func(t *testing.T, s string) { Unpunycode(s) })
}

func labWalker(t *testing.T) *iterate.Walker {
	t.Helper()
	return &iterate.Walker{Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}, Exchange: mockdns.LabExchange()}
}

func TestCache(t *testing.T) {
	answer := func(rec string) Exchange {
		a := authority(t, "good.test", "@ SOA ns h 1 2 3 4 77\n"+rec)
		return func(_ string, s client.QuerySpec) (*dnsmsg.Message, time.Duration, error) { return a.Exchange(s) }
	}
	for rec, want := range map[string]string{"www 5 A 192.0.2.80": "PASS", "www 500 A 192.0.2.1": "FAIL", "x A 192.0.2.1": "FAIL", "www 999999 A 192.0.2.80": "WARN"} {
		rep, c, err := Cache("x", answer(rec), labWalker(t), "www.good.test", dnsmsg.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		if got := states(t, rep)["cache.current"]; got != want {
			t.Errorf("%s: %s, want %s; %+v", rec, got, want, c)
		}
		if strings.HasPrefix(rec, "www 500") && (c.Expires != "8m20s" || c.Zone != "good.test") {
			t.Errorf("%+v", c)
		}
		if strings.HasPrefix(rec, "x") && c.Expires != "1m17s" {
			t.Errorf("a negative answer ends in %s", c.Expires)
		}
	}
}

func TestEnumerate(t *testing.T) {
	rep, w, err := Enumerate(context.Background(), labWalker(t), "good.test", 100)
	if err != nil {
		t.Fatal(err)
	}
	if !w.Complete || w.Denial != "NSEC" || len(w.Names) < 3 {
		t.Errorf("%+v %+v", w, rep.Results)
	}
	if _, w, err = Enumerate(context.Background(), labWalker(t), "good.test", 2); err != nil || w.Complete || len(w.Names) != 2 {
		t.Errorf("with a limit: %+v %v", w, err)
	}
	if _, w, err = Enumerate(context.Background(), labWalker(t), "plain.test", 100); err != nil || w.Denial != "none" {
		t.Errorf("not signed: %+v %v", w, err)
	}
	if _, _, err = Enumerate(context.Background(), labWalker(t), "nozone.test", 100); err == nil {
		t.Error("a zone that does not exist")
	}
}

func TestPathSize(t *testing.T) {
	a := authority(t, "x.test", "@ SOA ns h 1 2 3 4 5\n@ TXT "+strings.Repeat(`"`+strings.Repeat("a", 250)+`" `, 6))
	limit := 1300
	ex := func(transport string, s client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		m, d, err := a.Exchange(s)
		if err == nil && transport == "udp" && len(m.Wire) > int(s.UDPSize) {
			m.SetFlags(m.Flags | 1<<9)
		} else if err == nil && transport == "udp" && len(m.Wire) > limit {
			return nil, 0, errors.New("timeout")
		}
		return m, d, err
	}
	rep, sizes := PathSize("x", ex, "x.test", dnsmsg.TypeTXT, false)
	expect(t, rep, map[string]string{"path.udp-size": "FAIL", "path.tcp": "PASS"})
	if sizes[0].Outcome != "truncated" || sizes[5].Outcome == "whole" {
		t.Errorf("%+v", sizes)
	}
	limit = 5000
	rep, _ = PathSize("x", ex, "x.test", dnsmsg.TypeTXT, false)
	expect(t, rep, map[string]string{"path.udp-size": "PASS"})
}

func TestReview(t *testing.T) {
	old := `$TTL 86400
@ IN SOA ns1 h 10 3600 600 86400 300
@ IN NS ns1
@ IN NS ns2
@ IN MX 10 mail
@ IN TXT "v=spf1 mx -all"
ns1 IN A 192.0.2.1
ns2 IN A 192.0.2.2
mail IN A 192.0.2.3
www 60 IN A 192.0.2.4
same IN A 192.0.2.5
`
	now := `$TTL 86400
@ IN SOA ns1 h 9 3600 600 86400 300
@ IN NS ns1
@ IN NS ns3
@ IN TXT "v=spf1 -all"
ns1 IN A 192.0.2.1
ns3 IN A 192.0.2.2
www IN CNAME gone
www IN TXT "x"
api IN CNAME mail
same 60 IN A 192.0.2.5
*.w IN A 192.0.2.9
`
	rep, changes, err := Review("Example.com", old, now)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, rep, map[string]string{"change.serial": "FAIL", "change.ns": "WARN", "change.mail": "FAIL", "change.cname": "FAIL", "change.target": "FAIL", "change.ttl": "WARN", "change.wildcard": "INFO"})
	got := []string{}
	for _, c := range changes {
		got = append(got, c.String())
	}
	want := "added *.w.example.com A, added api.example.com CNAME, removed example.com MX, changed example.com NS, changed example.com TXT, removed mail.example.com A, removed ns2.example.com A, added ns3.example.com A, ttl same.example.com A, removed www.example.com A, added www.example.com CNAME, added www.example.com TXT"
	if strings.Join(got, ", ") != want {
		t.Errorf("changes:\n%s\nwant\n%s", strings.Join(got, ", "), want)
	}
	rep, changes, _ = Review("example.com", old, old)
	if len(changes) != 0 || rep.Summary.Fail != 0 {
		t.Errorf("no change: %+v", rep.Results)
	}
	if _, _, err := Review("example.com", "", old); err == nil {
		t.Error("an empty zone")
	}
}

func TestNetwork(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer web.Close()
	root := netip.MustParseAddr(mockdns.LabRoot)
	lab := mockdns.LabExchange()
	cfg := NetworkConfig{Roots: []iterate.Server{{Name: "a", Addr: root}, {Name: "b", Addr: root}}, Exchange: iterate.Exchanger(lab), Nobody: netip.MustParseAddr("192.0.2.53"), Public: root,
		Encrypted: "127.0.0.1:1", Date: web.URL, Now: time.Now}
	expect(t, Network(context.Background(), cfg), map[string]string{"network.root-udp": "PASS", "network.root-tcp": "PASS", "network.interception": "PASS", "network.large-udp": "PASS", "network.dot": "WARN", "network.clock": "PASS"})
	cfg.Exchange = func(_ netip.Addr, tr string, s client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return lab(root, tr, s)
	}
	cfg.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	expect(t, Network(context.Background(), cfg), map[string]string{"network.interception": "FAIL", "network.clock": "FAIL"})
	cfg.Exchange = func(netip.Addr, string, client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return nil, 0, errors.New("timeout")
	}
	expect(t, Network(context.Background(), cfg), map[string]string{"network.root-udp": "FAIL", "network.root-tcp": "FAIL", "network.interception": "SKIP"})
}

func TestBlocked(t *testing.T) {
	r := resolverOf(t, `$TTL 60
2.0.0.127.zen.spamhaus.org A 127.255.255.254
2.0.0.127.bl.spamcop.net A 127.0.0.2
1.2.0.192.bl.spamcop.net A 127.0.0.2
1.2.0.192.bl.spamcop.net TXT "see https://example/"
2.0.0.127.psbl.surriel.com A 127.0.0.2
1.2.0.192.all.s5h.net A 198.51.100.1
`)
	rep, list := Blocked(r, "192.0.2.1")
	expect(t, rep, map[string]string{"blocklist.listed": "FAIL", "blocklist.usable": "INFO"})
	got := map[string]string{}
	for _, l := range list {
		got[l.Zone] = l.State
	}
	for zone, want := range map[string]string{"zen.spamhaus.org": "refused", "bl.spamcop.net": "listed", "psbl.surriel.com": "clean", "all.s5h.net": "broken", "bl.mailspike.net": "failed"} {
		if got[zone] != want {
			t.Errorf("%s is %s, want %s", zone, got[zone], want)
		}
	}
	rep, _ = Blocked(r, "192.0.2.7")
	expect(t, rep, map[string]string{"blocklist.listed": "PASS"})
	rep, list = Blocked(r, "example.com")
	expect(t, rep, map[string]string{"blocklist.listed": "SKIP"})
	if len(list) != 3 {
		t.Errorf("%+v", list)
	}
}
