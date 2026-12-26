package diagnose

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/validate"
)

// Probes are the names that Resolver asks for. Each says something about the resolver
// only because of what its owner keeps there.
type Probes struct {
	Ordinary string // exists
	Signed   string // signed, and correct
	Broken   string // signed on purpose with a wrong DS
	Missing  string // a random label is added in front of it
	WhoAmI   string // TXT with the address that asked
	Minimise string // TXT that says whether the names were minimised
}

// DefaultProbes are names on the Internet kept for this.
var DefaultProbes = Probes{Ordinary: "example.com", Signed: "ietf.org", Broken: "dnssec-failed.org", Missing: "com",
	WhoAmI: "o-o.myaddr.l.google.com", Minimise: "qnamemintest.internet.nl"}

// Resolver judges a recursive resolver from the point of view of its clients.
func Resolver(server string, ask Exchange, p Probes) *report.Report {
	b := begin("resolver", "Resolver", p.Ordinary)
	b.Server = server
	q := func(name string, typ uint16, change func(*client.QuerySpec)) (*dnsmsg.Message, time.Duration, error) {
		spec := client.QuerySpec{Name: name, Type: typ, RD: true, EDNS: true, AD: true}
		if change != nil {
			change(&spec)
		}
		return ask("udp", spec)
	}

	m, first, err := q(p.Ordinary, dnsmsg.TypeA, nil)
	ref := report.None("RFC 1035 §7")
	if err != nil {
		if _, _, terr := ask("tcp", client.QuerySpec{Name: p.Ordinary, Type: dnsmsg.TypeA, RD: true, EDNS: true}); terr == nil {
			b.add("resolver.answers", "Answers its clients", "", fail, true, ref, "it answers over TCP but not over UDP: something on the way blocks UDP port 53")
		} else {
			b.add("resolver.answers", "Answers its clients", "", fail, true, ref, "%v", err)
		}
		b.Inconclusive = "the resolver did not answer, so nothing else could be tested"
		return b.end()
	}
	if rc := m.ExtRcode(); rc != dnsmsg.RcodeNoError || !m.RA() {
		why := "the answer was " + m.ExtendedRcodeName()
		if rc == dnsmsg.RcodeNoError {
			why = "it does not offer recursion (RA=0): it is an authoritative server, not a resolver"
		} else if rc == dnsmsg.RcodeRefused {
			why += ": it does not serve this client. Check the list of clients that it allows"
		}
		b.add("resolver.answers", "Answers its clients", "", fail, true, ref, "%s", why)
		b.Inconclusive = "the resolver does not resolve for this client"
		return b.end()
	}
	b.add("resolver.answers", "Answers its clients", "", pass, true, ref, "%s in %.1f ms", p.Ordinary, report.Millis(first))

	if _, _, err := ask("tcp", client.QuerySpec{Name: p.Ordinary, Type: dnsmsg.TypeA, RD: true, EDNS: true}); err != nil {
		b.add("resolver.tcp", "Answers over TCP", "", warn, false, report.Must("RFC 7766 §5"), "%v; answers that do not fit in UDP will fail", err)
	} else {
		b.add("resolver.tcp", "Answers over TCP", "", pass, false, report.Must("RFC 7766 §5"), "yes")
	}

	b.nxdomain(q, p)
	b.validation(q, p)
	b.cache(q, p)
	b.identity(q, p)
	b.extras(q, p)
	return b.end()
}

type asker func(string, uint16, func(*client.QuerySpec)) (*dnsmsg.Message, time.Duration, error)

func (b *builder) nxdomain(q asker, p Probes) {
	const title = "Tells the truth about names that do not exist"
	ref := report.None("RFC 2308 §2.1")
	m, _, err := q(random()+"."+p.Missing, dnsmsg.TypeA, nil)
	if err != nil {
		b.add("resolver.nxdomain", title, "", skip, false, ref, "%v", err)
		return
	}
	res := lookup.Read(m, nil, dnsmsg.TypeA)
	switch {
	case len(res.Records) > 0:
		b.add("resolver.nxdomain", title, "", fail, true, ref, "a name that does not exist got the address %s: the resolver, or something on the way, invents answers", list(res.Texts(), 3))
	case res.NX:
		b.add("resolver.nxdomain", title, "", pass, true, ref, "NXDOMAIN")
	default:
		b.add("resolver.nxdomain", title, "", warn, false, ref, "%s without records, where NXDOMAIN is right", m.ExtendedRcodeName())
	}
}

func (b *builder) validation(q asker, p Probes) {
	const title = "Validates DNSSEC"
	ref := report.Must("RFC 4035 §5.5")
	bad, _, err := q(p.Broken, dnsmsg.TypeA, nil)
	open, _, err2 := q(p.Broken, dnsmsg.TypeA, func(s *client.QuerySpec) { s.CD = true })
	good, _, err3 := q(p.Signed, dnsmsg.TypeSOA, nil)
	switch {
	case err != nil || err3 != nil:
		b.add("resolver.dnssec", title, "", skip, false, ref, "the questions about the test names failed")
		b.rootKeys(q) // they ask nothing of the test names, whose servers may be slow
	case bad.ExtRcode() == dnsmsg.RcodeNoError:
		b.add("resolver.dnssec", title, "", warn, false, ref, "it does not: %s, which has broken signatures on purpose, got an answer. Forged answers would be accepted", p.Broken)
	case bad.ExtRcode() == dnsmsg.RcodeServFail && err2 == nil && open.ExtRcode() == dnsmsg.RcodeNoError:
		how := "and says so with AD=1"
		if !good.AD() {
			how = "but does not set AD for " + p.Signed
		}
		b.add("resolver.dnssec", title, "", pass, false, ref, "it refuses %s, %s", p.Broken, how)
		b.rootKeys(q)
	default:
		b.add("resolver.dnssec", title, "", info, false, ref, "not clear: %s gives %s, also without checking", p.Broken, bad.ExtendedRcodeName())
		b.rootKeys(q)
	}
	if err == nil && bad.ExtRcode() == dnsmsg.RcodeServFail {
		if text := EDE(bad); text != "" {
			b.add("resolver.ede", "Explains its errors", "", pass, false, report.None("RFC 8914 §2"), "%s", text)
		} else {
			b.add("resolver.ede", "Explains its errors", "", info, false, report.None("RFC 8914 §2"), "a SERVFAIL comes without an extended error")
		}
	}
}

// trusts asks a resolver whether a key is one of its trust anchors, with the names of RFC
// 8509. They work in any signed zone, also for names that do not exist, so the root itself
// serves and nobody else has to be asked. known is false when the resolver does not say.
func trusts(q asker, tag uint16) (yes, known bool, err error) {
	fails := func(label string) (bool, error) {
		m, _, err := q(fmt.Sprintf("root-key-sentinel-%s-ta-%05d", label, tag), dnsmsg.TypeA, nil)
		if err != nil {
			return false, err
		}
		switch rc := m.ExtRcode(); rc {
		case dnsmsg.RcodeServFail:
			return true, nil
		case dnsmsg.RcodeNoError, dnsmsg.RcodeNXDomain:
			return false, nil
		}
		return false, fmt.Errorf("the answer was %s", m.ExtendedRcodeName())
	}
	is, err := fails("is")
	if err != nil {
		return false, false, err
	}
	not, err := fails("not")
	if err != nil {
		return false, false, err
	}
	if is && not {
		return false, false, fmt.Errorf("both questions gave SERVFAIL")
	}
	return not, is != not, nil
}

func (b *builder) rootKeys(q asker) {
	const title = "Trusts the present key of the root"
	ref := report.None("RFC 8509 §3")
	yes, known, err := trusts(q, validate.RootKey)
	switch {
	case err != nil:
		b.add("resolver.root-key", title, "", skip, false, ref, "%v", err)
	case !known:
		b.add("resolver.root-key", title, "", info, false, ref, "it does not say which keys it trusts (no root key sentinel): look at its configuration for the key %d", validate.RootKey)
	case !yes:
		b.add("resolver.root-key", title, "", fail, false, ref, "it does not trust %d, the key that signs the root: names will stop resolving. Update its trust anchors", validate.RootKey)
	default:
		more := ""
		if old, known, err := trusts(q, validate.OldRootKey); err == nil && known && old {
			more = fmt.Sprintf("; it also trusts %d, the former key, revoked from 11 January 2027 on", validate.OldRootKey)
		}
		b.add("resolver.root-key", title, "", pass, false, ref, "it trusts %d%s", validate.RootKey, more)
	}
}

// EDE returns the extended errors of an answer (RFC 8914).
func EDE(m *dnsmsg.Message) string {
	rr, ok := m.OPT()
	if !ok {
		return ""
	}
	opt, err := dnsmsg.ParseOPT(rr)
	if err != nil {
		return ""
	}
	out := []string{}
	for _, o := range opt.Options {
		if o.Code == dnsmsg.EDNSOptionEDE && len(o.Data) >= 2 {
			code := int(o.Data[0])<<8 | int(o.Data[1])
			name := dnsmsg.EDEName(code)
			if name == "" {
				name = "unassigned"
			}
			s := fmt.Sprintf("EDE %d (%s)", code, name)
			if len(o.Data) > 2 {
				s += ": " + client.Clean(string(o.Data[2:]))
			}
			out = append(out, s)
		}
	}
	return strings.Join(out, "; ")
}

func (b *builder) cache(q asker, p Probes) {
	ref := report.None("RFC 1034 §5.3.3")
	const title = "Keeps answers"
	// A name that nobody asked, so that the first answer has to come from outside.
	name := random() + "." + p.Ordinary
	_, first, err := q(name, dnsmsg.TypeA, nil)
	best := time.Duration(0)
	for i := 0; i < 3 && err == nil; i++ {
		var d time.Duration
		if _, d, err = q(name, dnsmsg.TypeA, nil); best == 0 || d < best {
			best = d
		}
	}
	if err != nil {
		b.add("resolver.cache", title, "", skip, false, ref, "%v", err)
		return
	}
	b.add("resolver.cache", title, "", info, false, ref, "%.1f ms for a new question, %.1f ms when it is repeated", report.Millis(first), report.Millis(best))
}

func (b *builder) identity(q asker, p Probes) {
	ref := report.None("RFC 5001, RFC 4892")
	parts := []string{}
	if m, _, err := q(p.Ordinary, dnsmsg.TypeA, func(s *client.QuerySpec) { s.Options = []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionNSID}} }); err == nil {
		if rr, ok := m.OPT(); ok {
			if opt, err := dnsmsg.ParseOPT(rr); err == nil {
				for _, o := range opt.Options {
					if o.Code == dnsmsg.EDNSOptionNSID && len(o.Data) > 0 {
						parts = append(parts, "NSID "+printable(o.Data))
					}
				}
			}
		}
	}
	for _, name := range []string{"id.server", "version.bind"} {
		if m, _, err := q(name, dnsmsg.TypeTXT, func(s *client.QuerySpec) { s.Class = dnsmsg.ClassCH }); err == nil {
			for _, rr := range m.Answers {
				if rr.Type == dnsmsg.TypeTXT {
					parts = append(parts, name+" "+client.Clean(lookup.Join(rr.Data)))
				}
			}
		}
	}
	if len(parts) == 0 {
		parts = []string{"it does not say who it is"}
	}
	b.add("resolver.identity", "Identity", "", info, false, ref, "%s", strings.Join(parts, "; "))

	m, _, err := q(p.WhoAmI, dnsmsg.TypeTXT, nil)
	if err != nil {
		return
	}
	from, subnet := []string{}, ""
	for _, rr := range m.Answers {
		if rr.Type != dnsmsg.TypeTXT {
			continue
		}
		t := lookup.Join(rr.Data)
		if s, ok := strings.CutPrefix(t, "edns0-client-subnet "); ok {
			subnet = client.Clean(s)
		} else if a, err := netip.ParseAddr(t); err == nil {
			from = append(from, a.String())
		}
	}
	if len(from) > 0 {
		b.add("resolver.egress", "Address from which it asks", "", info, false, report.None("RFC 1034 §5.3.1"), "%s: authoritative servers see this address, not that of the client", strings.Join(from, ", "))
	}
	if subnet != "" {
		b.add("resolver.subnet", "Sends the network of the client", "", info, false, report.None("RFC 7871 §11.1"), "it tells %s to the authoritative servers: better for CDNs, worse for privacy", subnet)
	}
}

func printable(data []byte) string {
	for _, c := range data {
		if c < 0x20 || c > 0x7e {
			return hex.EncodeToString(data)
		}
	}
	return string(data)
}

func (b *builder) extras(q asker, p Probes) {
	if m, _, err := q(p.Minimise, dnsmsg.TypeTXT, nil); err == nil {
		for _, rr := range m.Answers {
			if rr.Type != dnsmsg.TypeTXT {
				continue
			}
			ref := report.None("RFC 9156 §2")
			// There are other texts at the same name.
			if t := strings.ToUpper(lookup.Join(rr.Data)); strings.HasPrefix(t, "HOORAY") {
				b.add("resolver.minimisation", "Sends no more of a name than needed", "", pass, false, ref, "QNAME minimisation is on")
			} else if strings.HasPrefix(t, "NO ") {
				b.add("resolver.minimisation", "Sends no more of a name than needed", "", info, false, ref, "QNAME minimisation is off: the root and the TLDs see the whole names")
			}
		}
	}
	if m, _, err := q("ipv4only.arpa", dnsmsg.TypeAAAA, nil); err == nil {
		if res := lookup.Read(m, nil, dnsmsg.TypeAAAA); len(res.Records) > 0 {
			b.add("resolver.dns64", "DNS64", "", info, false, report.None("RFC 7050 §3"), "it makes IPv6 addresses for names that only have IPv4: %s", list(res.Texts(), 2))
		}
	}
	if m, _, err := q("use-application-dns.net", dnsmsg.TypeA, nil); err == nil && m.ExtRcode() == dnsmsg.RcodeNXDomain {
		b.add("resolver.canary", "Asks browsers not to use their own DoH", "", info, false, report.None("Mozilla canary domain"), "use-application-dns.net gives NXDOMAIN: this network filters, or wants to see, the DNS of its clients")
	}
	if m, _, err := q("_dns.resolver.arpa", dnsmsg.TypeSVCB, nil); err == nil {
		if res := lookup.Read(m, nil, dnsmsg.TypeSVCB); len(res.Records) > 0 {
			b.add("resolver.ddr", "Announces its encrypted transports", "", pass, false, report.None("RFC 9462 §4"), "%s", list(res.Texts(), 4))
		}
	}
}
