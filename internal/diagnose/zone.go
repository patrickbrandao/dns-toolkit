package diagnose

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
)

func identify(name string, from []provider) string {
	name = strings.ToLower(lookup.Host(name))
	for _, p := range from {
		// A suffix with a dot must match whole labels; the others are parts of a name.
		if strings.Contains(p.suffix, ".") && (name == p.suffix || strings.HasSuffix(name, "."+p.suffix)) ||
			!strings.Contains(p.suffix, ".") && strings.Contains(name, p.suffix) {
			return p.name
		}
	}
	return ""
}

func known(names []string, from []provider) []string {
	seen, out := map[string]bool{}, []string{}
	for _, n := range names {
		if p := identify(n, from); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Overview is what a name publishes, in one look.
type Overview struct {
	Name         string              `json:"name"`
	Zone         string              `json:"zone,omitempty"`
	Records      map[string][]string `json:"records"`
	TTLs         map[string]uint32   `json:"ttl"`
	Aliases      []string            `json:"cname_chain,omitempty"`
	Signed       bool                `json:"dnssec_signed"`
	DNSProvider  []string            `json:"dns_providers,omitempty"`
	MailProvider []string            `json:"mail_providers,omitempty"`
	Wildcard     []string            `json:"wildcard,omitempty"`
	Failed       map[string]string   `json:"failed,omitempty"`
}

// Look gathers the records of a name and judges what can be judged from them alone.
func Look(r *lookup.Resolver, name string) (*report.Report, Overview) {
	name = lookup.Host(dnsmsg.LowerName(name))
	b := begin("overview", "Overview", name)
	o := Overview{Name: name, Records: map[string][]string{}, TTLs: map[string]uint32{}, Failed: map[string]string{}}
	types := []uint16{dnsmsg.TypeSOA, dnsmsg.TypeNS, dnsmsg.TypeA, dnsmsg.TypeAAAA, dnsmsg.TypeMX, dnsmsg.TypeTXT, dnsmsg.TypeCAA,
		dnsmsg.TypeHTTPS, dnsmsg.TypeDS, dnsmsg.TypeDNSKEY}
	res := make([]lookup.Result, len(types))
	pool.Run(len(types), 16, func(i int) { res[i] = r.Get(name, types[i]) })
	got := map[uint16]lookup.Result{}
	nx, errs := false, 0
	for i, t := range types {
		got[t] = res[i]
		if res[i].Failed() {
			errs++
			o.Failed[dnsmsg.TypeName(t)] = res[i].Err.Error()
		}
		nx = nx || res[i].NX
		if len(res[i].Records) > 0 {
			o.Records[dnsmsg.TypeName(t)] = res[i].Texts()
			o.TTLs[dnsmsg.TypeName(t)] = res[i].TTL()
		}
		if len(res[i].CNAMEs) > len(o.Aliases) {
			o.Aliases = res[i].CNAMEs
		}
	}
	const title = "The name exists and can be resolved"
	ref := report.None("RFC 1034 §4.3.2")
	switch {
	case nx:
		b.add("name.exists", title, name, fail, true, ref, "NXDOMAIN: the name does not exist. If it should, check its registration and delegation")
		return b.end(), o
	case errs == len(types) || errs == len(types)-1 && !got[dnsmsg.TypeDS].Failed(): // the DS comes from the parent
		why := o.Failed["SOA"]
		if m := r.GetUnchecked(name, dnsmsg.TypeSOA); !m.Failed() {
			why += "; with DNSSEC checking off it resolves, so the signatures or the DS are wrong"
		}
		b.add("name.exists", title, name, fail, true, ref, "every question failed: %s", why)
		return b.end(), o
	case errs > 0:
		types := []string{}
		for t := range o.Failed {
			types = append(types, t)
		}
		sort.Strings(types)
		b.add("name.exists", title, name, warn, false, ref, "the questions for %s failed: some server may not handle these types", strings.Join(types, ", "))
	default:
		b.add("name.exists", title, name, pass, true, ref, "yes")
	}
	apex := len(got[dnsmsg.TypeSOA].Records) > 0 && len(got[dnsmsg.TypeSOA].CNAMEs) == 0
	if apex {
		o.Zone = name
	}
	o.Signed = len(got[dnsmsg.TypeDS].Records) > 0
	ns := []string{}
	for _, rec := range got[dnsmsg.TypeNS].Records {
		ns = append(ns, lookup.Name(rec.Data, 0))
	}
	o.DNSProvider = known(ns, dnsProviders)
	mx := []string{}
	for _, rec := range got[dnsmsg.TypeMX].Records {
		mx = append(mx, lookup.Name(rec.Data, 2))
	}
	o.MailProvider = known(mx, mailProviders)
	if apex {
		if len(got[dnsmsg.TypeDNSKEY].Records) > 0 && !o.Signed && !got[dnsmsg.TypeDS].Failed() {
			b.add("name.dnssec", "DNSSEC", name, warn, false, report.Should("RFC 4035 §2.4"), "the zone has keys but the parent has no DS: the signatures protect nobody. Publish the DS at the registrar")
		} else if o.Signed {
			b.add("name.dnssec", "DNSSEC", name, pass, false, report.None("RFC 4035 §2"), "the parent has a DS; dns_validate checks the chain")
		} else {
			b.add("name.dnssec", "DNSSEC", name, info, false, report.None("RFC 4035 §2"), "not signed")
		}
		if len(got[dnsmsg.TypeSOA].Records) > 0 {
			wild := r.Get(random()+"."+name, dnsmsg.TypeA)
			o.Wildcard = append(wild.CNAMEs, wild.Texts()...)
			if len(o.Wildcard) > 0 {
				b.add("name.wildcard", "Wildcard", name, info, false, report.None("RFC 4592"), "any name below it resolves, to %s", list(o.Wildcard, 3))
			}
		}
	}
	addrs := append(got[dnsmsg.TypeA].Texts(), got[dnsmsg.TypeAAAA].Texts()...)
	b.addresses(name, addrs)
	b.hints(name, got[dnsmsg.TypeHTTPS], addrs)
	return b.end(), o
}

func (b *builder) addresses(name string, addrs []string) {
	bad := []string{}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)) {
			bad = append(bad, s)
		}
	}
	if len(bad) > 0 {
		b.add("name.address", "Addresses that the Internet can reach", name, warn, false, report.None("RFC 1918 §5"), "%s: private or special. It shows the internal network, and others cannot reach it", strings.Join(bad, ", "))
	}
}

// hints compares the address hints of an HTTPS record with the addresses: a client
// may use the hints, and go to a server that is no more.
func (b *builder) hints(name string, https lookup.Result, addrs []string) {
	have := map[string]bool{}
	for _, a := range addrs {
		have[a] = true
	}
	old := []string{}
	for _, rec := range https.Records {
		for _, h := range svcHints(rec.Data) {
			if !have[h.String()] {
				old = append(old, h.String())
			}
		}
	}
	if len(https.Records) == 0 {
		return
	}
	if len(old) > 0 && len(addrs) > 0 {
		b.add("https.hints", "Hints of the HTTPS record match the addresses", name, warn, false, report.None("RFC 9460 §7.3"), "the hint %s is not among the addresses; browsers may use it", strings.Join(old, ", "))
	} else {
		b.add("https.hints", "Hints of the HTTPS record match the addresses", name, pass, false, report.None("RFC 9460 §7.3"), "%s", list(https.Texts(), 2))
	}
}

// svcHints returns the addresses in ipv4hint and ipv6hint of an SVCB or HTTPS record.
func svcHints(data []byte) []netip.Addr {
	out := []netip.Addr{}
	if len(data) < 3 {
		return out
	}
	_, next, err := dnsmsg.DecodeName(data, 2)
	if err != nil {
		return out
	}
	for data = data[next:]; len(data) >= 4; {
		key, n := binary.BigEndian.Uint16(data), int(binary.BigEndian.Uint16(data[2:]))
		if data = data[4:]; n > len(data) {
			break
		}
		size := map[uint16]int{4: 4, 6: 16}[key]
		for v := data[:n]; size > 0 && len(v) >= size; v = v[size:] {
			a, _ := netip.AddrFromSlice(v[:size])
			out = append(out, a)
		}
		data = data[n:]
	}
	return out
}

// CAA is who may issue certificates for a name.
type CAA struct {
	Name     string   `json:"name"`
	FoundAt  string   `json:"found_at,omitempty"`
	Issue    []string `json:"issue"`
	Wildcard []string `json:"issuewild,omitempty"`
	Report   []string `json:"iodef,omitempty"`
	Other    []string `json:"other,omitempty"`
}

// CheckCAA finds the CAA records that apply to a name, climbing as a certificate
// authority does (RFC 8659 section 3), and says whether ca may issue. ca may be empty.
func CheckCAA(r *lookup.Resolver, name, ca string) (*report.Report, CAA) {
	b := begin("caa", "CAA", name)
	name = strings.TrimPrefix(lookup.Host(dnsmsg.LowerName(name)), "*.")
	out := CAA{Name: name, Issue: []string{}}
	ref := report.Must("RFC 8659 §3")
	const title = "Certificate authorities that may issue"
	labels := dnsmsg.Labels(name)
	for i := range labels {
		at := strings.Join(labels[i:], ".")
		res := r.Get(at, dnsmsg.TypeCAA)
		if res.Failed() {
			b.add("caa.records", title, at, fail, true, ref, "the question for CAA failed (%v): authorities must then refuse to issue", res.Err)
			return b.end(), out
		}
		if len(res.Records) == 0 {
			continue
		}
		out.FoundAt = at
		for _, rec := range res.Records {
			d := rec.Data
			if len(d) < 2 || int(d[1])+2 > len(d) {
				continue
			}
			tag, value := strings.ToLower(string(d[2:2+d[1]])), string(d[2+int(d[1]):])
			switch tag {
			case "issue":
				out.Issue = append(out.Issue, value)
			case "issuewild":
				out.Wildcard = append(out.Wildcard, value)
			case "iodef":
				out.Report = append(out.Report, value)
			default:
				out.Other = append(out.Other, tag+" "+value)
				if d[0]&0x80 != 0 && tag != "issuemail" && tag != "issuevmc" {
					b.add("caa.critical", "No unknown critical tag", at, fail, true, report.Must("RFC 8659 §4.1"), "the tag %s is critical and not known: nobody may issue", client.Clean(tag))
				}
			}
		}
		break
	}
	switch {
	case out.FoundAt == "":
		b.add("caa.records", title, name, info, false, ref, "no CAA: any authority may issue a certificate for it")
	case len(out.Issue) == 0:
		b.add("caa.records", title, name, info, false, ref, "the CAA of %s does not limit who issues", out.FoundAt)
	default:
		more := ""
		if p := caaParameters(append(append([]string(nil), out.Issue...), out.Wildcard...)); len(p) > 0 {
			more = "; not checked here: " + strings.Join(p, ", ") + ", which may limit it further (RFC 8657)"
		}
		b.add("caa.records", title, name, pass, false, ref, "from %s: %s%s", out.FoundAt, strings.Join(out.Issue, ", "), more)
	}
	if ca = strings.ToLower(ca); ca != "" && len(out.Issue) > 0 {
		ok, free := false, false
		var with []string
		for _, v := range out.Issue {
			if d, _, _ := strings.Cut(v, ";"); strings.TrimSpace(strings.ToLower(d)) == ca {
				p := caaParameters([]string{v})
				ok, free, with = true, free || len(p) == 0, append(with, p...)
			}
		}
		if ok && !free {
			b.add("caa.allowed", "The authority asked may issue", name, pass, true, ref, "%s, but only under conditions that were not checked here: %s", ca, strings.Join(with, ", "))
		} else if ok {
			b.add("caa.allowed", "The authority asked may issue", name, pass, true, ref, "%s", ca)
		} else {
			b.add("caa.allowed", "The authority asked may issue", name, fail, true, ref, "%s is not in the list, and will refuse", ca)
		}
	}
	return b.end(), out
}

// caaParameters are the names of what comes after the authority in the values of issue
// and issuewild, such as accounturi and validationmethods (RFC 8657).
func caaParameters(values []string) []string {
	var out []string
	for _, v := range values {
		_, params, _ := strings.Cut(v, ";")
		for _, p := range strings.Split(params, ";") {
			tag, _, _ := strings.Cut(p, "=")
			if tag = client.Clean(strings.ToLower(strings.TrimSpace(tag))); tag != "" && !slices.Contains(out, tag) {
				out = append(out, tag)
			}
		}
	}
	return out
}

// Dangling looks for names that point to something that does not exist any more, which
// someone else may be able to take. Names are below zone or whole.
func Dangling(r *lookup.Resolver, zone string, names []string) *report.Report {
	zone = lookup.Host(dnsmsg.LowerName(zone))
	b := begin("dangling", "Dangling names", zone)
	if len(names) == 0 {
		for _, l := range commonLabels {
			names = append(names, l+"."+zone)
		}
	}
	names = append([]string{zone}, names...)
	type finding struct {
		id, check, detail string
		status            report.Status
		ref               report.Ref
	}
	found := make([][]finding, len(names))
	exist := make([]bool, len(names))
	pool.Run(len(names), 16, func(i int) {
		name := names[i]
		a := r.Get(name, dnsmsg.TypeA)
		if a.Failed() || len(a.CNAMEs) == 0 && a.NX {
			return
		}
		exist[i] = true
		if n := len(a.CNAMEs); n > 0 {
			target := a.CNAMEs[n-1]
			six := r.Get(name, dnsmsg.TypeAAAA)
			service := identify(target, claimable)
			if service == "" && len(a.CNAMEs) > 1 {
				service = identify(a.CNAMEs[0], claimable)
			}
			switch free := unregistered(r, target); {
			case a.NX && free != "":
				found[i] = append(found[i], finding{"dangling.cname", "Aliases lead somewhere", fmt.Sprintf("alias to %s, and the domain %s is not registered: anyone can register it and answer for this name", lookup.Host(target), free), fail, report.None("RFC 1912 §2.4")})
			case a.NX && service != "":
				found[i] = append(found[i], finding{"dangling.cname", "Aliases lead somewhere", fmt.Sprintf("alias to %s, which does not exist at %s: someone else may create it there and answer for this name", lookup.Host(target), service), fail, report.None("RFC 1912 §2.4")})
			case a.NX:
				found[i] = append(found[i], finding{"dangling.cname", "Aliases lead somewhere", "alias to " + lookup.Host(target) + ", which does not exist", fail, report.None("RFC 1912 §2.4")})
			case len(a.Records) == 0 && !six.Failed() && len(six.Records) == 0:
				found[i] = append(found[i], finding{"dangling.cname", "Aliases lead somewhere", "alias to " + lookup.Host(target) + ", which has no address", warn, report.None("RFC 1912 §2.4")})
			}
		}
		for _, x := range []struct {
			typ  uint16
			skip int
			what string
		}{{dnsmsg.TypeNS, 0, "nameserver"}, {dnsmsg.TypeMX, 2, "mail server"}} {
			res := r.Get(name, x.typ)
			if len(res.CNAMEs) > 0 {
				continue
			}
			for _, rec := range res.Records {
				host := lookup.Name(rec.Data, x.skip)
				if host == "." || host == "" || !r.Get(host, dnsmsg.TypeA).NX {
					continue
				}
				text := fmt.Sprintf("the %s %s does not exist", x.what, lookup.Host(host))
				if free := unregistered(r, host); free != "" {
					text += fmt.Sprintf(", and the domain %s is not registered: anyone can register it and take this over", free)
				}
				found[i] = append(found[i], finding{"dangling." + strings.ToLower(dnsmsg.TypeName(x.typ)), "Servers that exist", text, fail, report.None("RFC 1912 §2.4")})
			}
		}
	})
	checked, bad := 0, 0
	for i, list := range found {
		if exist[i] {
			checked++
		}
		for _, f := range list {
			bad++
			b.add(f.id, f.check, names[i], f.status, f.status == fail, f.ref, "%s", f.detail)
		}
	}
	if bad == 0 {
		b.add("dangling.none", "Nothing points nowhere", zone, pass, false, report.None("RFC 1912 §2.4"), "%d names exist, of %d tried", checked, len(names))
	}
	return b.end()
}

// secondLevel are the labels under which countries register domains, as com in com.br.
var secondLevel = map[string]bool{"com": true, "net": true, "org": true, "gov": true, "edu": true, "co": true, "ac": true, "ne": true, "or": true, "go": true,
	"mil": true, "ind": true, "adm": true, "eng": true, "adv": true, "art": true, "blog": true, "app": true, "dev": true, "tec": true, "srv": true, "gob": true, "nom": true, "me": true, "ltd": true, "plc": true}

// Registrable returns the part of a name that someone registers: two labels, or three
// under a suffix such as com.br. It is a guess, since the DNS does not say it.
func Registrable(name string) string {
	labels := dnsmsg.Labels(lookup.Host(dnsmsg.LowerName(name)))
	n := 2
	if len(labels) > 2 && len(labels[len(labels)-1]) == 2 && secondLevel[labels[len(labels)-2]] {
		n = 3
	}
	if len(labels) < n {
		return ""
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// unregistered returns the registrable part of a name when it does not exist.
func unregistered(r *lookup.Resolver, name string) string {
	d := Registrable(name)
	if d == "" || !r.Get(d, dnsmsg.TypeNS).NX {
		return ""
	}
	return d
}

// Walk is what NSEC and NSEC3 let a stranger learn about a zone.
type Walk struct {
	Zone     string   `json:"zone"`
	Denial   string   `json:"denial"` // NSEC, NSEC3, minimal NSEC or none
	Names    []string `json:"names"`
	Complete bool     `json:"complete"`
	Hash     string   `json:"nsec3,omitempty"`
}

// Enumerate finds out whether the names of a zone can be listed, and lists up to max.
func Enumerate(ctx context.Context, w *iterate.Walker, zone string, max int) (*report.Report, Walk, error) {
	zone = lookup.Host(dnsmsg.LowerName(zone))
	b := begin("enumeration", "Enumeration", zone)
	out := Walk{Zone: zone, Denial: "none", Names: []string{}}
	cut, err := w.Find(zone)
	if err != nil {
		return nil, out, err
	}
	servers, err := w.Servers(cut, 4)
	if err != nil {
		return nil, out, err
	}
	ask := func(name string, typ uint16) (*dnsmsg.Message, error) {
		return w.Ask(servers, client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
	}
	const title = "Names of the zone cannot be listed"
	ref := report.None("RFC 5155 §1.1, RFC 9276 §2")
	m, err := ask(random()+"."+zone, dnsmsg.TypeA)
	if err != nil {
		return nil, out, err
	}
	var nsec []dnssec.Denial
	for _, rr := range m.Authorities {
		if rr.Type != dnsmsg.TypeNSEC && rr.Type != dnsmsg.TypeNSEC3 {
			continue
		}
		data, err := m.Expand(rr)
		if err != nil {
			continue
		}
		if rr.Type == dnsmsg.TypeNSEC3 && len(data) > 4 {
			out.Denial = "NSEC3"
			out.Hash = fmt.Sprintf("algorithm %d, flags %d, %d extra iterations, salt of %d bytes", data[0], data[1], binary.BigEndian.Uint16(data[2:]), data[4])
			b.add("enumeration.names", title, zone, info, false, ref, "NSEC3: names come as hashes, and only those that can be guessed are found. Whoever needs the names to be secret should not have them in the DNS")
			return b.end(), out, nil
		}
		if d, err := dnssec.ParseDenial(rr.Type, rr.Name, data); err == nil {
			nsec = append(nsec, d)
		}
	}
	if len(nsec) == 0 {
		b.add("enumeration.names", title, zone, pass, false, ref, "the zone is not signed, or gives no proof: there is nothing to walk")
		return b.end(), out, nil
	}
	at := zone
	seen := map[string]bool{}
	for len(out.Names) < max && ctx.Err() == nil {
		m, err := ask(at, dnsmsg.TypeNSEC)
		if err != nil {
			break
		}
		next := ""
		for _, rr := range append(m.Answers, m.Authorities...) {
			if rr.Type != dnsmsg.TypeNSEC || !dnsmsg.EqualName(rr.Name, dnsmsg.Fqdn(at)) {
				continue
			}
			if data, err := m.Expand(rr); err == nil {
				next = dnsmsg.LowerName(lookup.Name(data, 0))
			}
		}
		if next == "" {
			break
		}
		if strings.HasPrefix(next, `\000.`) {
			out.Denial = "minimal NSEC"
			b.add("enumeration.names", title, zone, pass, false, report.None("RFC 4470"), "the server makes NSEC records that say nothing about other names")
			return b.end(), out, nil
		}
		next = lookup.Host(next)
		if next == zone {
			out.Complete = true
			break
		}
		if seen[next] || !dnsmsg.SubdomainOf(next, zone) {
			break
		}
		seen[next] = true
		out.Names = append(out.Names, next)
		at = next
	}
	out.Denial = "NSEC"
	all := "the first"
	if out.Complete {
		all = "all the"
	}
	b.add("enumeration.names", title, zone, info, false, ref, "NSEC: anyone can list the zone; %s %d names were read. Use NSEC3 or minimal answers if that is a problem", all, len(out.Names))
	return b.end(), out, nil
}

// Cached compares what a resolver has with what the servers of the zone say.
type Cached struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Resolver      []string `json:"resolver_answer"`
	ResolverTTL   uint32   `json:"resolver_ttl"`
	Rcode         string   `json:"resolver_rcode"`
	Zone          string   `json:"zone,omitempty"`
	Authoritative []string `json:"authoritative_answer"`
	TTL           uint32   `json:"authoritative_ttl"`
	Same          bool     `json:"same"`
	Expires       string   `json:"old_answer_ends_in,omitempty"`
}

// Cache says whether a resolver still has an old answer, and when it will lose it.
func Cache(server string, ask Exchange, w *iterate.Walker, name string, typ uint16) (*report.Report, Cached, error) {
	name = lookup.Host(dnsmsg.LowerName(name))
	b := begin("cache", "Cache", name)
	b.Server = server
	out := Cached{Name: name, Type: dnsmsg.TypeName(typ), Resolver: []string{}, Authoritative: []string{}}
	m, _, err := ask("udp", client.QuerySpec{Name: name, Type: typ, RD: true, EDNS: true})
	if err != nil {
		return nil, out, fmt.Errorf("the resolver did not answer: %w", err)
	}
	out.Rcode = m.ExtendedRcodeName()
	got := lookup.Read(m, nil, typ)
	out.Resolver, out.ResolverTTL = got.Texts(), got.TTL()
	if len(got.Records) == 0 {
		out.ResolverTTL = got.Negative
	}
	cut, err := w.Enclosing(name)
	if err != nil {
		return nil, out, err
	}
	out.Zone = lookup.Host(cut.Zone)
	servers, err := w.Servers(cut, 6)
	if err != nil {
		return nil, out, err
	}
	am, err := w.Ask(servers, client.QuerySpec{Name: name, Type: typ, EDNS: true})
	if err != nil {
		return nil, out, err
	}
	real := lookup.Read(am, nil, typ)
	if real.Failed() {
		return nil, out, real.Err
	}
	out.Authoritative, out.TTL = real.Texts(), real.TTL()
	const title = "The resolver has the current answer"
	ref := report.None("RFC 1034 §5.3.3, RFC 2308 §5")
	if len(real.Records) == 0 && len(real.CNAMEs) > 0 {
		b.add("cache.current", title, name, info, false, ref, "the name is an alias to %s, in another zone; ask about that name", lookup.Host(real.CNAMEs[len(real.CNAMEs)-1]))
		out.Same = true
		return b.end(), out, nil
	}
	out.Same = equal(out.Resolver, out.Authoritative)
	left := time.Duration(out.ResolverTTL) * time.Second
	switch {
	case out.Same && out.ResolverTTL > out.TTL && len(real.Records) > 0:
		b.add("cache.current", title, name, warn, false, ref, "the same data, but with a TTL of %s left where the zone now says %s: it keeps the time of before", left, lookup.Age(out.TTL))
	case out.Same:
		b.add("cache.current", title, name, pass, false, ref, "yes; %s of %s left", left, lookup.Age(max(out.TTL, real.Negative)))
	case got.Failed():
		b.add("cache.current", title, name, fail, true, ref, "the resolver answers %s, and the zone %s", out.Rcode, text(out.Authoritative))
	default:
		out.Expires = left.String()
		b.add("cache.current", title, name, fail, true, ref, "the resolver has %s, and the zone %s. It ends by itself in %s; until then only a flush of that resolver helps", text(out.Resolver), text(out.Authoritative), left)
	}
	return b.end(), out, nil
}

func text(v []string) string {
	if len(v) == 0 {
		return "no such record"
	}
	return list(v, 4)
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string{}, a...), append([]string{}, b...)
	for i := range x {
		x[i], y[i] = strings.ToLower(x[i]), strings.ToLower(y[i])
	}
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, "\n") == strings.Join(y, "\n")
}

// Size is what came back for a limit of the UDP size.
type Size struct {
	Offered   int     `json:"udp_size"`
	Outcome   string  `json:"outcome"`
	Bytes     int     `json:"bytes,omitempty"`
	LatencyMS float64 `json:"latency_ms,omitempty"`
}

// PathSize finds the largest answer over UDP that arrives from a server.
func PathSize(server string, ask Exchange, name string, typ uint16, recurse bool) (*report.Report, []Size) {
	b := begin("path-size", "Path", name)
	b.Server = server
	sizes := []int{512, 1232, 1400, 1472, 2048, 4096}
	out := make([]Size, len(sizes))
	pool.Run(len(sizes), 3, func(i int) {
		s := &out[i]
		s.Offered = sizes[i]
		for try := 0; try < 3; try++ {
			m, d, err := ask("udp", client.QuerySpec{Name: name, Type: typ, RD: recurse, EDNS: true, DO: true, UDPSize: uint16(sizes[i])})
			if err != nil {
				s.Outcome = client.DescribeErr(err)
				continue
			}
			s.LatencyMS, s.Bytes, s.Outcome = report.Millis(d), len(m.Wire), "whole"
			if m.TC() {
				s.Outcome = "truncated"
			}
			return
		}
	})
	tcp, _, err := ask("tcp", client.QuerySpec{Name: name, Type: typ, RD: recurse, EDNS: true, DO: true})
	const title = "Large answers arrive"
	ref := report.None("RFC 9715 §3")
	lost, whole := []string{}, 0
	for _, s := range out {
		if s.Outcome == "whole" {
			whole = max(whole, s.Bytes)
		} else if s.Outcome != "truncated" {
			lost = append(lost, fmt.Sprint(s.Offered))
		}
	}
	switch {
	case len(lost) == len(out) && err != nil:
		b.add("path.udp-size", title, name, fail, true, ref, "no answer at all")
	case len(lost) > 0:
		b.add("path.udp-size", title, name, fail, false, ref, "no answer when offering %s bytes, and answers below that: IP fragments are lost on the way. Offer at most 1232 on the resolver, and let TCP pass", strings.Join(lost, ", "))
	case whole > 1232:
		b.add("path.udp-size", title, name, pass, false, ref, "answers of up to %d bytes arrive over UDP", whole)
	default:
		b.add("path.udp-size", title, name, info, false, ref, "nothing was lost, but the largest answer had %d bytes, which does not test fragments. Ask for a larger one, such as the DNSKEY of a signed zone", whole)
	}
	if err != nil {
		b.add("path.tcp", "TCP for what does not fit", name, fail, true, report.Must("RFC 7766 §5"), "%v", err)
	} else {
		b.add("path.tcp", "TCP for what does not fit", name, pass, true, report.Must("RFC 7766 §5"), "%d bytes over TCP", len(tcp.Wire))
	}
	return b.end(), out
}

// ErrNoZone is returned when a text has no zone in it.
var ErrNoZone = errors.New("the text has no records")
