// Package delegation checks how a zone is delegated: what the parent says,
// whether every nameserver serves the zone, and whether they agree with the
// parent and with each other.
package delegation

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

// maxParallel bounds the servers queried at the same time.
const maxParallel = 16

// Config controls a run.
type Config struct {
	Zone     string
	Roots    []iterate.Server
	Exchange iterate.Exchanger
	IPv6     bool // query nameservers over IPv6 too

	// Profile chooses the checks and their severity. Nil: every check, with its own.
	Profile *profile.Profile
}

// probe is what one nameserver address answered.
type probe struct {
	iterate.Server
	udpErr, tcpErr error
	udpLat, tcpLat time.Duration
	lame           string // why it is not authoritative, "" when it is
	tcpLame        string // the same over TCP, only when it is over UDP
	silent         bool   // no answer over any transport
	ra             bool
	soa            dnsmsg.SOA
	ns             []string
}

func (p *probe) serves() bool { return !p.silent && p.lame == "" }

type run struct {
	cfg    Config
	zone   string
	r      *report.Report
	w      *iterate.Walker
	cut    *iterate.Cut
	probes []*probe
}

// Run checks the delegation of cfg.Zone. Network errors become results.
func Run(cfg Config) *report.Report {
	started := time.Now()
	c := &run{
		cfg: cfg, zone: strings.ToLower(dnsmsg.Fqdn(cfg.Zone)),
		w: &iterate.Walker{Roots: cfg.Roots, Exchange: cfg.Exchange, IPv6: cfg.IPv6},
	}
	c.r = &report.Report{
		Names: []string{c.zone}, StartedAt: started, Mode: "delegation", ToolVersion: version.Version,
		Labels: report.Labels{
			Title: "DNS DELEGATION REPORT", Refs: "RFC 1034 · 1912 · 2181 · 2182 · 4035 · 9471",
			Pass: "DELEGATION OK", Core: "DELEGATION OK (core)", Fail: "DELEGATION FAULTY",
		},
	}
	c.checkAll()
	cfg.Profile.Apply(c.r, "dns-delegation", IDs())
	c.r.Duration = time.Since(started)
	c.r.Compute()
	return c.r
}

func (c *run) checkAll() {
	cut, err := c.w.FindAny(c.zone)
	var nd *iterate.NotDelegatedError
	switch {
	case errors.As(err, &nd):
		add(c.r, chkParent, "", report.StatusFail, nd.Error(), 0)
		return
	case err != nil:
		add(c.r, chkParent, "", report.StatusSkip, err.Error(), 0)
		c.r.Inconclusive = "could not reach the parent zone"
		return
	}
	c.cut = cut
	detail := fmt.Sprintf("zone %s lists %s", cut.Parent.Zone, strings.Join(cut.NS, ", "))
	if cut.Authoritative {
		detail += " (that server also serves the zone, so this is the zone's own list)"
	}
	add(c.r, chkParent, "", report.StatusPass, detail, 0)

	parents := c.checkParents()
	c.checkCount()
	hosts := c.lookupHosts(cut.NS)
	c.probeAll(hosts)
	// Servers known only to the zone itself are checked too.
	child := c.childNS()
	if len(child) > iterate.MaxNS {
		child = nil // a hostile zone may list thousands; checkConsistency says so
	}
	var extra []string
	for _, h := range child {
		if !contains(cut.NS, h) {
			extra = append(extra, h)
		}
	}
	for h, addrs := range c.lookupHosts(extra) {
		hosts[h] = addrs
	}
	c.probeAll(pick(hosts, extra))
	c.checkGlue(hosts)
	c.checkSiblings()
	c.checkDiversity()
	c.reportHosts(hosts)
	c.reportProbes()
	c.checkConsistency()
	c.checkSOA()
	c.checkDNSSEC(parents)
}

// checkParents asks every parent server, not just the one the walk used.
func (c *run) checkParents() []iterate.Server {
	parents, err := c.w.Servers(c.cut.Parent, 0)
	if err != nil {
		add(c.r, chkParentSame, "", report.StatusSkip, err.Error(), 0)
		return nil
	}
	refs := make([]*iterate.Referral, len(parents))
	errs := make([]error, len(parents))
	pool.Run(len(parents), maxParallel, func(i int) {
		refs[i], _, errs[i] = c.w.AskReferral(parents[i], c.cut.Parent.Zone, c.zone)
	})
	want := strings.Join(c.cut.NS, ", ")
	agree := 0
	absent := false
	var differ, failed []string
	for i, ref := range refs {
		switch {
		case errs[i] != nil:
			failed = append(failed, fmt.Sprintf("%s: %v", parents[i], errs[i]))
		case ref == nil:
			absent = true
			differ = append(differ, fmt.Sprintf("%s has no delegation", parents[i]))
		case strings.Join(ref.NS, ", ") != want:
			differ = append(differ, fmt.Sprintf("%s lists %s", parents[i], strings.Join(ref.NS, ", ")))
		default:
			agree++
		}
	}
	switch {
	case len(differ) > 0:
		add(c.r, chkParentSame, "", report.StatusWarn, strings.Join(differ, "; "), 0)
		if absent {
			variant(c.r, "missing")
		}
	case len(failed) > 0:
		add(c.r, chkParentSame, "", report.StatusInfo, fmt.Sprintf("%d of %d parent servers agree; no usable answer from %s",
			agree, len(parents), strings.Join(failed, "; ")), 0)
	default:
		add(c.r, chkParentSame, "", report.StatusPass, fmt.Sprintf("%d of %d parent servers agree", agree, len(parents)), 0)
	}
	return parents
}

func (c *run) checkCount() {
	status := report.StatusPass
	if len(c.cut.NS) < 2 {
		status = report.StatusWarn
	}
	add(c.r, chkNSCount, "", status, fmt.Sprintf("%d nameserver name(s) in the parent", len(c.cut.NS)), 0)
}

// host is a nameserver name with the addresses to test.
type host struct {
	iterate.Host
	err      error
	fromGlue bool // the zone does not confirm these addresses
}

func (c *run) lookupHosts(names []string) map[string]host {
	out := map[string]host{}
	for _, name := range names {
		h, err := c.w.Addresses(name)
		res := host{Host: h, err: err}
		if glue := c.cut.Glue[name]; len(h.Addrs) == 0 && len(glue) > 0 {
			res.Addrs, res.fromGlue = glue, true
		}
		out[name] = res
	}
	return out
}

func (c *run) checkGlue(hosts map[string]host) {
	if c.cut.Authoritative {
		add(c.r, chkGlue, "", report.StatusSkip, "the parent's servers also serve the zone, so the delegation cannot be seen separately", 0)
		return
	}
	var inside, missing, differ, compared []string
	onlyExtra := true // every address in the parent is also in the zone
	for _, ns := range c.cut.NS {
		if !dnsmsg.SubdomainOf(ns, c.zone) {
			continue
		}
		inside = append(inside, ns)
		glue := c.cut.Glue[ns]
		if len(glue) == 0 {
			missing = append(missing, ns)
			continue
		}
		if h := hosts[ns]; h.err == nil && !h.fromGlue {
			compared = append(compared, ns)
			if g, own := addrList(glue), addrList(h.Addrs); g != own {
				differ = append(differ, fmt.Sprintf("%s: parent has %s, zone has %s", ns, g, own))
				for _, a := range glue {
					onlyExtra = onlyExtra && slices.Contains(h.Addrs, a)
				}
			}
		}
	}
	switch {
	case len(inside) == 0:
		add(c.r, chkGlue, "", report.StatusPass, "not needed: no nameserver name is inside the zone", 0)
		return
	case len(missing) > 0:
		add(c.r, chkGlue, "", report.StatusFail, "the parent sends no address for "+strings.Join(missing, ", "), 0)
	default:
		add(c.r, chkGlue, "", report.StatusPass, "present for "+strings.Join(inside, ", "), 0)
	}
	switch {
	case len(differ) > 0:
		add(c.r, chkGlueMatch, "", report.StatusWarn, strings.Join(differ, "; "), 0)
		if onlyExtra {
			variant(c.r, "extra")
		}
	case len(compared) == 0:
		add(c.r, chkGlueMatch, "", report.StatusSkip, "no address in the zone to compare with", 0)
	default:
		add(c.r, chkGlueMatch, "", report.StatusPass, "same addresses for "+strings.Join(compared, ", "), 0)
	}
}

// checkSiblings looks up, without the glue, the nameservers named in other zones of the
// same parent. RFC 9471 calls them siblings. A resolver may ignore that glue, as
// BIND 9.18 and 9.20 do since October 2025, and then what it hides breaks the zone.
func (c *run) checkSiblings() {
	if c.cut.Authoritative {
		add(c.r, chkSibling, "", report.StatusSkip, "the parent's servers also serve the zone, so the delegation cannot be seen separately", 0)
		return
	}
	w := &iterate.Walker{Roots: c.cfg.Roots, Exchange: c.cfg.Exchange, IPv6: c.cfg.IPv6, StrictGlue: true}
	var fine, broken []string
	others := 0
	for _, ns := range c.cut.NS {
		if dnsmsg.SubdomainOf(ns, c.zone) || len(c.cut.Glue[ns]) == 0 {
			others++
			continue
		}
		h, err := w.Addresses(ns)
		switch {
		case err != nil:
			broken = append(broken, fmt.Sprintf("%s: %v", ns, err))
		case len(h.Addrs) == 0:
			broken = append(broken, ns+": its zone has no address for it")
		default:
			fine = append(fine, ns)
		}
	}
	const hidden = "only the glue of the parent gives an address, and BIND 9.18 and 9.20 ignore it since October 2025: "
	switch {
	case len(broken) > 0 && len(fine)+others == 0:
		add(c.r, chkSibling, "", report.StatusFail, hidden+strings.Join(broken, "; "), 0)
	case len(broken) > 0:
		add(c.r, chkSibling, "", report.StatusWarn, hidden+strings.Join(broken, "; "), 0)
	case len(fine) > 0:
		add(c.r, chkSibling, "", report.StatusPass, "also found without it: "+strings.Join(fine, ", "), 0)
	default:
		add(c.r, chkSibling, "", report.StatusPass, "not used: no nameserver of a sibling zone came with an address", 0)
	}
}

// checkDiversity warns when one network outage would take every server down.
func (c *run) checkDiversity() {
	v4, v6 := map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
	for _, p := range c.probes {
		if p.Addr.Is4() {
			prefix, _ := p.Addr.Prefix(24)
			v4[prefix] = true
		} else {
			prefix, _ := p.Addr.Prefix(48)
			v6[prefix] = true
		}
	}
	nets, unit := v4, "/24"
	if len(v4) == 0 {
		nets, unit = v6, "/48"
	}
	switch {
	case len(c.probes) == 0:
		add(c.r, chkDiversity, "", report.StatusSkip, "no nameserver address known", 0)
	case len(nets) < 2:
		add(c.r, chkDiversity, "", report.StatusWarn, "every address is in the same "+unit, 0)
	default:
		add(c.r, chkDiversity, "", report.StatusPass, fmt.Sprintf("%d different %s networks", len(nets), unit), 0)
	}
}

func (c *run) reportHosts(hosts map[string]host) {
	v6 := 0
	for _, name := range sortedKeys(hosts) {
		h := hosts[name]
		for _, a := range h.Addrs {
			if a.Is6() {
				v6++
			}
		}
		switch {
		case h.fromGlue && h.err != nil:
			add(c.r, chkAddress, name, report.StatusSkip, fmt.Sprintf("%s from the parent's glue; not confirmed: %v", addrList(h.Addrs), h.err), 0)
		case h.fromGlue:
			add(c.r, chkAddress, name, report.StatusFail, fmt.Sprintf("only the parent's glue has it (%s); its own zone does not", addrList(h.Addrs)), 0)
			variant(c.r, "glue-only")
		case h.err != nil:
			add(c.r, chkAddress, name, report.StatusFail, h.err.Error(), 0)
		case len(h.Addrs) == 0:
			add(c.r, chkAddress, name, report.StatusFail, "the name has no A or AAAA record", 0)
		default:
			add(c.r, chkAddress, name, report.StatusPass, addrList(h.Addrs), 0)
		}
		if h.CNAME != "" {
			add(c.r, chkCNAME, name, report.StatusFail, "alias of "+h.CNAME, 0)
		}
	}
	switch {
	case v6 == 0:
		add(c.r, chkIPv6, "", report.StatusInfo, "no nameserver has an IPv6 address", 0)
		variant(c.r, "none")
	case !c.cfg.IPv6:
		add(c.r, chkIPv6, "", report.StatusSkip, fmt.Sprintf("%d IPv6 address(es) not tested: this computer does not reach servers over IPv6, or -4 was given", v6), 0)
		if len(c.probes) == 0 {
			c.r.Inconclusive = "no nameserver was tested: they only have IPv6 addresses"
		}
	default:
		add(c.r, chkIPv6, "", report.StatusPass, fmt.Sprintf("%d IPv6 address(es), tested below", v6), 0)
	}
}

// probeAll queries every address of hosts and appends to c.probes.
func (c *run) probeAll(hosts map[string]host) {
	var batch []*probe
	for _, name := range sortedKeys(hosts) {
		for _, a := range hosts[name].Addrs {
			if a.Is4() || c.cfg.IPv6 {
				batch = append(batch, &probe{Server: iterate.Server{Name: name, Addr: a}})
			}
		}
	}
	pool.Run(len(batch), maxParallel, func(i int) { c.probe(batch[i]) })
	c.probes = append(c.probes, batch...)
}

func (c *run) probe(p *probe) {
	ask := func(transport string, qtype uint16) (*dnsmsg.Message, time.Duration, error) {
		m, lat, err := c.cfg.Exchange(p.Addr, transport, client.QuerySpec{Name: c.zone, Type: qtype})
		if err != nil {
			return nil, lat, errors.New(client.DescribeErr(err))
		}
		if issues := m.ResponseIssues(c.zone, qtype); len(issues) > 0 {
			return nil, lat, errors.New("invalid response: " + strings.Join(issues, "; "))
		}
		return m, lat, nil
	}
	udp, lat, err := ask("udp", dnsmsg.TypeSOA)
	p.udpLat, p.udpErr = lat, err
	tcp, lat, err := ask("tcp", dnsmsg.TypeSOA)
	p.tcpLat, p.tcpErr = lat, err

	m, transport := udp, "udp"
	if m == nil {
		m, transport = tcp, "tcp"
	}
	if m == nil {
		p.silent = true
		return
	}
	p.ra = m.RA()
	p.soa, p.lame = c.authority(m)
	if p.lame == "" {
		if tcp != nil {
			_, p.tcpLame = c.authority(tcp)
		}
		if m, _, err := ask(transport, dnsmsg.TypeNS); err == nil {
			p.ns = iterate.Hosts(m, m.Answers, c.zone)
		}
	}
}

// authority returns the SOA of the zone in m, or why m does not show that the server
// is authoritative.
func (c *run) authority(m *dnsmsg.Message) (soa dnsmsg.SOA, lame string) {
	lame = "no SOA record for the zone in the answer"
	switch {
	case m.ExtRcode() != dnsmsg.RcodeNoError:
		lame = "server answered " + m.ExtendedRcodeName()
	case !m.AA():
		lame = "answer is not authoritative (AA=0)"
	default:
		for _, rr := range m.Answers {
			if rr.Type == dnsmsg.TypeSOA && dnsmsg.EqualName(rr.Name, c.zone) {
				if s, err := m.ParseSOA(rr); err == nil {
					soa, lame = s, ""
				}
			}
		}
	}
	return soa, lame
}

func (c *run) reportProbes() {
	sort.SliceStable(c.probes, func(i, j int) bool { return c.probes[i].Name < c.probes[j].Name })
	for _, p := range c.probes {
		name := p.String()
		answered := func(ck check, err error, lat time.Duration) {
			if err != nil {
				add(c.r, ck, name, report.StatusFail, err.Error(), 0)
				return
			}
			add(c.r, ck, name, report.StatusPass, "", lat)
		}
		answered(chkUDP, p.udpErr, p.udpLat)
		if p.tcpLame != "" {
			ck := chkTCP
			ck.Ref = report.None("RFC 1035 §4.1.1") // the transport works, the answer does not
			add(c.r, ck, name, report.StatusWarn, "over TCP: "+p.tcpLame+"; over UDP the server is authoritative", p.tcpLat)
		} else {
			answered(chkTCP, p.tcpErr, p.tcpLat)
		}
		if p.silent {
			add(c.r, chkAuthoritative, name, report.StatusSkip, "the server did not answer", 0)
			continue
		}
		if p.lame != "" {
			add(c.r, chkAuthoritative, name, report.StatusFail, p.lame, 0)
		} else {
			add(c.r, chkAuthoritative, name, report.StatusPass, fmt.Sprintf("serial %d", p.soa.Serial), 0)
		}
		if p.ra {
			add(c.r, chkRecursion, name, report.StatusWarn, "the answer has RA=1; whether it resolves for anyone was not tested", 0)
		} else {
			add(c.r, chkRecursion, name, report.StatusPass, "RA=0", 0)
		}
	}
}

// serving returns the probes that answered with authority for the zone.
func (c *run) serving() []*probe {
	var out []*probe
	for _, p := range c.probes {
		if p.serves() {
			out = append(out, p)
		}
	}
	return out
}

// childNS is every nameserver name listed by the zone's own servers.
func (c *run) childNS() []string {
	set := map[string]bool{}
	for _, p := range c.serving() {
		for _, h := range p.ns {
			set[h] = true
		}
	}
	return sortedKeys(set)
}

func (c *run) checkConsistency() {
	ok := c.serving()
	child := c.childNS()
	switch {
	case len(child) > iterate.MaxNS:
		add(c.r, chkParentChild, "", report.StatusWarn, fmt.Sprintf("the zone lists %d nameservers; more than %d are not followed, so those only in the zone were not tested",
			len(child), iterate.MaxNS), 0)
		if len(minus(c.cut.NS, child)) == 0 {
			variant(c.r, "extra")
		}
	case c.cut.Authoritative:
		add(c.r, chkParentChild, "", report.StatusSkip, "the parent's servers also serve the zone, so the delegation cannot be seen separately", 0)
	case len(child) == 0:
		add(c.r, chkParentChild, "", report.StatusSkip, "no server gave the zone's NS records", 0)
	default:
		var parts []string
		if only := minus(c.cut.NS, child); len(only) > 0 {
			parts = append(parts, "only in the parent: "+strings.Join(only, ", "))
		}
		if only := minus(child, c.cut.NS); len(only) > 0 {
			parts = append(parts, "only in the zone: "+strings.Join(only, ", "))
		}
		if len(parts) > 0 {
			add(c.r, chkParentChild, "", report.StatusWarn, strings.Join(parts, "; "), 0)
			if len(minus(c.cut.NS, child)) == 0 {
				variant(c.r, "extra")
			}
		} else {
			add(c.r, chkParentChild, "", report.StatusPass, strings.Join(child, ", "), 0)
		}
	}

	same := func(ck check, value func(*probe) string, hint string) {
		if len(ok) < 2 {
			add(c.r, ck, "", report.StatusSkip, fmt.Sprintf("%d server(s) serve the zone: nothing to compare", len(ok)), 0)
			return
		}
		groups := map[string][]string{}
		for _, p := range ok {
			v := value(p)
			groups[v] = append(groups[v], p.String())
		}
		if len(groups) == 1 {
			add(c.r, ck, "", report.StatusPass, fmt.Sprintf("%s on %d servers", value(ok[0]), len(ok)), 0)
			return
		}
		var parts []string
		for _, v := range sortedKeys(groups) {
			parts = append(parts, fmt.Sprintf("%s on %s", v, strings.Join(groups[v], ", ")))
		}
		add(c.r, ck, "", report.StatusWarn, strings.Join(parts, "; ")+hint, 0)
	}
	same(chkNSSet, func(p *probe) string {
		if len(p.ns) == 0 {
			return "no NS records"
		}
		return strings.Join(p.ns, ", ")
	}, "")
	same(chkSerial, func(p *probe) string { return fmt.Sprintf("serial %d", p.soa.Serial) },
		" (normal only while a zone transfer is in progress)")
	same(chkSOASame, func(p *probe) string {
		return fmt.Sprintf("%s %s %d %d %d %d", strings.ToLower(p.soa.MName), strings.ToLower(p.soa.RName),
			p.soa.Refresh, p.soa.Retry, p.soa.Expire, p.soa.Minimum)
	}, "")
}

func (c *run) checkSOA() {
	ok := c.serving()
	if len(ok) == 0 {
		add(c.r, chkTimers, "", report.StatusSkip, "no server gave the zone's SOA", 0)
		return
	}
	s := ok[0].soa
	var issues []string
	if s.Retry >= s.Refresh {
		issues = append(issues, "retry should be shorter than refresh")
	}
	if s.Expire <= s.Refresh+s.Retry {
		issues = append(issues, "expire should be longer than refresh plus retry")
	}
	detail := fmt.Sprintf("refresh %d, retry %d, expire %d", s.Refresh, s.Retry, s.Expire)
	if len(issues) > 0 {
		add(c.r, chkTimers, "", report.StatusWarn, detail+": "+strings.Join(issues, "; "), 0)
		if s.Expire > s.Refresh+s.Retry {
			variant(c.r, "retry")
		}
	} else {
		add(c.r, chkTimers, "", report.StatusPass, detail, 0)
	}
	status := report.StatusPass
	if s.Minimum > 86400 {
		status = report.StatusWarn
	}
	add(c.r, chkMinimum, "", status, fmt.Sprintf("minimum %d s", s.Minimum), 0)
}

func (c *run) checkDNSSEC(parents []iterate.Server) {
	ok := c.serving()
	if len(ok) == 0 || len(parents) == 0 {
		add(c.r, chkDS, "", report.StatusSkip, "no server of the zone or of its parent to ask", 0)
		return
	}
	servers := make([]iterate.Server, len(ok))
	for i, p := range ok {
		servers[i] = p.Server
	}
	dsMsg, err := c.w.Ask(parents, client.QuerySpec{Name: c.zone, Type: dnsmsg.TypeDS, EDNS: true, DO: true})
	if err != nil {
		add(c.r, chkDS, "", report.StatusSkip, "DS query to the parent: "+err.Error(), 0)
		return
	}
	keyMsg, err := c.w.Ask(servers, client.QuerySpec{Name: c.zone, Type: dnsmsg.TypeDNSKEY, EDNS: true, DO: true})
	if err != nil {
		add(c.r, chkDS, "", report.StatusSkip, "DNSKEY query: "+err.Error(), 0)
		return
	}
	dss, keys := records(dsMsg, dnsmsg.TypeDS), records(keyMsg, dnsmsg.TypeDNSKEY)
	switch {
	case len(dss) == 0 && len(keys) == 0:
		add(c.r, chkDS, "", report.StatusInfo, "the zone is not signed", 0)
		variant(c.r, "unsigned")
		return
	case len(dss) == 0:
		add(c.r, chkDS, "", report.StatusInfo, "the zone has keys but the parent has no DS, so nobody validates it", 0)
		variant(c.r, "no-ds")
	case len(keys) == 0:
		add(c.r, chkDS, "", report.StatusFail, "the parent has a DS but the zone has no DNSKEY: validating resolvers reject it", 0)
		return
	default:
		c.matchDS(dss, keys)
	}
	c.checkSignatures(ok)
}

func (c *run) matchDS(dss, keys []dnsmsg.RR) {
	matched, unknown := 0, 0
	for _, ds := range dss {
		for _, key := range keys {
			match, known := dnsmsg.DSMatches(c.zone, ds.Data, key.Data)
			if !known {
				unknown++
				break
			}
			if match {
				matched++
				break
			}
		}
	}
	const note = "; signatures were not validated cryptographically"
	switch {
	case matched > 0:
		add(c.r, chkDS, "", report.StatusPass, fmt.Sprintf("%d of %d DS match%s", matched, len(dss), note), 0)
	case unknown == len(dss):
		add(c.r, chkDS, "", report.StatusInfo, "the DS records use a digest type this tool does not compute", 0)
	default:
		add(c.r, chkDS, "", report.StatusFail, "no DS matches a DNSKEY: validating resolvers reject the zone", 0)
	}
}

// checkSignatures looks at the SOA signature of every server: an expired one
// on a single secondary is enough to make resolution fail at random.
func (c *run) checkSignatures(ok []*probe) {
	now := time.Now()
	problems := make([]string, len(ok))
	until := make([]time.Time, len(ok))
	pool.Run(len(ok), maxParallel, func(i int) {
		m, err := c.w.Ask([]iterate.Server{ok[i].Server}, client.QuerySpec{Name: c.zone, Type: dnsmsg.TypeSOA, EDNS: true, DO: true})
		if err != nil {
			problems[i] = err.Error()
			return
		}
		problems[i] = ok[i].String() + ": no signature with the SOA"
		for _, rr := range records(m, dnsmsg.TypeRRSIG) {
			sig, err := dnsmsg.ParseRRSIG(rr)
			if err != nil || sig.Covered != dnsmsg.TypeSOA {
				continue
			}
			switch {
			case now.After(sig.Expiration):
				problems[i] = fmt.Sprintf("%s: expired on %s", ok[i], sig.Expiration.Format(time.RFC3339))
			case now.Before(sig.Inception):
				problems[i] = fmt.Sprintf("%s: valid only from %s", ok[i], sig.Inception.Format(time.RFC3339))
			default:
				problems[i], until[i] = "", sig.Expiration
				return
			}
		}
	})
	var bad []string
	first := until[0]
	for i, p := range problems {
		if p != "" {
			bad = append(bad, p)
		} else if until[i].Before(first) {
			first = until[i]
		}
	}
	if len(bad) > 0 {
		add(c.r, chkSignatures, "", report.StatusFail, strings.Join(bad, "; "), 0)
		return
	}
	add(c.r, chkSignatures, "", report.StatusPass, fmt.Sprintf("SOA signature valid on %d servers, first expiry %s",
		len(ok), first.Format(time.RFC3339)), 0)
}

func records(m *dnsmsg.Message, typ uint16) []dnsmsg.RR {
	var out []dnsmsg.RR
	for _, rr := range m.Answers {
		if rr.Type == typ {
			out = append(out, rr)
		}
	}
	return out
}

func addrList(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func minus(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

func pick(hosts map[string]host, names []string) map[string]host {
	out := map[string]host{}
	for _, n := range names {
		out[n] = hosts[n]
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
