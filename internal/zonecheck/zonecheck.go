// Package zonecheck checks a whole zone: its data, its DNSSEC signatures and
// proofs of non-existence, and its digest.
package zonecheck

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/rrcheck"
	"dnstoolkit/internal/version"
	"dnstoolkit/internal/zonefile"
)

const (
	groupZone   = "Zone"
	groupData   = "Data"
	groupRecord = rrcheck.Group
	groupDNSSEC = "DNSSEC"
	groupLive   = "Published zone"
)

type check struct {
	ID, Group, Title string
	Required         bool // servers refuse to load, or misread, a zone that fails it
	Ref              report.Ref
}

// citing is ck for a result that another section, or another level, is about.
func (ck check) citing(ref report.Ref) check { ck.Ref = ref; return ck }

var (
	chkSyntax   = check{"zone.syntax", groupZone, "Records can be read", true, report.None("RFC 1035 §5")}
	chkSOA      = check{"zone.soa", groupZone, "One SOA record, at the top", true, report.None("RFC 1035 §5.2")}
	chkNS       = check{"zone.ns", groupZone, "NS records at the top", true, report.None("RFC 1034 §4.2.1")}
	chkNSCount  = check{"zone.ns-count", groupZone, "At least two nameservers", false, report.None("RFC 2182 §5")}
	chkOutside  = check{"zone.outside", groupZone, "Every name is inside the zone", false, report.None("RFC 1035 §5.2")}
	chkTimers   = check{"zone.timers", groupZone, "Refresh, retry, expire and negative TTL make sense", false, report.None("RFC 1912 §2.2")}
	chkZonemd   = check{"zone.digest", groupZone, "ZONEMD matches the data", false, report.Must("RFC 8976 §4")}
	chkAlias    = check{"data.cname", groupData, "An alias has no other data", true, report.None("RFC 2181 §10.1")}
	chkNSTarget = check{"data.ns-target", groupData, "Nameservers inside the zone have addresses", true, report.None("RFC 1035 §3.3.11")}
	chkGlue     = check{"data.glue", groupData, "Delegations have the glue they need", true, report.None("RFC 1034 §4.2.1")}
	chkTargets  = check{"data.targets", groupData, "Targets inside the zone, of MX, SRV and others, have addresses", false, report.None("RFC 2181 §10.3")}
	chkOccluded = check{"data.occluded", groupData, "No data hidden by a delegation or DNAME", false, report.None("RFC 2136 §7.18")}
	chkDup      = check{"data.duplicates", groupData, "No repeated records", false, report.None("RFC 2181 §5")}
	chkTTLSame  = check{"data.ttl-equal", groupData, "Records of a set have the same TTL", false, report.None("RFC 2181 §5.2")}
	chkTTL      = check{"data.ttl-range", groupData, "TTLs are reasonable", false, report.None("RFC 1912 §2.2")}
	chkHosts    = check{"data.hostnames", groupData, "Host names use only letters, digits and hyphens", false, report.None("RFC 1123 §2.1")}
	chkWildcard = check{"data.wildcards", groupData, "Wildcards work as expected", false, report.None("RFC 4592 §4")}
	chkAliases  = check{"data.aliases", groupData, "Aliases lead somewhere inside the zone", false, report.None("RFC 1034 §3.6.2")}
	chkFinalDot = check{"data.final-dot", groupData, "No name with the zone written twice", false, report.None("RFC 1035 §5.1")}
	chkPlace    = check{"data.place", groupData, "Records that only work at the top, or at a delegation, are there", false, report.Must("RFC 7344 §4.1, RFC 7477 §2")}
	chkTypes    = check{"data.types", groupData, "Types can be in a zone, and are in use", false, report.None("RFC 6895 §3.1")}
	chkMail     = check{"data.mail", groupData, "Mail records", false, report.Must("RFC 7208 §3.1, §3.2")}

	chkSigned     = check{"dnssec.signed", groupDNSSEC, "Zone is signed", false, report.None("RFC 4035 §2")}
	chkKeys       = check{"dnssec.keys", groupDNSSEC, "Keys are valid", false, report.Must("RFC 4034 §2.1.1, §2.1.2")}
	chkAlgorithms = check{"dnssec.algorithms", groupDNSSEC, "Algorithms and sizes are up to date", false, report.Must("RFC 9904 §3, RFC 9905 §2")}
	chkSigs       = check{"dnssec.signatures", groupDNSSEC, "Every set has good signatures", false, report.Must("RFC 4035 §2.2")}
	chkEntry      = check{"dnssec.entry", groupDNSSEC, "A key-signing key signs the key set", false, report.None("RFC 4034 §2.1.1")}
	chkStray      = check{"dnssec.stray", groupDNSSEC, "No signatures or denial records where they do not belong", false, report.Must("RFC 4035 §2.2, §2.3, §2.4")}
	chkSigTTL     = check{"dnssec.signature-ttl", groupDNSSEC, "Signatures have the TTL of the data", false, report.Must("RFC 4034 §3")}
	chkExpires    = check{"dnssec.expires", groupDNSSEC, "Signatures stay valid", false, report.None("RFC 6781 §4.4.2")}
	chkChain      = check{"dnssec.chain", groupDNSSEC, "NSEC or NSEC3 chain is complete", false, report.Must("RFC 4035 §2.3, RFC 5155 §7.1")}
	chkDenialTTL  = check{"dnssec.denial-ttl", groupDNSSEC, "NSEC and NSEC3 have the negative TTL", false, report.Must("RFC 9077 §3")}
	chkNSEC3      = check{"dnssec.nsec3", groupDNSSEC, "NSEC3 without extra iterations or salt", false, report.Must("RFC 9276 §3.1")}
	chkDS         = check{"dnssec.delegations", groupDNSSEC, "Delegations with DS", false, report.Should("RFC 4035 §2.4")}

	chkSerial    = check{"live.serial", groupLive, "Servers have this serial", false, report.None("RFC 1034 §4.3.5")}
	chkSame      = check{"live.records", groupLive, "Server returns these records", false, report.None("RFC 1034 §4.3.5")}
	chkParent    = check{"live.parent", groupLive, "Parent has the NS and a DS of this zone", false, report.None("RFC 1034 §4.2.2")}
	chkChildren  = check{"live.children", groupLive, "Delegated zones answer and match their DS", false, report.Should("RFC 4035 §2.4, §5.2")}
	chkOutsiders = check{"live.targets", groupLive, "Targets outside the zone have addresses", false, report.None("RFC 1912 §2.4")}

	checks = []check{chkSyntax, chkSOA, chkNS, chkNSCount, chkOutside, chkTimers, chkZonemd, chkAlias, chkNSTarget, chkGlue, chkTargets, chkOccluded,
		chkDup, chkTTLSame, chkTTL, chkHosts, chkWildcard, chkAliases, chkFinalDot, chkPlace, chkTypes, chkMail, chkSigned, chkKeys, chkAlgorithms, chkSigs, chkEntry, chkStray, chkSigTTL, chkExpires,
		chkChain, chkDenialTTL, chkNSEC3, chkDS, chkSerial, chkSame, chkParent, chkChildren, chkOutsiders}
)

// Config is a zone to check.
type Config struct {
	Zone    string
	Source  string // where the records came from
	Records []zonefile.Record
	Errors  []*zonefile.Error
	Expires time.Duration // warn when signatures end before this
	Now     time.Time
	Live    *Live // compare with the DNS too; nil for not
}

// maxExamples bounds how many names a result lists.
const maxExamples = 8

type run struct {
	cfg   Config
	zone  string
	r     *report.Report
	rrs   []dnsmsg.RR // inside the zone, without repetitions
	sets  []*dnssec.RRset
	names []string // owners, in canonical order
	at    map[string]map[uint16]*dnssec.RRset
	cuts  map[string]bool // delegations
	soa   *dnsmsg.SOA
	limit *iterate.Limit // of the questions of live
	also  map[rrset][]rrcheck.Problem
}

// rrset names a set of records.
type rrset struct {
	name string
	typ  uint16
}

// blame counts a problem that the check ck tells for the score of the records too: of one
// of the set, from 1, or of all with 0.
func (c *run) blame(ck check, st report.Status, name string, typ uint16, record int, format string, a ...any) {
	k := rrset{name, typ}
	c.also[k] = append(c.also[k], rrcheck.Problem{Status: st, Ref: ck.Ref, Text: fmt.Sprintf(format, a...), Refused: ck.Required && st == report.StatusFail, Record: record})
}

// issues collects what is wrong for one check.
type issues struct {
	list  []string
	count int
}

func (i *issues) add(format string, a ...any) {
	i.count++
	if i.count <= maxExamples {
		i.list = append(i.list, fmt.Sprintf(format, a...))
	}
}

func (i *issues) String() string {
	s := strings.Join(i.list, "; ")
	if i.count > maxExamples {
		s += fmt.Sprintf("; and %d more", i.count-maxExamples)
	}
	return s
}

func (c *run) add(ck check, name string, st report.Status, format string, a ...any) {
	c.r.Add(report.Result{ID: ck.ID, Group: ck.Group, Check: ck.Title, Name: name, Status: st, Required: ck.Required, Detail: fmt.Sprintf(format, a...), RFC: ck.Ref.RFC, Level: ck.Ref.Level})
}

// settle adds bad with the issues, or PASS with the detail.
func (c *run) settle(ck check, bad report.Status, i issues, pass string) {
	if i.count > 0 {
		c.add(ck, "", bad, "%s", i.String())
	} else {
		c.add(ck, "", report.StatusPass, "%s", pass)
	}
}

// Run checks the zone.
func Run(cfg Config) *report.Report {
	start := time.Now()
	if cfg.Now.IsZero() {
		cfg.Now = start
	}
	c := &run{cfg: cfg, zone: dnsmsg.LowerName(cfg.Zone), at: map[string]map[uint16]*dnssec.RRset{}, cuts: map[string]bool{}, also: map[rrset][]rrcheck.Problem{}}
	c.r = &report.Report{Server: cfg.Source, Names: []string{dnsmsg.Dotted(c.zone)}, StartedAt: start, Mode: "zone", ToolVersion: version.Version,
		Labels: report.Labels{Title: "DNS ZONE REPORT", Refs: "RFC 1035 · 1912 · 2181 · 4035 · 5155 · 8976", Pass: "ZONE OK", Core: "ZONE LOADS, WITH FAULTS", Fail: "ZONE FAULTY"}}
	if c.load() {
		c.top()
		c.data()
		c.records()
		c.dnssec()
		c.zonemd()
		if cfg.Live != nil {
			c.live()
		}
	}
	c.r.Arrange(groupZone, groupData, groupRecord, groupDNSSEC, groupLive)
	c.r.Duration = time.Since(start)
	c.r.Compute()
	return c.r
}

// class is that of the SOA of the zone, or IN without one.
func (c *run) class() uint16 {
	for _, r := range c.cfg.Records {
		if r.Type == dnsmsg.TypeSOA && dnsmsg.EqualName(r.Name, c.zone) {
			return r.Class
		}
	}
	return dnsmsg.ClassIN
}

// load indexes the records.
func (c *run) load() bool {
	var bad, outside, dup, ttl issues
	for _, e := range c.cfg.Errors {
		bad.add("%s", e)
	}
	seen := map[string]bool{}
	class := c.class()
	for _, r := range c.cfg.Records {
		rr := r.RR
		rr.Name = dnsmsg.LowerName(rr.Name)
		if !dnsmsg.SubdomainOf(rr.Name, c.zone) {
			outside.add("%s:%d: %s", r.File, r.Line, rr.Name)
			continue
		}
		if rr.Class != class {
			bad.add("%s:%d: %s: class %s in a zone of class %s", r.File, r.Line, rr.Name, dnsmsg.ClassName(rr.Class), dnsmsg.ClassName(class))
			continue
		}
		// Empty RDATA, only valid in updates, may come in a transfer.
		err := dnsmsg.CheckRDATA(rr.Type, rr.Data)
		var canon []byte
		if err == nil {
			canon, err = dnsmsg.CanonicalRDATA(rr.Type, rr.Data)
		}
		if err != nil {
			bad.add("%s:%d: %s: %v", r.File, r.Line, rr.Name, err)
			continue
		}
		k := rr.Name + "\x00" + string(binary.BigEndian.AppendUint16(nil, rr.Type)) + string(canon)
		if seen[k] {
			dup.add("%s:%d: %s %s", r.File, r.Line, rr.Name, dnsmsg.TypeName(rr.Type))
			continue
		}
		seen[k] = true
		c.rrs = append(c.rrs, rr)
	}
	var err error
	if c.sets, err = dnssec.Group(c.rrs); err != nil {
		bad.add("%v", err)
	}
	ttls := map[string]uint32{}
	for _, rr := range c.rrs {
		if rr.Type == dnsmsg.TypeRRSIG {
			continue // the TTL of each signature is that of what it signs
		}
		k := rr.Name + " " + dnsmsg.TypeName(rr.Type)
		if t, ok := ttls[k]; ok && t != rr.TTL {
			ttl.add("%s: %d and %d", k, t, rr.TTL)
		}
		ttls[k] = rr.TTL
	}
	if bad.count == 0 && len(c.rrs) == 0 {
		bad.add("there are no records")
	}
	c.settle(chkSyntax, report.StatusFail, bad, fmt.Sprintf("%d records", len(c.rrs)))
	if len(c.rrs) == 0 {
		return false
	}
	c.settle(chkOutside, report.StatusWarn, outside, "")
	c.settle(chkDup, report.StatusWarn, dup, "")
	c.settle(chkTTLSame, report.StatusWarn, ttl, "")
	for _, s := range c.sets {
		if c.at[s.Name] == nil {
			c.at[s.Name] = map[uint16]*dnssec.RRset{}
			c.names = append(c.names, s.Name)
		}
		c.at[s.Name][s.Type] = s
		if s.Type == dnsmsg.TypeNS && s.Name != c.zone && len(s.Data) > 0 {
			c.cuts[s.Name] = true
		}
	}
	sort.Slice(c.names, func(i, j int) bool { return dnssec.Compare(c.names[i], c.names[j]) < 0 })
	return true
}

// get returns the data of a set, nil when there is none.
func (c *run) get(name string, typ uint16) [][]byte {
	if s := c.at[name][typ]; s != nil {
		return s.Data
	}
	return nil
}

func (c *run) hidden(name string) bool { return dnssec.Occluded(name, c.zone, c.cuts) }

func targetOf(typ uint16, data []byte) string {
	off := map[uint16]int{dnsmsg.TypeNS: 0, dnsmsg.TypeCNAME: 0, dnsmsg.TypeDNAME: 0, dnsmsg.TypeMX: 2, dnsmsg.TypeSRV: 6}[typ]
	if len(data) <= off {
		return "."
	}
	name, _, err := dnsmsg.DecodeName(data, off)
	if err != nil {
		return "."
	}
	return dnsmsg.LowerName(name)
}

func (c *run) top() {
	soas := c.get(c.zone, dnsmsg.TypeSOA)
	var elsewhere issues
	for _, n := range c.names {
		if n != c.zone && len(c.get(n, dnsmsg.TypeSOA)) > 0 {
			elsewhere.add("%s", n)
		}
	}
	switch {
	case len(soas) != 1:
		c.add(chkSOA, "", report.StatusFail, "%d SOA records at the top", len(soas))
	case elsewhere.count > 0:
		c.add(chkSOA, "", report.StatusFail, "there is an SOA below the top: %s", elsewhere.String())
	default:
		if soa, err := parseSOA(soas[0]); err == nil {
			c.soa = &soa
			c.add(chkSOA, "", report.StatusPass, "serial %d", soa.Serial)
			c.timers()
		} else {
			c.add(chkSOA, "", report.StatusFail, "%v", err)
		}
	}
	ns := c.get(c.zone, dnsmsg.TypeNS)
	if len(ns) == 0 {
		c.add(chkNS, "", report.StatusFail, "none")
		return
	}
	c.add(chkNS, "", report.StatusPass, "%d", len(ns))
	if len(ns) < 2 {
		c.add(chkNSCount, "", report.StatusWarn, "only one")
	} else {
		c.add(chkNSCount, "", report.StatusPass, "%d", len(ns))
	}
}

// parseSOA reads SOA RDATA that is not compressed.
func parseSOA(data []byte) (dnsmsg.SOA, error) {
	mname, n, err := dnsmsg.DecodeName(data, 0)
	if err != nil {
		return dnsmsg.SOA{}, err
	}
	rname, n, err := dnsmsg.DecodeName(data, n)
	if err != nil {
		return dnsmsg.SOA{}, err
	}
	if len(data) < n+20 {
		return dnsmsg.SOA{}, dnsmsg.ErrTruncated
	}
	at := func(i int) uint32 { return binary.BigEndian.Uint32(data[n+4*i:]) }
	return dnsmsg.SOA{MName: mname, RName: rname, Serial: at(0), Refresh: at(1), Retry: at(2), Expire: at(3), Minimum: at(4)}, nil
}

func (c *run) timers() {
	var bad issues
	s := c.soa
	if s.Refresh < 1200 || s.Refresh > 2*86400 {
		bad.add("refresh %d s", s.Refresh)
	}
	if s.Retry >= s.Refresh || s.Retry < 180 {
		bad.add("retry %d s with refresh %d s", s.Retry, s.Refresh)
	}
	if uint64(s.Expire) < uint64(s.Refresh)+uint64(s.Retry) || s.Expire < 604800 {
		bad.add("expire %d s", s.Expire)
	}
	if s.Minimum > 86400 {
		bad.add("negative answers kept for %d s (RFC 2308 section 5)", s.Minimum)
	}
	c.settle(chkTimers, report.StatusWarn, bad, "")
}

// address tells whether a name inside the zone leads to an address. known is
// false when the zone cannot tell, as for names below a delegation.
func (c *run) address(name string) (problem string, known bool) {
	if !dnsmsg.SubdomainOf(name, c.zone) {
		return "", false
	}
	if c.hidden(name) || c.cuts[name] {
		return "", false
	}
	look := func(n string) string {
		switch {
		case len(c.get(n, dnsmsg.TypeA))+len(c.get(n, dnsmsg.TypeAAAA)) > 0:
			return ""
		case len(c.get(n, dnsmsg.TypeCNAME)) > 0:
			return "is an alias"
		}
		return "has no address"
	}
	if p := look(name); p != "has no address" || c.exists(name) {
		return p, true
	}
	labels := dnsmsg.Labels(name)
	for i := 1; i < len(labels); i++ {
		parent := strings.Join(labels[i:], ".")
		if !dnsmsg.SubdomainOf(parent, c.zone) {
			break
		}
		if len(c.get(parent, dnsmsg.TypeDNAME)) > 0 {
			return "is below a DNAME", true
		}
		if c.at["*."+parent] != nil {
			return look("*." + parent), true
		}
		if c.exists(parent) {
			break // the closest encloser: wildcards above it do not apply (RFC 4592 section 3.3.1)
		}
	}
	return "does not exist", true
}

// exists reports whether name has records or is an empty non-terminal. In
// canonical order, what is below a name comes right after it.
func (c *run) exists(name string) bool {
	i := sort.Search(len(c.names), func(i int) bool { return dnssec.Compare(c.names[i], name) >= 0 })
	return i < len(c.names) && dnsmsg.SubdomainOf(c.names[i], name)
}

func hostname(name string) bool {
	labels := dnsmsg.Labels(name)
	if len(labels) > 0 && labels[0] == "*" {
		labels = labels[1:]
	}
	for _, l := range labels {
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (c *run) data() {
	var alias, nsTarget, glue, targets, occluded, ttl, hosts, wild, mail issues
	delegations := 0
	for _, n := range c.names {
		sets := c.at[n]
		if c.hidden(n) {
			for typ, s := range sets {
				if len(s.Data) > 0 && typ != dnsmsg.TypeA && typ != dnsmsg.TypeAAAA {
					occluded.add("%s", s)
				}
			}
			continue
		}
		labels := dnsmsg.Labels(n)
		for i := 1; i < len(labels); i++ {
			parent := strings.Join(labels[i:], ".")
			if len(c.get(parent, dnsmsg.TypeDNAME)) > 0 && sets[dnsmsg.TypeNSEC3] == nil {
				occluded.add("%s is below the DNAME of %s", n, parent)
			}
		}
		if cn := c.get(n, dnsmsg.TypeCNAME); len(cn) > 0 {
			if len(cn) > 1 {
				alias.add("%s has %d CNAME records", n, len(cn))
				c.blame(chkAlias, report.StatusFail, n, dnsmsg.TypeCNAME, 0, "the name has %d CNAME records", len(cn))
			}
			for typ, s := range sets {
				if len(s.Data) > 0 && typ != dnsmsg.TypeCNAME && typ != dnsmsg.TypeNSEC {
					alias.add("%s has CNAME and %s", n, dnsmsg.TypeName(typ))
					c.blame(chkAlias, report.StatusFail, n, dnsmsg.TypeCNAME, 0, "the name also has %s", dnsmsg.TypeName(typ))
					c.blame(chkAlias, report.StatusFail, n, typ, 0, "the name also has CNAME")
				}
			}
		}
		if len(c.get(n, dnsmsg.TypeDNAME)) > 1 {
			alias.add("%s has more than one DNAME", n)
			c.blame(chkAlias, report.StatusFail, n, dnsmsg.TypeDNAME, 0, "the name has more than one DNAME")
		}
		if strings.HasPrefix(n, "*.") {
			if len(c.get(n, dnsmsg.TypeNS)) > 0 || len(c.get(n, dnsmsg.TypeDNAME)) > 0 {
				wild.add("%s has NS or DNAME, whose meaning is not defined", n)
			}
		} else if i := strings.Index(n, ".*."); i >= 0 {
			wild.add("%s: the * in the middle is not a wildcard", n)
		}
		if c.cuts[n] {
			delegations++
			for typ, s := range sets {
				if len(s.Data) > 0 && typ != dnsmsg.TypeNS && typ != dnsmsg.TypeDS && typ != dnsmsg.TypeNSEC && typ != dnsmsg.TypeA && typ != dnsmsg.TypeAAAA {
					occluded.add("%s, at a delegation", s)
					c.blame(chkOccluded, report.StatusWarn, n, typ, 0, "it is at a delegation, and is not seen")
				}
			}
		}
		for _, typ := range []uint16{dnsmsg.TypeNS, dnsmsg.TypeMX, dnsmsg.TypeSRV} {
			for i, d := range c.get(n, typ) {
				t := targetOf(typ, d)
				if t == "." && typ != dnsmsg.TypeNS {
					continue // no mail (RFC 7505), no service (RFC 2782)
				}
				if !hostname(t) && !(typ == dnsmsg.TypeNS && c.zone == ".") {
					hosts.add("%s %s %s", n, dnsmsg.TypeName(typ), t)
					c.blame(chkHosts, report.StatusWarn, n, typ, i+1, "%s is not a valid host name", t)
				}
				if typ == dnsmsg.TypeNS && c.cuts[n] && dnsmsg.SubdomainOf(t, n) {
					if len(c.get(t, dnsmsg.TypeA))+len(c.get(t, dnsmsg.TypeAAAA)) == 0 {
						glue.add("%s: %s has no address here", n, t)
						c.blame(chkGlue, report.StatusFail, n, typ, i+1, "%s has no address here", t)
					}
					continue
				}
				problem, known := c.address(t)
				switch {
				case !known || problem == "":
				case typ == dnsmsg.TypeNS:
					nsTarget.add("%s NS: %s %s", n, t, problem)
					c.blame(chkNSTarget, report.StatusFail, n, typ, i+1, "%s %s", t, problem)
				default:
					targets.add("%s %s: %s %s", n, dnsmsg.TypeName(typ), t, problem)
					c.blame(chkTargets, report.StatusWarn, n, typ, i+1, "%s %s", t, problem)
				}
			}
		}
		if (len(c.get(n, dnsmsg.TypeA)) > 0 || len(c.get(n, dnsmsg.TypeAAAA)) > 0 || len(c.get(n, dnsmsg.TypeMX)) > 0) && !hostname(n) {
			hosts.add("%s", n)
			for _, typ := range []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA, dnsmsg.TypeMX} {
				c.blame(chkHosts, report.StatusWarn, n, typ, 0, "the name is not of a valid host")
			}
		}
		for _, s := range sets {
			if len(s.Data) > 0 && s.TTL > 7*86400 {
				ttl.add("%s: %d s", s, s.TTL)
				c.blame(chkTTL, report.StatusWarn, n, s.Type, 0, "the TTL is of %d s", s.TTL)
			} else if len(s.Data) > 0 && s.TTL == 0 && s.Type != dnsmsg.TypeNSEC3PARAM {
				ttl.add("%s: 0, it is never cached", s)
				c.blame(chkTTL, report.StatusWarn, n, s.Type, 0, "the TTL is 0, so it is never cached")
			}
		}
		spf := 0
		for _, d := range c.get(n, dnsmsg.TypeTXT) {
			if text := strings.ToLower(txt(d)); text == "v=spf1" || strings.HasPrefix(text, "v=spf1 ") {
				spf++
			}
		}
		if spf > 1 {
			mail.add("%s has %d SPF records, so none counts", n, spf)
		}
		if len(c.get(n, dnsmsg.TypeSPF)) > 0 && spf == 0 {
			mail.add("%s has SPF only in the SPF type, which is not used anymore", n)
		}
	}
	c.settle(chkAlias, report.StatusFail, alias, "")
	c.settle(chkNSTarget, report.StatusFail, nsTarget, "")
	c.settle(chkGlue, report.StatusFail, glue, fmt.Sprintf("%d delegations", delegations))
	c.otherTargets(&targets)
	c.settle(chkTargets, report.StatusWarn, targets, "")
	c.settle(chkOccluded, report.StatusWarn, occluded, "")
	c.settle(chkTTL, report.StatusWarn, ttl, "")
	c.settle(chkHosts, report.StatusWarn, hosts, "")
	c.settle(chkWildcard, report.StatusWarn, wild, "")
	switch {
	case mail.count > 0:
		c.settle(chkMail, report.StatusWarn, mail, "")
	case len(c.get(c.zone, dnsmsg.TypeMX)) == 0:
		none := chkMail
		none.Ref = report.None("RFC 5321 §5.1")
		c.add(none, "", report.StatusInfo, "%s has no MX record: mail goes to its address, if any", dnsmsg.Dotted(c.zone))
	default:
		c.add(chkMail, "", report.StatusPass, "")
	}
}

func txt(data []byte) string {
	var sb strings.Builder
	for len(data) > 0 && int(data[0]) < len(data) {
		sb.Write(data[1 : 1+data[0]])
		data = data[1+int(data[0]):]
	}
	return sb.String()
}

// Sorted returns the records inside the zone in canonical order, with the SOA
// first and without repetitions.
func Sorted(zone string, records []zonefile.Record) []dnsmsg.RR {
	type entry struct {
		rr    dnsmsg.RR
		canon string
	}
	zone = dnsmsg.LowerName(zone)
	var all []entry
	for _, r := range records {
		rr := r.RR
		rr.Name = dnsmsg.LowerName(rr.Name)
		if data, err := dnsmsg.CanonicalRDATA(rr.Type, rr.Data); err == nil && dnsmsg.SubdomainOf(rr.Name, zone) {
			all = append(all, entry{rr, string(data)})
		}
	}
	first := func(e entry) bool { return e.rr.Type == dnsmsg.TypeSOA && e.rr.Name == zone }
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if first(a) != first(b) {
			return first(a)
		}
		if a.rr.Name != b.rr.Name {
			return dnssec.Compare(a.rr.Name, b.rr.Name) < 0
		}
		return a.rr.Type < b.rr.Type || a.rr.Type == b.rr.Type && a.canon < b.canon
	})
	var out []dnsmsg.RR
	for i, e := range all {
		if i > 0 && e.rr.Name == all[i-1].rr.Name && e.rr.Type == all[i-1].rr.Type && e.canon == all[i-1].canon {
			continue
		}
		out = append(out, e.rr)
	}
	return out
}
