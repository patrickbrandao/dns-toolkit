package zonecheck

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/rrcheck"
)

// The types that dnsmsg does not name.
const (
	typeAFSDB = 18
	typeRT    = 21
	typeRP    = 17
	typeKX    = 36
	typeCSYNC = 62
	typeL32   = 105
	typeL64   = 106
	typeLP    = 107
)

// obsolete are the types that nobody asks for any more, with what took their place.
var obsolete = map[uint16]string{
	3: "use MX", 4: "use MX", 7: "experimental", 8: "experimental", 9: "experimental", 14: "experimental", 10: "experimental", 11: "RFC 1123 §2.2 says not to use it",
	19: "of X.25 networks", 20: "of ISDN lines", 21: "use MX or routes", 22: "of OSI networks", 23: "of OSI networks", 24: "use RRSIG", 30: "use NSEC",
	34: "of ATM networks", 38: "use AAAA", 99: "use TXT", 32769: "the registry closed",
}

// notInZones are the types that only exist in questions and messages.
func notInZones(typ uint16) bool {
	return typ == 0 || typ == dnsmsg.TypeOPT || typ >= 128 && typ <= 255
}

// records judges what the records say, one type at a time, and the names in them.
func (c *run) records() {
	var found []rrcheck.Found
	var aliases, dots, place, types issues
	broken := false // among the aliases
	placeRef, meta := chkPlace.Ref, false
	signed := len(c.get(c.zone, dnsmsg.TypeDNSKEY)) > 0
	formatOnly, opaque := map[string]bool{}, map[string]bool{}
	for _, rr := range c.rrs { // these two never become sets
		if rr.Type == dnsmsg.TypeOPT || rr.Type == dnsmsg.TypeTSIG {
			meta = true
			types.add("%s %s: it only exists in messages", rr.Name, dnsmsg.TypeName(rr.Type))
		}
	}
	for _, n := range c.names {
		if c.hidden(n) {
			continue // data.occluded says it
		}
		if c.doubled(n) {
			dots.add("%s", n)
			for typ := range c.at[n] {
				c.blame(chkFinalDot, report.StatusWarn, n, typ, 0, "its name has the zone twice")
			}
		}
		var list []uint16
		for typ, s := range c.at[n] {
			if len(s.Data) > 0 {
				list = append(list, typ)
			}
		}
		slices.Sort(list)
		for _, typ := range list {
			data := c.at[n][typ].Data
			name := dnsmsg.TypeName(typ)
			for i, d := range data {
				if t := targetIn(typ, d); t != "" && c.doubled(t) {
					dots.add("%s %s %s", n, name, t)
					c.blame(chkFinalDot, report.StatusWarn, n, typ, i+1, "%s has the zone twice", t)
				}
			}
			why, old := obsolete[typ]
			switch {
			case notInZones(typ) && !old:
				meta = true
				types.add("%s %s: it only exists in messages", n, name)
			case old:
				types.add("%s %s: %s", n, name, why)
				c.blame(chkTypes, report.StatusWarn, n, typ, 0, "the type is obsolete: %s", why)
			}
			if why, ref := c.misplaced(n, typ, signed); why != "" {
				if place.count == 0 {
					placeRef = ref
				}
				place.add("%s %s: %s", n, name, why)
				c.blame(chkPlace.citing(ref), report.StatusFail, n, typ, 0, "%s", why)
			}
			if typ == dnsmsg.TypeCNAME && len(data) == 1 {
				if why, bad := c.follow(n); why != "" {
					aliases.add("%s %s", n, why)
					st := report.StatusWarn
					if bad {
						st = report.StatusFail
					}
					c.blame(chkAliases, st, n, typ, 0, "%s", why)
					broken = broken || bad
				}
			}
			switch {
			case typ == dnsmsg.TypeNSEC3PARAM && signed: // dnssec.nsec3 says it
			case rrcheck.Judged(typ):
				f := rrcheck.Judge(n, typ, data)
				f.Problems = append(f.Problems, c.context(n, typ, data, signed)...)
				f.Elsewhere = c.also[rrset{n, typ}]
				slices.SortStableFunc(f.Elsewhere, func(a, b rrcheck.Problem) int { return strings.Compare(a.Text, b.Text) })
				found = append(found, f)
			case typ == dnsmsg.TypeDNSKEY, typ == dnsmsg.TypeRRSIG, typ == dnsmsg.TypeNSEC, typ == dnsmsg.TypeNSEC3: // see dnssec.go
			case dnsmsg.HasLayout(typ):
				formatOnly[name] = true
			default:
				opaque[name] = true
			}
		}
	}
	st := report.StatusWarn
	if broken {
		st = report.StatusFail
	}
	c.settle(chkAliases, st, aliases, "")
	c.settle(chkFinalDot, report.StatusWarn, dots, "")
	c.settle(chkPlace.citing(placeRef), report.StatusFail, place, "")
	st = report.StatusWarn
	if meta {
		st = report.StatusFail
	}
	c.settle(chkTypes, st, types, unjudged(formatOnly, opaque))
	c.r.RecordScores = rrcheck.Total(found)
	for _, r := range rrcheck.Results(found, true) {
		c.r.Add(r)
	}
}

// unjudged says of which types the content was not checked.
func unjudged(formatOnly, opaque map[string]bool) string {
	names := func(m map[string]bool) string {
		var out []string
		for n := range m {
			out = append(out, n)
		}
		sort.Strings(out)
		return strings.Join(out, ", ")
	}
	var out []string
	if len(formatOnly) > 0 {
		out = append(out, "only the format was checked of "+names(formatOnly))
	}
	if len(opaque) > 0 {
		out = append(out, "not even the format is known here of "+names(opaque))
	}
	return strings.Join(out, "; ")
}

// doubled reports whether a name has the zone written twice at its end, which is what a
// final dot left out gives. In a zone with a single label it proves nothing.
func (c *run) doubled(name string) bool {
	return len(dnsmsg.Labels(c.zone)) > 1 && dnsmsg.SubdomainOf(name, c.zone+"."+c.zone)
}

// targetIn is the name that a record points to, or "" when it has none.
func targetIn(typ uint16, data []byte) string {
	switch typ {
	case dnsmsg.TypeNS, dnsmsg.TypeCNAME, dnsmsg.TypeDNAME, dnsmsg.TypeMX, dnsmsg.TypeSRV:
		return targetOf(typ, data)
	case dnsmsg.TypePTR:
		return nameAt(data, 0)
	case typeAFSDB, typeKX, typeRT, dnsmsg.TypeSVCB, dnsmsg.TypeHTTPS:
		return nameAt(data, 2)
	}
	return ""
}

func nameAt(data []byte, off int) string {
	name, _, err := dnsmsg.DecodeName(data, off)
	if err != nil {
		return "."
	}
	return dnsmsg.LowerName(name)
}

// misplaced says why a record does nothing where it is.
func (c *run) misplaced(name string, typ uint16, signed bool) (why string, ref report.Ref) {
	top := name == c.zone
	switch typ {
	case dnsmsg.TypeCDS, dnsmsg.TypeCDNSKEY:
		if !top && !strings.HasPrefix(name, "_dsboot.") { // RFC 9615
			return "it only counts at the top of the zone", report.Must("RFC 7344 §4.1")
		}
	case typeCSYNC:
		if !top {
			return "it only counts at the top of the zone", report.Must("RFC 7477 §2")
		}
	case dnsmsg.TypeZONEMD:
		if !top {
			return "it only counts at the top of the zone", report.Must("RFC 8976 §2.1")
		}
	case dnsmsg.TypeNSEC3PARAM:
		if !top {
			return "it only counts at the top of the zone", report.None("RFC 5155 §4")
		}
	case dnsmsg.TypeDNSKEY:
		if !top && !signed { // when it is signed, dnssec.keys says it
			return "it is not the top of the zone", report.Must("RFC 4034 §2.1.1")
		}
	case dnsmsg.TypeDS:
		if !c.cuts[name] && !signed { // when it is signed, dnssec.stray says it
			return "there is no delegation there", report.Must("RFC 4035 §2.4")
		}
	}
	return
}

// follow goes from alias to alias inside the zone. broken is for a loop, and not for an
// alias to a name without records, which may be on purpose.
func (c *run) follow(name string) (problem string, broken bool) {
	path := []string{name}
	for {
		t := nameAt(c.get(path[len(path)-1], dnsmsg.TypeCNAME)[0], 0)
		if len(path) == 1 && t == name {
			return "", false // record.cname says it
		}
		if slices.Contains(path, t) {
			return "never ends: " + strings.Join(append(path, t), " > "), true
		}
		path = append(path, t)
		if len(c.get(t, dnsmsg.TypeCNAME)) > 0 && !c.hidden(t) {
			continue
		}
		if why, known := c.address(t); known && why == "does not exist" {
			return fmt.Sprintf("leads to %s, which does not exist", t), false
		}
		return "", false
	}
}

// otherTargets looks at the types that data does not look at.
func (c *run) otherTargets(bad *issues) {
	for _, n := range c.names {
		if c.hidden(n) {
			continue
		}
		for _, typ := range []uint16{typeAFSDB, typeRT, typeKX, dnsmsg.TypeSVCB, dnsmsg.TypeHTTPS} {
			for i, d := range c.get(n, typ) {
				t := targetIn(typ, d)
				if t == "." || t == n {
					continue
				}
				problem, known := c.address(t)
				if !known || problem == "" {
					continue
				}
				if typ == dnsmsg.TypeSVCB || typ == dnsmsg.TypeHTTPS {
					// These may lead to an alias, or to a name that has the same type.
					if problem == "is an alias" || len(c.get(t, typ)) > 0 {
						continue
					}
				}
				bad.add("%s %s: %s %s", n, dnsmsg.TypeName(typ), t, problem)
				c.blame(chkTargets, report.StatusWarn, n, typ, i+1, "%s %s", t, problem)
			}
		}
		for _, d := range c.get(n, typeLP) {
			t := nameAt(d, 2)
			if _, known := c.address(t); known && len(c.get(t, typeL32))+len(c.get(t, typeL64)) == 0 {
				bad.add("%s LP: %s has no L32 and no L64", n, t)
			}
		}
		for _, d := range c.get(n, typeRP) {
			_, off, err := dnsmsg.DecodeName(d, 0)
			if err != nil {
				continue
			}
			if t := nameAt(d, off); t != "." && dnsmsg.SubdomainOf(t, c.zone) && !c.hidden(t) && !c.cuts[t] && len(c.get(t, dnsmsg.TypeTXT)) == 0 {
				bad.add("%s RP: %s has no TXT", n, t)
			}
		}
	}
}

// context judges a set against the rest of the zone.
func (c *run) context(name string, typ uint16, data [][]byte, signed bool) []rrcheck.Problem {
	var out []rrcheck.Problem
	add := func(st report.Status, ref report.Ref, format string, a ...any) {
		out = append(out, rrcheck.Problem{Status: st, Ref: ref, Text: fmt.Sprintf(format, a...)})
	}
	switch typ {
	case dnsmsg.TypeSVCB, dnsmsg.TypeHTTPS:
		for i, d := range data {
			c.hints(name, d, func(st report.Status, ref report.Ref, format string, a ...any) {
				add(st, ref, format, a...)
				out[len(out)-1].Record = i + 1
			})
		}
	case dnsmsg.TypeCDS, dnsmsg.TypeCDNSKEY:
		if name != c.zone {
			break
		}
		if !signed {
			add(report.StatusWarn, report.Must("RFC 7344 §4.1"), "the zone has no DNSKEY, and it must be signed")
		}
		if bad := c.unpublished(typ, data); bad > 0 {
			add(report.StatusFail, report.Must("RFC 7344 §4.1"), "%d of %d are of no key of the zone", bad, len(data))
			out[len(out)-1].Refused = true
		}
	case dnsmsg.TypeTLSA:
		if !signed {
			add(report.StatusInfo, report.Must("RFC 6698 §4.1"), "it only counts in a signed zone, and these data are not")
		}
	}
	return out
}

// hints compares the addresses in an SVCB or HTTPS record with those of its target.
func (c *run) hints(name string, d []byte, add func(report.Status, report.Ref, string, ...any)) {
	_, end, err := dnsmsg.DecodeName(d, 2)
	if err != nil || d[0] == 0 && d[1] == 0 {
		return
	}
	t := nameAt(d, 2)
	if t == "." {
		t = name
	}
	params, _ := dnsmsg.SvcParams(d[end:])
	for _, p := range params {
		typ, size := dnsmsg.TypeA, 4
		if p.Key == 6 {
			typ, size = dnsmsg.TypeAAAA, 16
		} else if p.Key != 4 {
			continue
		}
		have := c.get(t, typ)
		if len(have) == 0 {
			continue // the zone does not have it, or uses hints alone
		}
		for v := p.Value; len(v) >= size; v = v[size:] {
			if !slices.ContainsFunc(have, func(h []byte) bool { return string(h) == string(v[:size]) }) {
				a, _ := netip.AddrFromSlice(v[:size])
				add(report.StatusWarn, report.None("RFC 9460 §7.3"), "%s has the address %s, which %s does not have", p, a, dnsmsg.Dotted(t))
			}
		}
	}
}

// unpublished counts the CDS or CDNSKEY that are of no key of the zone.
func (c *run) unpublished(typ uint16, data [][]byte) (bad int) {
	keys := c.get(c.zone, dnsmsg.TypeDNSKEY)
	for _, d := range data {
		if len(d) < 4 || typ == dnsmsg.TypeCDS && d[2] == 0 || typ == dnsmsg.TypeCDNSKEY && d[3] == 0 {
			continue
		}
		ok := slices.ContainsFunc(keys, func(k []byte) bool {
			if typ == dnsmsg.TypeCDNSKEY {
				return string(k) == string(d)
			}
			match, known := dnsmsg.DSMatches(c.zone, d, k)
			return match || !known
		})
		if !ok {
			bad++
		}
	}
	return bad
}
