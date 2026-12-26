package diagnose

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/rrcheck"
	"dnstoolkit/internal/zonefile"
)

// Change is a set of records that differs between two versions of a zone.
type Change struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Kind    string   `json:"change"` // added, removed, changed or ttl
	Before  []string `json:"before,omitempty"`
	After   []string `json:"after,omitempty"`
	OldTTL  uint32   `json:"old_ttl,omitempty"`
	NewTTL  uint32   `json:"new_ttl,omitempty"`
	OldEnds string   `json:"old_answers_end_in,omitempty"`
}

type set struct {
	ttl  uint32
	data map[string]string // canonical form to text
}

func readZone(zone, text string) (map[[2]string]*set, []string) {
	recs, errs := zonefile.Parse(strings.NewReader(text), "zone", zone, false)
	problems := []string{}
	for _, e := range errs {
		problems = append(problems, e.Error())
	}
	out := map[[2]string]*set{}
	for _, r := range recs {
		k := [2]string{lookup.Host(dnsmsg.LowerName(r.Name)), dnsmsg.TypeName(r.Type)}
		if out[k] == nil {
			out[k] = &set{r.TTL, map[string]string{}}
		}
		canon, err := dnsmsg.CanonicalRDATA(r.Type, r.Data)
		if err != nil {
			canon = r.Data
		}
		out[k].data[string(canon)] = dnsmsg.RDATAText(r.Type, r.Data)
		out[k].ttl = min(out[k].ttl, r.TTL)
	}
	return out, problems
}

func (s *set) texts() []string {
	if s == nil {
		return nil
	}
	out := []string{}
	for _, t := range s.data {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// records are the data, in canonical form and order.
func (s *set) records() [][]byte {
	out := [][]byte{}
	for d := range s.data {
		out = append(out, []byte(d))
	}
	slices.SortFunc(out, bytes.Compare)
	return out
}

// Review compares two versions of a zone and points at what may go wrong when the
// second one replaces the first.
func Review(zone, before, after string) (*report.Report, []Change, error) {
	zone = lookup.Host(dnsmsg.LowerName(zone))
	b := begin("change-review", "Change", zone)
	old, bad1 := readZone(zone, before)
	now, bad2 := readZone(zone, after)
	if len(old) == 0 || len(now) == 0 {
		return nil, nil, ErrNoZone
	}
	if len(bad1) > 0 {
		b.add("change.syntax", "Records can be read", zone, warn, false, report.None("RFC 1035 §5"), "the current zone: %s", list(bad1, 3))
	}
	if len(bad2) > 0 {
		b.add("change.syntax", "Records can be read", zone, fail, true, report.None("RFC 1035 §5"), "the new zone: %s", list(bad2, 5))
	}
	changes := []Change{}
	keys := map[[2]string]bool{}
	for k := range old {
		keys[k] = true
	}
	for k := range now {
		keys[k] = true
	}
	names := map[string]bool{}
	for k := range now {
		names[k[0]] = true
	}
	for k := range keys {
		o, n := old[k], now[k]
		if k[1] == "SOA" || k[1] == "RRSIG" || k[1] == "NSEC" || k[1] == "NSEC3" {
			continue
		}
		c := Change{Name: k[0], Type: k[1], Before: o.texts(), After: n.texts()}
		switch {
		case o == nil:
			c.Kind, c.NewTTL = "added", n.ttl
		case n == nil:
			c.Kind, c.OldTTL = "removed", o.ttl
		case !equal(c.Before, c.After):
			c.Kind, c.OldTTL, c.NewTTL = "changed", o.ttl, n.ttl
		case o.ttl != n.ttl:
			c.Kind, c.OldTTL, c.NewTTL, c.Before, c.After = "ttl", o.ttl, n.ttl, nil, nil
		default:
			continue
		}
		if o != nil {
			c.OldEnds = lookup.Age(o.ttl)
		}
		changes = append(changes, c)
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Name != changes[j].Name {
			return changes[i].Name < changes[j].Name
		}
		return changes[i].Type < changes[j].Type
	})
	b.serial(zone, old, now, len(changes) > 0)
	found := []rrcheck.Found{}
	for _, c := range changes {
		b.risk(zone, c, names, now)
		if typ, ok := dnsmsg.TypeByName(c.Type); ok && (c.Kind == "added" || c.Kind == "changed") && rrcheck.Judged(typ) {
			found = append(found, rrcheck.Judge(c.Name, typ, now[[2]string{c.Name, c.Type}].records()))
		}
	}
	b.contents(found)
	if len(changes) == 0 {
		b.add("change.none", "Something changes", zone, info, false, report.None("RFC 1034 §4.3.5"), "the two versions have the same records")
	}
	return b.end(), changes, nil
}

func (b *builder) serial(zone string, old, now map[[2]string]*set, changed bool) {
	read := func(m map[[2]string]*set) (uint32, bool) {
		s := m[[2]string{zone, "SOA"}]
		if s == nil {
			return 0, false
		}
		for canon := range s.data {
			if len(canon) >= 20 {
				return binary.BigEndian.Uint32([]byte(canon)[len(canon)-20:]), true
			}
		}
		return 0, false
	}
	a, ok1 := read(old)
	z, ok2 := read(now)
	ref := report.None("RFC 1982 §3.2, RFC 1034 §4.3.5")
	const title = "The serial grows"
	switch {
	case !ok2:
		b.add("change.serial", title, zone, fail, true, ref, "the new zone has no SOA")
	case !ok1:
	case a == z && changed:
		b.add("change.serial", title, zone, fail, true, ref, "the serial is still %d: the secondaries will not copy the new zone", a)
	case a != z && int32(z-a) < 0:
		b.add("change.serial", title, zone, fail, true, ref, "from %d to %d is going back: the secondaries will not copy the new zone", a, z)
	default:
		b.add("change.serial", title, zone, pass, false, ref, "from %d to %d", a, z)
	}
}

func (b *builder) risk(zone string, c Change, names map[string]bool, now map[[2]string]*set) {
	none := func(rfc string) report.Ref { return report.None(rfc) }
	add := func(id, title string, st report.Status, ref report.Ref, format string, a ...any) {
		b.add(id, title, c.Name, st, false, ref, format, a...)
	}
	gone := c.Kind == "removed" || c.Kind == "changed"
	const old = "Old answers were allowed for"
	if gone && c.OldTTL > 3600 {
		add("change.ttl", old, warn, none("RFC 1034 §5.3.3"), "%s: resolvers may keep the old answer for %s after the change. Lower the TTL first, wait that long, and then change", c.Type, lookup.Age(c.OldTTL))
	}
	apex := c.Name == zone
	switch {
	case c.Type == "NS" && apex && gone:
		add("change.ns", "Nameservers", warn, none("RFC 1034 §4.2.2"), "the nameservers change: change them at the registrar too, and keep the old servers answering for at least %s and for the TTL of the parent", lookup.Age(c.OldTTL))
	case c.Type == "DNSKEY" && gone:
		add("change.dnssec", "DNSSEC", warn, none("RFC 6781 §4.1"), "keys are removed: only safe if the DS of the parent, and the signatures in caches, do not need them any more")
	case c.Type == "DNSKEY" && c.Kind == "added":
		add("change.dnssec", "DNSSEC", info, none("RFC 6781 §4.3"), "the zone starts to have keys: publish the DS at the parent only after every server has the signed zone")
	case c.Type == "DS" && gone:
		add("change.dnssec", "DNSSEC", warn, none("RFC 6781 §4.1"), "the DS of a delegated zone changes: the new one must match a key that the zone already publishes")
	case c.Type == "MX" && c.Kind == "removed":
		add("change.mail", "Mail", fail, none("RFC 5321 §5.1"), "the MX records go away: mail will go to the address of the name itself, or be lost")
	case c.Type == "MX" && gone:
		add("change.mail", "Mail", warn, none("RFC 5321 §5.1"), "the mail servers change: the old ones must accept mail for another %s", lookup.Age(c.OldTTL))
	case c.Type == "TXT" && gone:
		for _, was := range c.Before {
			lost := true
			for _, is := range c.After {
				lost = lost && is != was
			}
			low := strings.ToLower(was)
			if lost && (strings.Contains(low, "v=spf1") || strings.Contains(low, "v=dmarc1") || strings.Contains(low, "v=dkim1")) {
				add("change.mail", "Mail", warn, none("RFC 7208, RFC 6376, RFC 9989"), "%s: a record that authenticates mail changes: %.120s", c.Kind, was)
			}
		}
	case c.Type == "CAA" && gone:
		add("change.caa", "Certificates", info, report.Must("RFC 8659 §3"), "who may issue certificates changes: the next renewal may be refused")
	}
	if c.Type == "CNAME" && c.Kind != "removed" {
		for k := range now {
			if k[0] == c.Name && k[1] != "CNAME" && k[1] != "RRSIG" && k[1] != "NSEC" {
				b.add("change.cname", "No record beside a CNAME", c.Name, fail, true, report.None("RFC 2181 §10.1"), "the name has a CNAME and also %s", k[1])
				break
			}
		}
		for _, t := range c.After {
			t = lookup.Host(dnsmsg.LowerName(t))
			if dnsmsg.SubdomainOf(t, zone) && !names[t] && !names["*."+zone] {
				add("change.target", "Targets exist", fail, none("RFC 1912 §2.4"), "alias to %s, which is not in the new zone", t)
			}
		}
	}
	if c.Kind == "removed" && (c.Type == "A" || c.Type == "AAAA") && !names[c.Name] {
		for k, s := range now {
			for _, t := range s.texts() {
				f := strings.Fields(t)
				if len(f) > 0 && (k[1] == "CNAME" || k[1] == "MX" || k[1] == "NS" || k[1] == "SRV") && lookup.Host(dnsmsg.LowerName(f[len(f)-1])) == c.Name {
					b.add("change.target", "Targets exist", c.Name, fail, true, none("RFC 1912 §2.4"), "the name goes away, but %s %s still points to it", k[0], k[1])
				}
			}
		}
	}
	if c.Kind == "added" && strings.HasPrefix(c.Name, "*.") {
		add("change.wildcard", "Wildcard", info, none("RFC 4592"), "names that do not exist start to resolve")
	}
}

func (c Change) String() string { return fmt.Sprintf("%s %s %s", c.Kind, c.Name, c.Type) }
