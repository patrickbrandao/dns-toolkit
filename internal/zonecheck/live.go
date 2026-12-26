package zonecheck

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
)

// Live compares the zone with what the DNS has.
type Live struct {
	Walker  *iterate.Walker
	MaxTime time.Duration // for all the questions; 0 for no limit

	limit *iterate.Limit
}

// tooLate names the results about what was not asked for lack of time.
const tooLate = "time limit"

// Limits of what is asked, so that a large zone does not become a flood.
const (
	maxLiveSets     = 1000
	maxLiveNames    = 200
	liveConcurrency = 8
)

func (c *run) live() {
	l := *c.cfg.Live
	if l.limit == nil && l.MaxTime > 0 {
		l.limit = iterate.NewLimit(l.MaxTime) // the local checks do not count
	}
	c.limit = l.limit
	walker := *l.Walker
	w := &walker
	w.Exchange = c.limit.Exchanger(w.Exchange)
	cut := &iterate.Cut{Zone: "."}
	var err error
	if c.zone != "." {
		cut, err = w.Find(c.zone)
	}
	if err != nil && !c.late(err) {
		c.add(chkParent, "", report.StatusFail, "%v", err)
		return
	}
	if err != nil {
		for _, ck := range []check{chkParent, chkSerial, chkSame} {
			c.add(ck, tooLate, report.StatusSkip, "%v", iterate.ErrDeadline)
		}
		c.liveChildren(w)
		c.liveTargets(w)
		return
	}
	c.liveParent(w, cut)
	servers, err := w.Servers(cut, 0)
	switch {
	case c.late(err):
		c.add(chkSerial, tooLate, report.StatusSkip, "%v", iterate.ErrDeadline)
		c.add(chkSame, tooLate, report.StatusSkip, "%v", iterate.ErrDeadline)
	case err != nil:
		c.add(chkSerial, "", report.StatusFail, "%v", err)
	default:
		c.liveServers(w, servers)
	}
	c.liveChildren(w)
	c.liveTargets(w)
}

// late reports whether err may only be for lack of time, and so says nothing of the
// zone. The errors of a Walker are text; what fails when the time is over is not judged.
func (c *run) late(err error) bool {
	var none *iterate.NotDelegatedError // an answer
	return err != nil && !errors.As(err, &none) && c.limit.Over()
}

// unasked tells how many were left out for lack of time.
func (c *run) unasked(ck check, n int, what string) {
	if n > 0 {
		c.add(ck, tooLate, report.StatusSkip, "%d %s not asked: %v", n, what, iterate.ErrDeadline)
	}
}

func (c *run) liveParent(w *iterate.Walker, cut *iterate.Cut) {
	if c.zone == "." {
		return
	}
	var bad issues
	var ns []string
	for _, d := range c.get(c.zone, dnsmsg.TypeNS) {
		ns = append(ns, targetOf(dnsmsg.TypeNS, d))
	}
	sort.Strings(ns)
	var compared []string
	if cut.Authoritative {
		c.add(chkParent, "NS", report.StatusSkip, "the parent's servers also serve the zone, so the delegation cannot be seen separately")
	} else {
		compared = append(compared, fmt.Sprintf("%d NS", len(ns)))
		if got := strings.Join(cut.NS, ", "); got != strings.Join(ns, ", ") {
			bad.add("the parent lists %s, the zone %s", got, strings.Join(ns, ", "))
		}
	}
	ds, err := lookupDS(w, cut)
	keys := c.at[c.zone][dnsmsg.TypeDNSKEY]
	match, entry, known := vouched(c.zone, ds, keys)
	ck := chkParent
	if c.late(err) {
		c.add(chkParent, "DS", report.StatusSkip, "%v", iterate.ErrDeadline)
	} else if err == nil && !known {
		c.add(chkParent, "DS", report.StatusSkip, "a digest of the DS is not supported here")
	} else {
		compared = append(compared, fmt.Sprintf("%d DS", len(ds)))
	}
	switch {
	case c.late(err):
	case err != nil:
		bad.add("no DS answer: %v", err)
	case !known:
	case len(ds) > 0 && !match:
		bad.add("the parent has a DS that matches no key of the zone")
	case len(ds) > 0 && !entry:
		ck = chkParent.citing(report.Should("RFC 4035 §2.4"))
		bad.add("no DS of the parent leads to a valid key that signs the key set: resolvers that validate refuse the zone")
	case len(ds) == 0 && keys != nil && len(keys.Data) > 0:
		bad.add("the zone is signed but the parent has no DS")
	}
	if len(compared) > 0 {
		c.settle(ck, report.StatusWarn, bad, strings.Join(compared, ", "))
	}
}

// vouched tells whether a DS is of one of the keys, and whether it is of one that
// signs the key set, through which validators enter the zone (RFC 4035 section 5.2).
// known is false when a DS with a digest that is not supported here leaves that open.
func vouched(zone string, ds [][]byte, keys *dnssec.RRset) (match, entry, known bool) {
	if keys == nil {
		return false, false, true
	}
	mayMatch, mayEnter := false, false
	for _, d := range dnssec.ActiveDS(ds) {
		for _, raw := range keys.Data {
			k, err := dnssec.ParseKey(raw)
			if err != nil {
				continue
			}
			ok, _ := dnsmsg.DSMatches(zone, d, raw)
			may := dnssec.MayVouch([][]byte{d}, k)
			enters := k.Usable() && !k.Revoked() && signs(keys, zone, k)
			match, mayMatch = match || ok, mayMatch || may
			entry, mayEnter = entry || ok && enters, mayEnter || may && enters
		}
	}
	return match, entry, entry || !mayEnter && (match || !mayMatch)
}

func lookupDS(w *iterate.Walker, cut *iterate.Cut) ([][]byte, error) {
	servers, err := w.Servers(cut.Parent, 4)
	if err != nil {
		return nil, err
	}
	return lookup(w, servers, cut.Zone, dnsmsg.TypeDS)
}

func lookup(w *iterate.Walker, servers []iterate.Server, name string, typ uint16) ([][]byte, error) {
	set, err := lookupSet(w, servers, name, typ)
	if set == nil {
		return nil, err
	}
	return set.Data, nil
}

// lookupSet returns the set with its signatures, or nil when there is none.
func lookupSet(w *iterate.Walker, servers []iterate.Server, name string, typ uint16) (*dnssec.RRset, error) {
	m, err := w.Ask(servers, client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
	if err != nil {
		return nil, err
	}
	sets, err := dnssec.Sets(m, m.Answers)
	if err != nil {
		return nil, err
	}
	for _, s := range sets {
		if s.Name == dnsmsg.LowerName(name) && s.Type == typ {
			return s, nil
		}
	}
	return nil, nil
}

func (c *run) liveServers(w *iterate.Walker, servers []iterate.Server) {
	var bad issues
	var current []iterate.Server
	unasked := 0
	for _, s := range servers {
		data, err := lookup(w, []iterate.Server{s}, c.zone, dnsmsg.TypeSOA)
		if c.late(err) {
			unasked++
			continue
		}
		if err != nil || len(data) != 1 {
			bad.add("%s: no SOA: %v", s, err)
			continue
		}
		soa, err := parseSOA(data[0])
		if err != nil || c.soa == nil {
			continue
		}
		if soa.Serial != c.soa.Serial {
			bad.add("%s has serial %d", s, soa.Serial)
		} else {
			current = append(current, s)
		}
	}
	if n := len(servers) - unasked; n > 0 || unasked == 0 {
		c.settle(chkSerial, report.StatusWarn, bad, fmt.Sprintf("%d servers", n))
	}
	c.unasked(chkSerial, unasked, "server(s)")
	if len(current) == 0 && unasked > 0 {
		c.add(chkSame, tooLate, report.StatusSkip, "%v", iterate.ErrDeadline)
		return
	}
	if len(current) == 0 {
		c.add(chkSame, "", report.StatusSkip, "no server has this version of the zone")
		return
	}
	var todo []*dnssec.RRset
	for _, s := range c.sets {
		if len(s.Data) > 0 && !c.hidden(s.Name) && s.Type != dnsmsg.TypeNSEC3 && (!c.cuts[s.Name] || s.Type == dnsmsg.TypeDS) {
			todo = append(todo, s)
		}
	}
	total := len(todo)
	if total > maxLiveSets {
		todo = todo[:maxLiveSets]
	}
	faults, late := make([]string, len(todo)), make([]bool, len(todo))
	pool.Run(len(todo), liveConcurrency, func(i int) {
		s := todo[i]
		data, err := lookup(w, current[i%len(current):i%len(current)+1], s.Name, s.Type)
		switch {
		case c.late(err):
			late[i] = true
		case err != nil:
			faults[i] = fmt.Sprintf("%s: %v", s, err)
		case contents(s.Type, data) != contents(s.Type, s.Data):
			faults[i] = fmt.Sprintf("%s is different at %s", s, current[i%len(current)])
		}
	})
	var diff issues
	unasked = 0
	for i, f := range faults {
		if f != "" {
			diff.add("%s", f)
		}
		if late[i] {
			unasked++
		}
	}
	asked := len(todo) - unasked
	detail := fmt.Sprintf("%d sets", asked)
	if total > asked {
		detail += fmt.Sprintf(" of %d", total)
	}
	if asked > 0 || unasked == 0 {
		c.settle(chkSame, report.StatusFail, diff, detail)
	}
	c.unasked(chkSame, unasked, "set(s)")
}

func contents(typ uint16, data [][]byte) string {
	out := make([]string, len(data))
	for i, d := range data {
		b, err := dnsmsg.CanonicalRDATA(typ, d)
		if err != nil {
			b = d
		}
		out[i] = string(b)
	}
	sort.Strings(out)
	return strings.Join(out, "\x00|")
}

func (c *run) liveChildren(w *iterate.Walker) {
	var bad issues
	ck := chkChildren.citing(report.None("RFC 1034 §4.2.1")) // until a DS is wrong
	asked, total, unknown, unasked := 0, 0, 0, 0
	for _, n := range c.names {
		if !c.cuts[n] || c.hidden(n) {
			continue
		}
		if total++; asked+unasked == maxLiveNames {
			continue
		}
		if c.limit.Over() {
			unasked++
			continue
		}
		asked++
		cut := &iterate.Cut{Zone: n}
		for _, d := range c.get(n, dnsmsg.TypeNS) {
			if len(cut.NS) < iterate.MaxNS { // the zone may come from others, in a transfer
				cut.NS = append(cut.NS, targetOf(dnsmsg.TypeNS, d))
			}
		}
		// What was not finished in time does not count as asked.
		late := func(err error) bool {
			if !c.late(err) {
				return false
			}
			asked--
			unasked++
			return true
		}
		servers, err := w.Servers(cut, 4)
		if late(err) {
			continue
		}
		if err != nil {
			bad.add("%s: %v", n, err)
			continue
		}
		if _, err := lookup(w, servers, n, dnsmsg.TypeSOA); late(err) {
			continue
		} else if err != nil {
			bad.add("%s: %v", n, err)
			continue
		}
		ds := c.get(n, dnsmsg.TypeDS)
		if len(ds) == 0 {
			continue
		}
		keys, err := lookupSet(w, servers, n, dnsmsg.TypeDNSKEY)
		match, entry, known := vouched(n, ds, keys)
		switch {
		case late(err):
		case err != nil:
			bad.add("%s: no DNSKEY: %v", n, err)
		case !known:
			unknown++
		case !match:
			ck = chkChildren
			bad.add("%s: the DS matches no key", n)
		case !entry:
			ck = chkChildren
			bad.add("%s: no DS leads to a valid key that signs the key set", n)
		}
	}
	if total > 0 {
		if bad.count == 0 {
			ck = chkChildren
		}
		if asked > 0 {
			c.settle(ck, report.StatusFail, bad, fmt.Sprintf("%d of %d", asked, total))
		}
		c.unasked(chkChildren, unasked, "delegation(s)")
		if unknown > 0 {
			c.add(chkChildren, "DS", report.StatusSkip, "%d with a DS whose digest is not supported here", unknown)
		}
	}
}

func (c *run) liveTargets(w *iterate.Walker) {
	var bad issues
	seen := map[string]bool{}
	asked, unasked := 0, 0
	for _, n := range c.names {
		if c.hidden(n) {
			continue
		}
		for _, typ := range []uint16{dnsmsg.TypeNS, dnsmsg.TypeMX, dnsmsg.TypeSRV, dnsmsg.TypeCNAME} {
			for _, d := range c.get(n, typ) {
				t := targetOf(typ, d)
				if t == "." || dnsmsg.SubdomainOf(t, c.zone) || seen[t] || asked+unasked == maxLiveNames {
					continue
				}
				seen[t] = true
				h, err := w.Addresses(t)
				if c.late(err) {
					unasked++
					continue
				}
				asked++
				var none *iterate.NotDelegatedError
				switch {
				case err != nil && !errors.As(err, &none):
					bad.add("%s %s: %v", n, dnsmsg.TypeName(typ), err)
				case len(h.Addrs) == 0 && typ != dnsmsg.TypeCNAME:
					bad.add("%s %s: %s has no address", n, dnsmsg.TypeName(typ), t)
				case h.CNAME != "" && typ != dnsmsg.TypeCNAME:
					bad.add("%s %s: %s is an alias", n, dnsmsg.TypeName(typ), t)
				}
			}
		}
	}
	if asked > 0 {
		c.settle(chkOutsiders, report.StatusWarn, bad, fmt.Sprintf("%d names", asked))
	}
	c.unasked(chkOutsiders, unasked, "name(s)")
}
