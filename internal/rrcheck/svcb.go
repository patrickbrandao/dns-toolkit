package rrcheck

import (
	"slices"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

func svcb(s *set, d []byte) {
	priority, t := u16(d), nameAt(d, 2)
	_, end, err := dnsmsg.DecodeName(d, 2)
	if err != nil {
		return
	}
	params, ok := dnsmsg.SvcParams(d[end:])
	s.target(t)
	if priority == 0 {
		if t == s.name {
			s.add(fail, report.Should("RFC 9460 §2.4.2"), "it is an alias of itself")
		}
		if len(params) > 0 {
			s.add(warn, report.Must("RFC 9460 §2.4.2"), "with priority 0 it is an alias, and its parameters are ignored")
		}
		return
	}
	if !ok {
		s.refused(report.Must("RFC 9460 §2.2"), "the parameters are not in order, or are repeated")
		return
	}
	value := map[uint16][]byte{}
	for _, p := range params {
		value[p.Key] = p.Value
		if !p.Valid() {
			s.refused(report.Must("RFC 9460 §2.2"), "the value of %s is not valid", p)
		}
	}
	has := func(key uint16) bool { _, ok := value[key]; return ok }
	const mandatory, alpn, noDefault, port, ech, dohpath = 0, 1, 2, 3, 5, 7
	for v := value[mandatory]; len(v) >= 2; v = v[2:] {
		switch p := (dnsmsg.SvcParam{Key: u16(v)}); {
		case p.Key == mandatory:
			s.refused(report.Must("RFC 9460 §8"), "mandatory is in its own list")
		case !has(p.Key):
			s.refused(report.Must("RFC 9460 §8"), "%s is mandatory, but is not there: clients ignore the record", p)
		}
	}
	if has(noDefault) && !has(alpn) {
		s.refused(report.None("RFC 9460 §7.1.1"), "no-default-alpn without alpn leaves no protocol")
	}
	if v := value[port]; len(v) == 2 && u16(v) == 0 {
		s.add(warn, report.None("RFC 9460 §7.2"), "the port is 0")
	}
	if has(ech) && !echConfigs(value[ech]) {
		s.add(fail, report.None("RFC 9848 §3"), "ech is not a list of configurations")
	}
	if s.typ == dnsmsg.TypeSVCB && slices.Contains(dnsmsg.Labels(s.name), "_dns") {
		overHTTP := false
		for _, id := range dnsmsg.CharStrings(value[alpn]) {
			overHTTP = overHTTP || string(id) == "h2" || string(id) == "h3" || strings.HasPrefix(string(id), "http/")
		}
		switch path := string(value[dohpath]); {
		case has(dohpath) && (!strings.HasPrefix(path, "/") || !dnsTemplate(path)):
			s.refused(report.Must("RFC 9461 §5"), "dohpath %q is not a path with the variable dns, as in /dns-query{?dns}", path)
		case overHTTP && !has(dohpath):
			s.refused(report.Must("RFC 9461 §5"), "alpn offers HTTP, but there is no dohpath")
		}
	}
}

// dnsTemplate reports whether a URI template has the variable dns (RFC 6570).
func dnsTemplate(s string) bool {
	for {
		_, rest, ok := strings.Cut(s, "{")
		if !ok {
			return false
		}
		var expression string
		if expression, s, ok = strings.Cut(rest, "}"); !ok {
			return false
		}
		if slices.Contains(strings.Split(strings.TrimLeft(expression, "?&/#.;+"), ","), "dns") {
			return true
		}
	}
}

// echConfigs reports whether b is an ECHConfigList: its length, and then configurations
// with a version and a length each.
func echConfigs(b []byte) bool {
	if len(b) < 6 || int(u16(b)) != len(b)-2 {
		return false
	}
	for b = b[2:]; len(b) > 0; {
		if len(b) < 4 || 4+int(u16(b[2:])) > len(b) {
			return false
		}
		b = b[4+int(u16(b[2:])):]
	}
	return true
}

func svcbSet(s *set) {
	aliases := 0
	for _, d := range s.data {
		if len(d) > 2 && u16(d) == 0 {
			aliases++
		}
	}
	switch {
	case aliases > 0 && aliases < len(s.data):
		s.add(warn, report.Should("RFC 9460 §2.4.1"), "one record is an alias (priority 0), so the others are ignored")
	case aliases > 1:
		s.add(warn, report.Should("RFC 9460 §2.4.2"), "%d aliases: clients pick one at random", aliases)
	}
}
