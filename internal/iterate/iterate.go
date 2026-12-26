// Package iterate follows delegations from the root servers, as a recursive
// resolver does, so tools can find a zone's parent and nameservers without
// trusting a third-party resolver.
package iterate

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
)

const (
	maxDepth   = 8   // nested nameserver-name lookups and CNAME hops
	maxServers = 4   // servers tried per step before giving up
	maxLookups = 100 // names looked up to find the addresses of one
	maxAddrs   = 32  // addresses taken from one name

	maxLookupTime = time.Minute // to find the addresses of one name

	// MaxNS is the longest list of nameservers that is followed. A hostile
	// zone may send thousands, to make us query someone else (NXNSAttack).
	MaxNS = 64
)

// Server is one address of a nameserver.
type Server struct {
	Name string
	Addr netip.Addr
}

func (s Server) String() string { return s.Name + "/" + s.Addr.String() }

// Exchanger sends one query to addr over "udp" or "tcp".
type Exchanger func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error)

// NetExchanger queries over the network on port. A UDP timeout is retried
// once, because a single lost datagram says nothing about the server.
func NetExchanger(port int, timeout time.Duration) Exchanger {
	return func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		c := &client.Client{Server: addr.String(), Port: port, Timeout: timeout}
		m, lat, err := c.Exchange(transport, spec)
		if transport == "udp" && client.IsTimeout(err) {
			m, lat, err = c.Exchange(transport, spec)
		}
		return m, lat, err
	}
}

// ErrDeadline means that the time for the whole run is over.
var ErrDeadline = errors.New("the time limit of the whole run is over")

// Until is ex until deadline, and then asks nothing. The limits of each query and of
// each name do not bound a run, because a hostile zone chooses how many there are.
func Until(deadline time.Time, ex Exchanger) Exchanger { return (&Limit{end: deadline}).Exchanger(ex) }

// Limit is the time that a whole run may take. A nil one never ends.
type Limit struct {
	end  time.Time
	over atomic.Bool
}

// NewLimit starts counting now.
func NewLimit(d time.Duration) *Limit { return &Limit{end: time.Now().Add(d)} }

// End makes the time be over at once.
func (l *Limit) End() { l.over.Store(true) }

// Over reports whether the time is over. The errors of a Walker are only text, so
// this tells what was not known for lack of time from what is wrong.
func (l *Limit) Over() bool { return l != nil && (l.over.Load() || !time.Now().Before(l.end)) }

// Exchanger is ex until the time is over, and then asks nothing.
func (l *Limit) Exchanger(ex Exchanger) Exchanger {
	return func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		if l.Over() {
			return nil, 0, ErrDeadline
		}
		return ex(addr, transport, spec)
	}
}

// UseIPv6 reports whether nameservers can be queried over IPv6 from here. A
// route is not enough on the Internet: a container or a local network can have
// one that leads nowhere, and every server would look broken. So one of three
// root servers must answer. With roots of a lab, the route decides.
func UseIPv6(roots string) bool {
	if !hasIPv6Route() {
		return false
	}
	if strings.TrimSpace(roots) != "" {
		return true
	}
	return anyAnswers([]string{"2001:503:ba3e::2:30", "2001:500:2f::f", "2001:7fd::1"}, NetExchanger(53, 1500*time.Millisecond))
}

// anyAnswers asks every address for the root's SOA and returns at the first answer.
func anyAnswers(addrs []string, ex Exchanger) bool {
	answers := make(chan bool, len(addrs))
	for _, a := range addrs {
		go func(addr netip.Addr) {
			_, _, err := ex(addr, "udp", client.QuerySpec{Name: ".", Type: dnsmsg.TypeSOA})
			answers <- err == nil
		}(netip.MustParseAddr(a))
	}
	for range addrs {
		if <-answers {
			return true
		}
	}
	return false
}

// hasIPv6Route sends no packet: connecting a UDP socket only consults the
// routing table.
func hasIPv6Route() bool {
	conn, err := net.Dial("udp6", "[2001:500:2f::f]:53")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// RootServers returns the IPv4 addresses of the Internet root servers
// (https://www.iana.org/domains/root/servers).
func RootServers() []Server {
	addrs := []string{
		"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10",
		"192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
		"193.0.14.129", "199.7.83.42", "202.12.27.33",
	}
	out := make([]Server, len(addrs))
	for i, a := range addrs {
		out[i] = Server{Name: string(rune('a'+i)) + ".root-servers.net", Addr: netip.MustParseAddr(a)}
	}
	return out
}

// ParseRoots reads a comma-separated list of addresses to use as the root; an
// empty list means the Internet root.
func ParseRoots(list string) ([]Server, error) {
	if strings.TrimSpace(list) == "" {
		return RootServers(), nil
	}
	var out []Server
	for _, s := range strings.Split(list, ",") {
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("root servers must be IP addresses: %w", err)
		}
		out = append(out, Server{Name: "root", Addr: addr})
	}
	return out, nil
}

// Referral is what one parent server says about a zone.
type Referral struct {
	NS   []string                // lowercase, sorted
	Glue map[string][]netip.Addr // addresses in the parent's bailiwick
	// Authoritative means the server also serves the zone itself, so it
	// answered from the zone's own data instead of the delegation.
	Authoritative bool
}

// Cut is a delegated zone as seen from its parent.
type Cut struct {
	Zone   string
	Parent *Cut // nil for the root
	Referral
	via Server // who gave the referral
}

// NotDelegatedError means the walk ended without finding a zone cut.
type NotDelegatedError struct {
	Zone     string
	In       string // zone that holds the name
	NXDomain bool
}

func (e *NotDelegatedError) Error() string {
	if e.NXDomain {
		return fmt.Sprintf("%s does not exist in zone %s (NXDOMAIN)", e.Zone, e.In)
	}
	return fmt.Sprintf("%s is not delegated: it is part of zone %s", e.Zone, e.In)
}

// Walker follows delegations and caches what it learns. It is not safe for
// concurrent use.
type Walker struct {
	Roots    []Server
	Exchange Exchanger
	IPv6     bool // also use IPv6 addresses
	// StrictGlue trusts the addresses sent with a referral only for nameservers named
	// below the zone delegated, as BIND 9.18 and 9.20 do since October 2025
	// (https://kb.isc.org/docs/strict-glue). The others are looked up. As in BIND, what
	// is trusted serves for every zone with that nameserver: without it, .com and .net
	// would wait for each other.
	StrictGlue bool

	cuts  map[string]*Cut // nil value: known not to be a cut
	hosts map[string]Host
	busy  map[string]bool
	glue  map[string][]netip.Addr // trusted with StrictGlue

	// Since the outermost call of Addresses.
	lookups int
	started time.Time
}

// tired reports that finding the addresses of one name took too long: servers
// that never answer cost several timeouts each.
func (w *Walker) tired() bool {
	return len(w.busy) > 0 && time.Since(w.started) > maxLookupTime
}

// Host is the outcome of looking up a nameserver name.
type Host struct {
	Addrs []netip.Addr
	CNAME string // set when the name is an alias
}

func normalize(name string) string { return strings.ToLower(dnsmsg.Fqdn(name)) }

func (w *Walker) init() {
	if w.cuts == nil {
		w.cuts, w.hosts, w.busy, w.glue = map[string]*Cut{}, map[string]Host{}, map[string]bool{}, map[string][]netip.Addr{}
	}
}

// Find returns the delegation of zone. The error is a *NotDelegatedError when
// the parent answered that there is none.
func (w *Walker) Find(zone string) (*Cut, error) {
	zone = normalize(zone)
	cut, nx, err := w.walk(zone)
	if err != nil {
		return nil, err
	}
	if cut.Zone != zone {
		return nil, &NotDelegatedError{Zone: zone, In: cut.Zone, NXDomain: nx}
	}
	return cut, nil
}

// FindAny is Find, but it asks every server of the parent before saying that
// zone is not delegated: they may not all have the delegation yet.
func (w *Walker) FindAny(zone string) (*Cut, error) {
	cut, err := w.Find(zone)
	var none *NotDelegatedError
	if !errors.As(err, &none) {
		return cut, err
	}
	zone = none.Zone
	parent, _, werr := w.walk(none.In)
	if werr != nil {
		return nil, err
	}
	servers, serr := w.Servers(parent, 0)
	if serr != nil {
		return nil, err
	}
	for _, s := range servers {
		if ref, _, qerr := w.AskReferral(s, parent.Zone, zone); qerr == nil && ref != nil {
			cut = &Cut{Zone: zone, Parent: parent, Referral: *ref, via: s}
			w.cuts[zone] = cut
			return cut, nil
		}
	}
	return nil, err
}

// walk descends from the root and returns the closest zone holding name.
func (w *Walker) walk(name string) (cut *Cut, nx bool, err error) {
	w.init()
	cur := &Cut{Zone: "."}
	if name == "." {
		return cur, false, nil
	}
	labels := dnsmsg.Labels(name) // a dot may be part of a label
	for i := len(labels) - 1; i >= 0; i-- {
		at := strings.Join(labels[i:], ".")
		next, known := w.cuts[at]
		if !known {
			if next, nx, err = w.step(cur, at); err != nil {
				return nil, false, err
			}
			// Do not remember NXDOMAIN: the caller needs to know about it.
			if !nx {
				w.cuts[at] = next
			}
		}
		if next != nil {
			cur = next
		}
	}
	return cur, nx, nil
}

// step asks the servers of cur whether name is delegated below it.
func (w *Walker) step(cur *Cut, name string) (next *Cut, nx bool, err error) {
	if w.tired() {
		return nil, false, fmt.Errorf("gave up looking for %s after %s", name, maxLookupTime)
	}
	servers, err := w.lookupServers(cur)
	if err != nil {
		return nil, false, err
	}
	var last error
	for _, s := range servers {
		ref, m, err := w.AskReferral(s, cur.Zone, name)
		switch {
		case err != nil:
			last = fmt.Errorf("%s: %w", s, err)
		case ref != nil:
			if w.StrictGlue {
				for host, addrs := range ref.Glue {
					w.glue[host] = addrs
				}
			}
			return &Cut{Zone: name, Parent: cur, Referral: *ref, via: s}, false, nil
		default:
			return nil, m.Rcode() == dnsmsg.RcodeNXDomain, nil
		}
	}
	return nil, false, fmt.Errorf("no usable answer about %s from the servers of zone %s (last: %w)", name, cur.Zone, last)
}

// AskReferral asks one server of the zone parent about the delegation of
// name. The referral is nil when the server says there is no zone cut.
func (w *Walker) AskReferral(s Server, parent, name string) (*Referral, *dnsmsg.Message, error) {
	within := parent
	if w.StrictGlue {
		within = name
	}
	m, _, err := w.Exchange(s.Addr, "udp", client.QuerySpec{Name: name, Type: dnsmsg.TypeNS})
	if err != nil {
		return nil, m, errors.New(client.DescribeErr(err))
	}
	if issues := m.ResponseIssues(name, dnsmsg.TypeNS); len(issues) > 0 {
		return nil, m, errors.New("invalid response: " + strings.Join(issues, "; "))
	}
	switch m.Rcode() {
	case dnsmsg.RcodeNoError:
	case dnsmsg.RcodeNXDomain:
		if !m.AA() {
			return nil, m, fmt.Errorf("server is not authoritative for %s (AA=0)", parent)
		}
		return nil, m, nil
	default:
		return nil, m, errors.New("server answered " + m.ExtendedRcodeName())
	}
	if ns := Hosts(m, m.Answers, name); len(ns) > 0 {
		if !m.AA() {
			return nil, m, errors.New("answer is not authoritative (AA=0)")
		}
		if len(ns) > MaxNS {
			return nil, m, fmt.Errorf("%d nameservers listed; more than %d are not followed", len(ns), MaxNS)
		}
		return &Referral{NS: ns, Glue: Glue(m, within, ns), Authoritative: true}, m, nil
	}
	if ns := Hosts(m, m.Authorities, name); len(ns) > 0 && len(m.Answers) == 0 {
		if len(ns) > MaxNS {
			return nil, m, fmt.Errorf("%d nameservers listed; more than %d are not followed", len(ns), MaxNS)
		}
		return &Referral{NS: ns, Glue: Glue(m, within, ns)}, m, nil
	}
	if !m.AA() {
		return nil, m, fmt.Errorf("server is not authoritative for %s (AA=0)", parent)
	}
	return nil, m, nil
}

// Hosts returns the nameserver names of owner's NS records in a section,
// lowercase and sorted.
func Hosts(m *dnsmsg.Message, section []dnsmsg.RR, owner string) []string {
	seen := map[string]bool{}
	var out []string
	for _, rr := range section {
		if rr.Type != dnsmsg.TypeNS || !dnsmsg.EqualName(rr.Name, owner) {
			continue
		}
		if h := normalize(m.RRText(rr)); !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// Glue collects the addresses sent along with a referral for names below within,
// which is the parent, that has no authority to give others, or a zone inside it.
func Glue(m *dnsmsg.Message, within string, ns []string) map[string][]netip.Addr {
	wanted := map[string]bool{}
	for _, h := range ns {
		wanted[h] = dnsmsg.SubdomainOf(h, within)
	}
	out := map[string][]netip.Addr{}
	for _, rr := range m.Additionals {
		h := normalize(rr.Name)
		if addr, ok := address(rr); ok && wanted[h] && len(out[h]) < maxAddrs && !slices.Contains(out[h], addr) {
			out[h] = append(out[h], addr)
		}
	}
	return out
}

func address(rr dnsmsg.RR) (netip.Addr, bool) {
	if rr.Type != dnsmsg.TypeA && rr.Type != dnsmsg.TypeAAAA {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(rr.Data)
	return addr, ok && addr.Is4() == (rr.Type == dnsmsg.TypeA)
}

// lookupServers returns who to ask about names in cut. A server that already
// answered for the zone itself is enough, and it must be used: its answer
// often leaves out the addresses of the nameservers.
func (w *Walker) lookupServers(cut *Cut) ([]Server, error) {
	if cut.Authoritative {
		return []Server{cut.via}, nil
	}
	return w.Servers(cut, maxServers)
}

// Servers returns the usable addresses of a zone's nameservers, looking up
// names that came without glue. It stops after max addresses; 0 means all.
func (w *Walker) Servers(cut *Cut, max int) ([]Server, error) {
	if cut.Zone == "." {
		if max > 0 && len(w.Roots) > max {
			return w.Roots[:max], nil
		}
		return w.Roots, nil
	}
	var out []Server
	var last error
	add := func(host string, addrs []netip.Addr) (usable bool) {
		for _, a := range addrs {
			if a.Is4() || w.IPv6 {
				out = append(out, Server{host, a})
				usable = true
			}
		}
		return usable
	}
	haveGlue := map[string]bool{}
	for _, host := range cut.NS {
		haveGlue[host] = add(host, cut.Glue[host])
	}
	for _, host := range cut.NS {
		if haveGlue[host] || max > 0 && len(out) >= max {
			continue
		}
		h, err := w.Addresses(host)
		if err != nil {
			last = err
			continue
		}
		add(host, h.Addrs)
	}
	if len(out) == 0 {
		if last != nil {
			return nil, fmt.Errorf("no usable address for the servers of zone %s: %w", cut.Zone, last)
		}
		return nil, fmt.Errorf("no usable address for the servers of zone %s", cut.Zone)
	}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// Addresses looks up A and AAAA for host at its authoritative servers. A name
// that exists without addresses yields an empty Host and no error.
func (w *Walker) Addresses(host string) (Host, error) {
	w.init()
	host = normalize(host)
	if h, ok := w.hosts[host]; ok {
		return h, nil
	}
	if g := w.glue[host]; len(g) > 0 {
		return Host{Addrs: g}, nil
	}
	if w.busy[host] {
		return Host{}, fmt.Errorf("circular dependency resolving %s", host)
	}
	// The depth alone is no limit: with many names at each level, the number of
	// paths grows with its eighth power.
	if len(w.busy) == 0 {
		w.lookups, w.started = 0, time.Now()
	}
	if w.lookups++; w.lookups > maxLookups {
		return Host{}, fmt.Errorf("gave up resolving %s: it depends on more than %d other lookups", host, maxLookups)
	}
	if w.tired() {
		return Host{}, fmt.Errorf("gave up resolving %s after %s", host, maxLookupTime)
	}
	if len(w.busy) >= maxDepth {
		return Host{}, fmt.Errorf("too many nested lookups resolving %s", host)
	}
	// Zones whose nameservers depend on each other must end in an error
	// instead of recursing forever.
	w.busy[host] = true
	defer delete(w.busy, host)
	cut, _, err := w.walk(host)
	if g := w.glue[host]; len(g) > 0 {
		return Host{Addrs: g}, nil
	}
	if err != nil {
		return Host{}, err
	}
	servers, err := w.lookupServers(cut)
	if err != nil {
		return Host{}, err
	}

	var h Host
	for _, qtype := range []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA} {
		m, qerr := w.Ask(servers, client.QuerySpec{Name: host, Type: qtype})
		if qerr != nil {
			err = qerr
			continue
		}
		for _, rr := range m.Answers {
			if rr.Type == dnsmsg.TypeCNAME && dnsmsg.EqualName(rr.Name, host) {
				h.CNAME = normalize(m.RRText(rr))
			} else if addr, ok := address(rr); ok && rr.Type == qtype && dnsmsg.EqualName(rr.Name, host) &&
				len(h.Addrs) < maxAddrs && !slices.Contains(h.Addrs, addr) {
				h.Addrs = append(h.Addrs, addr)
			}
		}
	}
	if h.CNAME != "" && len(h.Addrs) == 0 {
		target, terr := w.Addresses(h.CNAME)
		h.Addrs, err = target.Addrs, terr
	}
	if len(h.Addrs) == 0 && err != nil {
		return h, fmt.Errorf("%s: %w", host, err)
	}
	w.hosts[host] = h
	return h, nil
}

// Ask queries the servers in order until one gives an authoritative answer,
// which may be NXDOMAIN.
func (w *Walker) Ask(servers []Server, spec client.QuerySpec) (*dnsmsg.Message, error) {
	err := errors.New("no server to ask")
	for _, s := range servers {
		m, _, qerr := w.Exchange(s.Addr, "udp", spec)
		switch {
		case qerr != nil:
			err = fmt.Errorf("%s: %s", s, client.DescribeErr(qerr))
		case len(m.ResponseIssues(spec.Name, spec.Type)) > 0:
			err = fmt.Errorf("%s: invalid response", s)
		case m.Rcode() != dnsmsg.RcodeNoError && m.Rcode() != dnsmsg.RcodeNXDomain:
			err = fmt.Errorf("%s: server answered %s", s, m.ExtendedRcodeName())
		case !m.AA():
			err = fmt.Errorf("%s: answer is not authoritative (AA=0)", s)
		default:
			return m, nil
		}
	}
	return nil, err
}

// Enclosing returns the closest delegated zone holding name, which need not
// exist.
func (w *Walker) Enclosing(name string) (*Cut, error) {
	cut, _, err := w.walk(normalize(name))
	return cut, err
}
