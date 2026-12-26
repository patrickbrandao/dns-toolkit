// Package validate follows the DNSSEC chain of trust from an anchor to an
// answer (RFC 4035 section 5).
package validate

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/query"
)

// Status is the security of an answer (RFC 4035 section 4.3).
type Status string

const (
	Secure        Status = "secure"
	Insecure      Status = "insecure" // provably not signed
	Bogus         Status = "bogus"
	Indeterminate Status = "indeterminate" // no anchor covers it, no answer, or an algorithm not supported here
)

// Source asks for records with their signatures. zone is the one whose servers
// know them.
type Source func(zone, name string, typ uint16) (*dnsmsg.Message, error)

// Authoritative asks the servers of each zone, found from the root.
func Authoritative(w *iterate.Walker) Source {
	return func(zone, name string, typ uint16) (*dnsmsg.Message, error) {
		cut := &iterate.Cut{Zone: "."}
		if zone != "." {
			var err error
			if cut, err = w.Find(zone); err != nil {
				return nil, err
			}
		}
		servers, err := w.Servers(cut, 4)
		if err != nil {
			return nil, err
		}
		return w.Ask(servers, client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
	}
}

// Resolver asks one recursive server, without its own validation (CD=1).
func Resolver(srv answer.Server) Source {
	return func(_, name string, typ uint16) (*dnsmsg.Message, error) {
		q := query.Query{Name: name, Type: typ, Flags: dnsmsg.FlagRD | dnsmsg.FlagCD}
		q.OPT.DO = true
		r, err := query.Do(srv, q, query.Options{})
		if err != nil {
			return nil, errors.New(client.DescribeErr(err))
		}
		if issues := r.Msg.ResponseIssues(name, typ); len(issues) > 0 {
			return nil, errors.New("invalid response: " + strings.Join(issues, "; "))
		}
		if rc := r.Msg.Rcode(); rc != dnsmsg.RcodeNoError && rc != dnsmsg.RcodeNXDomain {
			return nil, errors.New("the server answered " + r.Msg.ExtendedRcodeName())
		}
		return r.Msg, nil
	}
}

// Zone is a link of the chain.
type Zone struct {
	Name   string `json:"zone"`
	Status Status `json:"status"`
	Reason string `json:"reason"`
	// DS and Keys are those that were proved, with the signatures in use.
	DS       [][]byte     `json:"-"`
	Keys     []dnssec.Key `json:"-"`
	Entry    []dnssec.Key `json:"-"` // keys that a DS or the anchor vouches for
	Anchored bool         `json:"-"`

	expires  time.Time
	unproved bool // whether it is a zone at all was not proved
}

// Hop is one name of the answer; aliases give more than one.
type Hop struct {
	Name    string    `json:"name"`
	Zone    string    `json:"zone"`
	Status  Status    `json:"status"`
	Reason  string    `json:"reason"`
	Records []string  `json:"records,omitempty"`
	Rcode   string    `json:"rcode,omitempty"`
	Expires time.Time `json:"-"` // when the first signature used ends; zero for none
	Until   string    `json:"signatures_until,omitempty"`

	Wildcard string          `json:"wildcard,omitempty"`
	Denial   []dnssec.Denial `json:"-"` // verified records behind a negative answer
	Sets     []*dnssec.RRset `json:"-"`
	target   string
	Alias    bool `json:"alias,omitempty"`
}

// Answer is the outcome for one question.
type Answer struct {
	Status Status  `json:"status"`
	Reason string  `json:"reason"`
	Zones  []*Zone `json:"chain"`
	Hops   []*Hop  `json:"hops"`
	// Expires is when the first of the signatures used stops being valid.
	Expires time.Time `json:"-"`
	Until   string    `json:"signatures_until,omitempty"`
}

// Validator keeps the zones it proved. It is not safe for concurrent use.
type Validator struct {
	Anchors []Anchor
	Ask     Source
	Now     func() time.Time // default time.Now

	// Deadline is when to stop asking: the rest is indeterminate. Zero for never.
	Deadline time.Time

	zones map[string]*Zone // nil: known not to be a zone
	ends  map[string]bool  // names that do not exist
}

func (v *Validator) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// ask is Ask until the deadline: a hostile zone chooses how many questions it takes.
func (v *Validator) ask(zone, name string, typ uint16) (*dnsmsg.Message, error) {
	if v.late() {
		return nil, iterate.ErrDeadline
	}
	return v.Ask(zone, name, typ)
}

// late uses the real time: Now is only the time that the signatures are judged at.
func (v *Validator) late() bool {
	return !v.Deadline.IsZero() && !time.Now().Before(v.Deadline)
}

const maxHops = 12

// maxDenials bounds the NSEC and NSEC3 records of one answer. Real answers have a
// few; a hostile zone can send thousands under one signature (CVE-2023-50868).
const maxDenials = 64

// Validate asks for name and type and proves the answer.
func (v *Validator) Validate(name string, typ uint16) *Answer {
	a := v.validate(name, typ)
	a.Until = stamp(a.Expires)
	for _, h := range a.Hops {
		h.Until = stamp(h.Expires)
	}
	return a
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func (v *Validator) validate(name string, typ uint16) *Answer {
	if v.zones == nil {
		v.zones, v.ends = map[string]*Zone{}, map[string]bool{}
	}
	a := &Answer{Status: Secure}
	seen := map[*Zone]bool{}
	name = dnsmsg.LowerName(name)
	for i := 0; ; i++ {
		chain := v.chain(name, typ)
		var h *Hop
		// What the zone above signs is its own, so a good signature or proof
		// there settles that nothing is delegated, as the DS answer did not
		// (RFC 4035 section 5.3.1).
		if n := len(chain) - 1; n > 0 && chain[n].unproved {
			// Out of time for that question, the broken proof is not the last word.
			if above := v.hop(chain[n-1], name, typ); above.Status == Secure && !above.atCut() || above.Status == Indeterminate && v.late() {
				chain, h = chain[:n], above
			}
		}
		var last *Zone
		for _, z := range chain {
			last = z
			if !seen[z] {
				seen[z] = true
				a.Zones = append(a.Zones, z)
			}
			a.until(z.expires)
		}
		if h == nil {
			h = v.hop(last, name, typ)
		}
		a.Hops = append(a.Hops, h)
		a.until(h.Expires)
		// One broken link breaks the whole; otherwise one unsigned part is
		// enough for the answer not to be secure.
		if rank(h.Status) > rank(a.Status) || a.Reason == "" {
			a.Status, a.Reason = h.Status, h.Reason
		}
		if h.target == "" || h.Status == Bogus {
			return a
		}
		if i == maxHops {
			a.Status, a.Reason = Indeterminate, "too many aliases"
			return a
		}
		name = h.target
	}
}

// atCut reports whether the records are those that the zone above signs at a
// delegation, its DS and NSEC: they do not deny that something is delegated.
func (h *Hop) atCut() bool {
	for _, s := range h.Sets {
		if s.Type == dnsmsg.TypeDS {
			return true
		}
		if s.Type != dnsmsg.TypeNSEC {
			continue
		}
		for _, data := range s.Data {
			d, err := dnssec.ParseDenial(s.Type, s.Name, data)
			if err != nil || d.Types[dnsmsg.TypeNS] && !d.Types[dnsmsg.TypeSOA] {
				return true
			}
		}
	}
	return false
}

func (a *Answer) until(t time.Time) {
	if !t.IsZero() && (a.Expires.IsZero() || t.Before(a.Expires)) {
		a.Expires = t
	}
}

func rank(s Status) int {
	return map[Status]int{Secure: 0, Insecure: 1, Indeterminate: 2, Bogus: 3}[s]
}

func (v *Validator) anchor(name string) *Anchor {
	var best *Anchor
	for i, a := range v.Anchors {
		if dnsmsg.SubdomainOf(name, a.Zone) && (best == nil || len(dnsmsg.Labels(a.Zone)) > len(dnsmsg.Labels(best.Zone))) {
			best = &v.Anchors[i]
		}
	}
	return best
}

// chain returns the zones from the anchor to the one that holds name, ending
// at the first that is not secure.
func (v *Validator) chain(name string, typ uint16) []*Zone {
	labels := dnsmsg.Labels(name)
	// The DS of a zone belongs to its parent.
	stop := len(labels)
	if typ == dnsmsg.TypeDS && stop > 0 {
		stop--
	}
	a := v.anchor(ancestor(labels, stop))
	if a == nil {
		return []*Zone{{Name: ".", Status: Indeterminate, Reason: "no trust anchor covers " + dnsmsg.Dotted(name)}}
	}
	cur, ok := v.zones[a.Zone]
	if !ok || !cur.Anchored {
		cur = &Zone{Name: a.Zone, Anchored: true, DS: a.DS}
		v.keys(cur, a)
		v.zones[a.Zone] = cur
	}
	out := []*Zone{cur}
	for n := len(dnsmsg.Labels(a.Zone)) + 1; n <= stop && cur.Status == Secure; n++ {
		at := ancestor(labels, n)
		next, known := v.zones[at]
		if !known {
			next = v.delegation(cur, at)
			v.zones[at] = next
		}
		if next != nil {
			cur = next
			out = append(out, cur)
		}
		if v.ends[at] {
			break
		}
	}
	return out
}

func ancestor(labels []string, n int) string {
	if n == 0 {
		return "."
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// delegation finds out whether name is a zone below parent, which is secure,
// and proves its keys. It returns nil when name is just a name of parent.
func (v *Validator) delegation(parent *Zone, name string) *Zone {
	z := &Zone{Name: name}
	m, err := v.ask(parent.Name, name, dnsmsg.TypeDS)
	if err != nil {
		z.Status, z.Reason = Indeterminate, "no DS answer: "+err.Error()
		return z
	}
	answers, err := dnssec.Sets(m, m.Answers)
	if err != nil {
		z.Status, z.Reason = Bogus, "malformed DS answer: "+err.Error()
		return z
	}
	for _, set := range answers {
		if set.Name == name && set.Type == dnsmsg.TypeCNAME && len(set.Data) > 0 {
			return nil // an alias is not a zone
		}
		if set.Name != name || set.Type != dnsmsg.TypeDS || len(set.Data) == 0 {
			continue
		}
		sig, err := v.verify(set, parent)
		if err != nil {
			z.Status, z.Reason = fault(err), "DS: "+err.Error()
			return z
		}
		z.expires = sig.Expires()
		z.DS = set.Data
		if why := unusable(set.Data); why != "" {
			z.Status, z.Reason = Indeterminate, why
			return z
		}
		v.keys(z, nil)
		return z
	}
	proof, _, exp, err := v.denial(m, parent, name, dnsmsg.TypeDS)
	switch {
	case err != nil:
		z.Status, z.Reason, z.unproved = fault(err), "there is no DS and its absence is not proved: "+err.Error(), true
		return z
	case m.Rcode() == dnsmsg.RcodeNXDomain:
		v.ends[name] = true
		return nil
	case proof.Cut:
		z.Status, z.Reason = Insecure, "zone "+dnsmsg.Dotted(parent.Name)+" proves that there is no DS ("+proof.Text+")"
	case proof.OptOut:
		z.Status, z.Reason = Insecure, "zone "+dnsmsg.Dotted(parent.Name)+" does not say whether there is a DS ("+proof.Text+")"
	default:
		return nil
	}
	z.expires = exp
	return z
}

// unusable explains why no DS of the set can be followed (RFC 4035 section 5.2).
func unusable(ds [][]byte) string {
	var algs []string
	for _, d := range ds {
		if len(d) < 5 {
			continue
		}
		_, known := dnsmsg.DSDigest(".", []byte{1, 1, 3, 8, 0}, d[3])
		if known && dnssec.Supported(d[2]) {
			return ""
		}
		algs = append(algs, fmt.Sprintf("%s, digest %d", dnsmsg.AlgorithmName(d[2]), d[3]))
	}
	return "every DS uses an algorithm that is not supported here: " + strings.Join(algs, "; ")
}

// keys fetches and proves the DNSKEY set of z, from its DS or an anchor.
func (v *Validator) keys(z *Zone, a *Anchor) {
	fail := func(s Status, format string, args ...any) { z.Status, z.Reason = s, fmt.Sprintf(format, args...) }
	if a != nil && len(a.Keys) == 0 && len(a.DS) > 0 {
		if why := unusable(a.DS); why != "" {
			fail(Indeterminate, "trust anchor: %s", why)
			return
		}
	}
	m, err := v.ask(z.Name, z.Name, dnsmsg.TypeDNSKEY)
	if err != nil {
		fail(Indeterminate, "no DNSKEY answer: %v", err)
		return
	}
	sets, err := dnssec.Sets(m, m.Answers)
	if err != nil {
		fail(Bogus, "malformed DNSKEY answer: %v", err)
		return
	}
	for _, set := range sets {
		if set.Name != z.Name || set.Type != dnsmsg.TypeDNSKEY || len(set.Data) == 0 {
			continue
		}
		var all []dnssec.Key
		for _, d := range set.Data {
			k, err := dnssec.ParseKey(d)
			if err != nil || !k.Usable() || k.Revoked() {
				continue
			}
			all = append(all, k)
			ok := false
			if a != nil {
				ok = a.Matches(k)
			} else {
				for _, ds := range dnssec.ActiveDS(z.DS) {
					if match, _ := dnsmsg.DSMatches(z.Name, ds, d); match {
						ok = true
					}
				}
			}
			if ok {
				z.Entry = append(z.Entry, k)
			}
		}
		from := "the DS"
		if a != nil {
			from = "the trust anchor"
		}
		if len(z.Entry) == 0 {
			fail(Bogus, "no key of the zone matches %s", from)
			return
		}
		sig, err := v.verifyWith(set, z.Name, z.Entry)
		if err != nil {
			if fault(err) == Indeterminate {
				fail(Indeterminate, "the signature of the key in %s cannot be verified: %v", from, err)
				return
			}
			fail(Bogus, "the key set is not signed by the key in %s: %v", from, err)
			return
		}
		if exp := sig.Expires(); z.expires.IsZero() || exp.Before(z.expires) {
			z.expires = exp
		}
		z.Keys = all
		fail(Secure, "key %s matches %s", sig, from)
		return
	}
	fail(Bogus, "the zone has no DNSKEY")
}

func (v *Validator) verify(set *dnssec.RRset, z *Zone) (dnssec.Sig, error) {
	return v.verifyWith(set, z.Name, z.Keys)
}

// fault is what an error of verify means. A signature that cannot be verified
// here may be good, so it does not make the answer bogus.
func fault(err error) Status {
	if errors.Is(err, dnssec.ErrUnsupported) {
		return Indeterminate
	}
	return Bogus
}

// verifyWith returns the first signature of the set that is good. The error is
// about the signature that came closest, and is ErrUnsupported when the only
// trusted ones use algorithms that are not supported here.
func (v *Validator) verifyWith(set *dnssec.RRset, zone string, keys []dnssec.Key) (dnssec.Sig, error) {
	if len(set.Sigs) == 0 {
		return dnssec.Sig{}, errors.New("not signed")
	}
	var last, unsupported error
	failed := false
	tries := 0
	for _, sig := range set.Sigs {
		if sig.Signer != zone {
			if last == nil {
				last = fmt.Errorf("signed by %s instead of %s", dnsmsg.Dotted(sig.Signer), dnsmsg.Dotted(zone))
			}
			continue
		}
		matched := false
		for _, k := range keys {
			if k.Tag != sig.Tag || k.Algorithm != sig.Algorithm {
				continue
			}
			matched = true
			err := sig.CheckTime(v.now())
			if err == nil {
				if tries++; tries > dnssec.MaxVerify {
					return dnssec.Sig{}, dnssec.ErrTooMany
				}
				err = set.Verify(sig, k)
			}
			if err == nil {
				return sig, nil
			}
			if errors.Is(err, dnssec.ErrUnsupported) {
				unsupported = fmt.Errorf("key %d: %w", k.Tag, err)
				continue
			}
			failed = true
			last = fmt.Errorf("key %s: %w", k, err)
		}
		if !matched && last == nil {
			last = fmt.Errorf("signed by key %s, which is not trusted", sig)
		}
	}
	if unsupported != nil && !failed {
		return dnssec.Sig{}, unsupported
	}
	return dnssec.Sig{}, last
}

// denial proves with the authority section that name has no records of typ.
func (v *Validator) denial(m *dnsmsg.Message, z *Zone, name string, typ uint16) (dnssec.Proof, []dnssec.Denial, time.Time, error) {
	ds, exp, err := v.denials(m, z)
	if err != nil {
		return dnssec.Proof{}, nil, exp, err
	}
	p, err := dnssec.Prove(ds, name, typ)
	return p, ds, exp, err
}

func (v *Validator) denials(m *dnsmsg.Message, z *Zone) ([]dnssec.Denial, time.Time, error) {
	var out []dnssec.Denial
	var exp time.Time
	sets, err := dnssec.Sets(m, m.Authorities)
	if err != nil {
		return nil, exp, err
	}
	for _, set := range sets {
		if set.Type != dnsmsg.TypeNSEC && set.Type != dnsmsg.TypeNSEC3 || len(set.Data) == 0 {
			continue
		}
		sig, err := v.verify(set, z)
		if err != nil {
			return nil, exp, fmt.Errorf("%s: %w", set, err)
		}
		if _, wild := set.Expanded(sig); wild {
			return nil, exp, fmt.Errorf("%s comes from a wildcard", set)
		}
		if t := sig.Expires(); exp.IsZero() || t.Before(exp) {
			exp = t
		}
		for _, data := range set.Data {
			if len(out) == maxDenials {
				return nil, exp, fmt.Errorf("more than %d NSEC and NSEC3 records", maxDenials)
			}
			d, err := dnssec.ParseDenial(set.Type, set.Name, data)
			if err != nil {
				return nil, exp, fmt.Errorf("%s: %w", set, err)
			}
			out = append(out, d)
		}
	}
	return out, exp, nil
}

// hop asks for name at zone z and judges the answer, without following
// aliases: that is up to the caller.
func (v *Validator) hop(z *Zone, name string, typ uint16) *Hop {
	h := &Hop{Name: name, Zone: z.Name, Status: z.Status, Reason: z.Reason}
	set := func(s Status, format string, a ...any) *Hop {
		h.Status, h.Reason = s, fmt.Sprintf(format, a...)
		return h
	}
	if z.Status == Bogus {
		h.Reason = "zone " + dnsmsg.Dotted(z.Name) + ": " + z.Reason
		return h
	}
	m, err := v.askBelow(z, name, typ)
	if err != nil {
		if z.Status == Indeterminate {
			return h
		}
		return set(Indeterminate, "no answer: %v", err)
	}
	h.Rcode = m.ExtendedRcodeName()
	sets, err := dnssec.Sets(m, m.Answers)
	if err != nil {
		return set(Bogus, "malformed answer: %v", err)
	}
	var found []*dnssec.RRset
	var dname *dnssec.RRset
	for _, s := range sets {
		if len(s.Data) == 0 {
			continue
		}
		if s.Type == dnsmsg.TypeDNAME && s.Name != name && dnsmsg.SubdomainOf(name, s.Name) {
			dname = s
		}
		if s.Name == name && (s.Type == typ || s.Type == dnsmsg.TypeCNAME || typ == dnsmsg.TypeANY) {
			found = append(found, s)
		}
	}
	if dname != nil {
		found = []*dnssec.RRset{dname} // the CNAME made from it is not signed
	}
	h.Sets = found
	for _, s := range found {
		for _, d := range s.Data {
			h.Records = append(h.Records, fmt.Sprintf("%s %d IN %s %s", dnsmsg.Dotted(s.Name), s.TTL, dnsmsg.TypeName(s.Type), dnsmsg.RDATAText(s.Type, d)))
		}
		if s.Type != typ && typ != dnsmsg.TypeANY && (s.Type == dnsmsg.TypeCNAME || s.Type == dnsmsg.TypeDNAME) {
			to, _, err := dnsmsg.DecodeName(s.Data[0], 0)
			if err != nil {
				return set(Bogus, "malformed alias: %v", err)
			}
			h.Alias, h.target = true, dnsmsg.LowerName(to)
			if s.Type == dnsmsg.TypeDNAME {
				h.target = strings.TrimSuffix(name, s.Name) + h.target
				if to == "." {
					h.target = strings.TrimSuffix(strings.TrimSuffix(name, s.Name), ".")
				}
			}
		}
	}
	if z.Status != Secure {
		return h
	}
	optOut := ""
	for _, s := range found {
		sig, err := v.verify(s, z)
		if err != nil {
			return set(fault(err), "%s: %v", s, err)
		}
		if t := sig.Expires(); h.Expires.IsZero() || t.Before(h.Expires) {
			h.Expires = t
		}
		set(Secure, "signed by key %s", sig)
		if w, ok := s.Expanded(sig); ok {
			ds, exp, err := v.denials(m, z)
			open := false
			if err == nil {
				open, err = dnssec.ProveExpansion(ds, name, w)
			}
			if err != nil {
				return set(fault(err), "the answer comes from the wildcard %s: %v", w, err)
			}
			if !exp.IsZero() && exp.Before(h.Expires) {
				h.Expires = exp // without the proof the answer is not good either
			}
			h.Wildcard = w
			set(Secure, "from the wildcard %s, signed by key %s", w, sig)
			if open {
				optOut = w
			}
		}
	}
	if optOut != "" {
		// An unsigned delegation may be there, and hide behind the wildcard.
		return set(Insecure, "from the wildcard %s, but the proof that the name does not exist allows unsigned names (opt-out)", optOut)
	}
	if len(found) > 0 {
		return h
	}
	proof, ds, exp, err := v.denial(m, z, name, typ)
	h.Denial, h.Expires = ds, exp
	switch nx := m.Rcode() == dnsmsg.RcodeNXDomain; {
	case err != nil:
		return set(fault(err), "the absence of the records is not proved: %v", err)
	// With opt-out, the proof about a DS does not say whether the name exists
	// (RFC 5155 section 6), so NXDOMAIN does not contradict it.
	case nx && !proof.NoName && !(typ == dnsmsg.TypeDS && proof.OptOut):
		return set(Bogus, "the server says NXDOMAIN but the proof (%s) says that the name exists", proof.Text)
	case proof.OptOut:
		return set(Insecure, "the proof (%s) allows unsigned names, so it does not settle it", proof.Text)
	case proof.NoName:
		return set(Secure, "it is proved that the name does not exist (%s)", proof.Text)
	}
	return set(Secure, "it is proved that there are no such records (%s)", proof.Text)
}

// askBelow asks the zone, or whoever serves name when the zone is only the
// first unsigned one above it.
func (v *Validator) askBelow(z *Zone, name string, typ uint16) (*dnsmsg.Message, error) {
	if z.Status == Secure {
		return v.ask(z.Name, name, typ)
	}
	labels := dnsmsg.Labels(name)
	n := len(labels)
	if typ == dnsmsg.TypeDS && n > 0 {
		n--
	}
	var first error
	for ; n >= len(dnsmsg.Labels(z.Name)); n-- {
		m, err := v.ask(ancestor(labels, n), name, typ)
		if err == nil {
			return m, nil
		}
		var none *iterate.NotDelegatedError
		if first == nil || errors.As(first, &none) {
			first = err
		}
		if !errors.As(err, &none) {
			break
		}
	}
	return nil, first
}
