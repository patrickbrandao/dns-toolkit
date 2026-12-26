// Package keys checks the DNSSEC keys of a zone: what is published, what the
// parent or a trust anchor vouches for, and when key files take effect.
package keys

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/validate"
	"dnstoolkit/internal/version"
)

const (
	groupKeys     = "Keys"
	groupParent   = "Parent"
	groupSync     = "CDS and CDNSKEY"
	groupAnchor   = "Trust anchor"
	groupCoverage = "Key files"
)

type check struct {
	ID, Group, Title string
	Ref              report.Ref
}

// citing is ck for a result that another section, or another level, is about.
func (ck check) citing(ref report.Ref) check { ck.Ref = ref; return ck }

// None of the checks is required: DNSSEC never affects the default exit code.
var (
	chkPresent    = check{"keys.present", groupKeys, "Zone has DNSKEY records", report.Must("RFC 4035 §2.1")}
	chkSame       = check{"keys.consistent", groupKeys, "Servers return the same keys", report.None("RFC 1034 §4.3.5")}
	chkFlags      = check{"keys.flags", groupKeys, "Flags and protocol are valid", report.Must("RFC 4034 §2.1.1, §2.1.2")}
	chkAlgorithms = check{"keys.algorithms", groupKeys, "Algorithms and sizes are up to date", report.Must("RFC 9904 §3, RFC 9905 §2")}
	chkSigned     = check{"keys.signed", groupKeys, "Key set is signed by a key of its own", report.Must("RFC 4035 §2.2")}
	chkRevoked    = check{"keys.revoked", groupKeys, "Revoked keys", report.None("RFC 5011 §2.1")}

	chkDS       = check{"ds.present", groupParent, "Parent has DS records", report.Should("RFC 4035 §2.4")}
	chkDSSame   = check{"ds.consistent", groupParent, "Parent servers return the same DS", report.None("RFC 1034 §4.3.5")}
	chkDSMatch  = check{"ds.match", groupParent, "DS matches a key that signs", report.Should("RFC 4035 §2.4, §5.2")}
	chkDSDigest = check{"ds.digest", groupParent, "DS uses a digest that is up to date", report.Must("RFC 9904 §4, RFC 9905 §2")}

	chkCDS       = check{"cds.valid", groupSync, "CDS and CDNSKEY agree with the keys", report.Must("RFC 7344 §4, §4.1")}
	chkCDSSame   = check{"cds.consistent", groupSync, "Every address of the servers returns the same CDS and CDNSKEY", report.Must("RFC 9975 §3.1")}
	chkCDSSigned = check{"cds.signed", groupSync, "Signed by a key that the DS vouches for", report.Must("RFC 7344 §4.1")}
	chkCDSState  = check{"cds.state", groupSync, "What the parent should do", report.None("RFC 7344 §4.1")}

	chkAnchor    = check{"anchor.match", groupAnchor, "Anchor vouches for a key that signs", report.Must("RFC 4035 §5")}
	chkAnchorNew = check{"anchor.new", groupAnchor, "Every signing key is in the anchor", report.None("RFC 5011 §2.2")}
	chkAnchorOld = check{"anchor.stale", groupAnchor, "Every anchor is still published", report.None("RFC 5011 §2.1")}

	chkCovered    = check{"coverage.signing", groupCoverage, "There is always a key to sign with", report.None("RFC 6781 §4.1")}
	chkPrepublish = check{"coverage.prepublish", groupCoverage, "Keys are published before they are used", report.None("RFC 7583 §3.2")}
	chkFiles      = check{"coverage.published", groupCoverage, "Published keys are those the files say", report.None("RFC 7583 §3.1")}

	checks = []check{chkPresent, chkSame, chkFlags, chkAlgorithms, chkSigned, chkRevoked, chkDS, chkDSSame, chkDSMatch, chkDSDigest,
		chkCDS, chkCDSSame, chkCDSSigned, chkCDSState, chkAnchor, chkAnchorNew, chkAnchorOld, chkCovered, chkPrepublish, chkFiles}
)

// Reply is what one server said.
type Reply struct {
	Server string
	Msg    *dnsmsg.Message
	Err    error
}

// Asker asks every server of a zone.
type Asker func(zone, name string, typ uint16) ([]Reply, error)

// Authoritative asks all the servers of the zone, found from the root.
func Authoritative(w *iterate.Walker) Asker {
	return func(zone, name string, typ uint16) ([]Reply, error) {
		cut := &iterate.Cut{Zone: "."}
		if zone != "." {
			var err error
			if cut, err = w.Find(zone); err != nil {
				return nil, err
			}
		}
		servers, err := w.Servers(cut, 0)
		if err != nil {
			return nil, err
		}
		out := make([]Reply, len(servers))
		pool.Run(len(servers), 16, func(i int) {
			// A Walker is not safe for concurrent use, but its Exchange is.
			m, _, err := w.Exchange(servers[i].Addr, "udp", client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
			if err == nil && !m.AA() {
				err = errors.New("the answer is not authoritative")
			}
			out[i] = reply(servers[i].String(), name, typ, m, err)
		})
		return out, nil
	}
}

// Resolver asks one recursive server, without its own validation.
func Resolver(srv answer.Server) Asker {
	return func(_, name string, typ uint16) ([]Reply, error) {
		q := query.Query{Name: name, Type: typ, Flags: dnsmsg.FlagRD | dnsmsg.FlagCD}
		q.OPT.DO = true
		r, err := query.Do(srv, q, query.Options{})
		return []Reply{reply(srv.String(), name, typ, r.Msg, err)}, nil
	}
}

func reply(server, name string, typ uint16, m *dnsmsg.Message, err error) Reply {
	r := Reply{Server: server, Msg: m}
	if errors.Is(err, iterate.ErrDeadline) {
		r.Err = err // fetch tells it from the faults of the server
	} else if err != nil {
		r.Err = errors.New(client.DescribeErr(err))
	} else if issues := m.ResponseIssues(name, typ); len(issues) > 0 {
		r.Err = errors.New("invalid response: " + strings.Join(issues, "; "))
	} else if m.Rcode() != dnsmsg.RcodeNoError && m.Rcode() != dnsmsg.RcodeNXDomain {
		r.Err = errors.New("the server answered " + m.ExtendedRcodeName())
	}
	return r
}

// Config is a run about one zone.
type Config struct {
	Zone   string
	Ask    Asker
	Anchor *validate.Anchor // compare the keys with it; nil for none
	Files  []File           // key files, for the coverage checks
	Period time.Duration    // how far ahead the files must cover
	// Digests are the types of the DS records to show. Default: 2 and 4, and only
	// 2 in what to give to the registry.
	Digests []uint8
	Now     time.Time
	Limit   *iterate.Limit // of the whole run, for Ask too; nil for none
}

// Info describes a published key.
type Info struct {
	Tag       uint16   `json:"tag"`
	Role      string   `json:"role"`
	Flags     uint16   `json:"flags"`
	Algorithm string   `json:"algorithm"`
	Bits      int      `json:"bits"`
	Revoked   bool     `json:"revoked,omitempty"`
	InParent  bool     `json:"in_parent"`
	Signs     bool     `json:"signs_key_set"`
	DS        []string `json:"ds"`
}

// Outcome is what was found besides the checks.
type Outcome struct {
	Keys []Info   `json:"keys"`
	DS   []string `json:"parent_ds"`
}

type run struct {
	cfg     Config
	zone    string
	r       *report.Report
	replies []Reply // the last ones
}

func (c *run) add(ck check, name string, st report.Status, format string, a ...any) {
	c.r.Add(report.Result{ID: ck.ID, Group: ck.Group, Check: ck.Title, Name: name, Status: st, Detail: fmt.Sprintf(format, a...), RFC: ck.Ref.RFC, Level: ck.Ref.Level})
}

// ask is Ask until the time is over: a hostile zone chooses how long it takes.
func (c *run) ask(zone, name string, typ uint16) ([]Reply, error) {
	if c.cfg.Limit.Over() {
		return nil, iterate.ErrDeadline
	}
	return c.cfg.Ask(zone, name, typ)
}

// fetch asks all servers and returns the most common set, comparing them.
func (c *run) fetch(zone string, typ uint16, same check) (set *dnssec.RRset, answered bool, err error) {
	replies, err := c.ask(zone, c.zone, typ)
	if err != nil {
		return nil, false, err
	}
	c.replies = replies
	type group struct {
		set     *dnssec.RRset
		servers []string
	}
	groups := map[string]*group{}
	var failed []string
	unasked := 0
	for _, r := range replies {
		if errors.Is(r.Err, iterate.ErrDeadline) {
			err = r.Err
			unasked++
			continue
		}
		if r.Err != nil {
			err = r.Err
			failed = append(failed, r.Server+": "+r.Err.Error())
			continue
		}
		sets, serr := dnssec.Sets(r.Msg, r.Msg.Answers)
		for _, s := range sets {
			for _, d := range s.Data {
				if s.Type == typ && serr == nil {
					serr = dnsmsg.CheckRDATA(typ, d)
				}
			}
		}
		if serr != nil {
			err = serr
			failed = append(failed, r.Server+": "+serr.Error())
			continue
		}
		found := &dnssec.RRset{Name: c.zone, Type: typ}
		for _, s := range sets {
			if s.Name == c.zone && s.Type == typ {
				found = s
			}
		}
		k := contents(found)
		if groups[k] == nil {
			groups[k] = &group{set: found}
		}
		groups[k].servers = append(groups[k].servers, r.Server)
	}
	if len(groups) == 0 {
		if err == nil {
			err = errors.New("no server to ask")
		}
		return nil, false, err
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := groups[keys[i]], groups[keys[j]]
		return len(a.servers) > len(b.servers) || len(a.servers) == len(b.servers) && keys[i] < keys[j]
	})
	best := groups[keys[0]]
	what := dnsmsg.TypeName(typ)
	switch {
	case len(groups) > 1:
		var others []string
		for _, k := range keys[1:] {
			others = append(others, fmt.Sprintf("%s: %s", strings.Join(groups[k].servers, ", "), tags(groups[k].set)))
		}
		c.add(same, what, report.StatusFail, "%d server(s) say %s, but %s", len(best.servers), tags(best.set), strings.Join(others, "; "))
	case len(failed) > 0:
		c.add(same, what, report.StatusWarn, "%s", strings.Join(failed, "; "))
	case unasked > 0:
		c.add(same, what, report.StatusSkip, "%d of %d servers not asked: %v", unasked, len(replies), iterate.ErrDeadline)
	case len(replies) == 1:
		c.add(same, what, report.StatusSkip, "only one server was asked")
	default:
		c.add(same, what, report.StatusPass, "%d servers: %s", len(replies), tags(best.set))
	}
	return best.set, true, nil
}

func contents(s *dnssec.RRset) string {
	var out []string
	for _, d := range s.Data {
		out = append(out, string(d))
	}
	sort.Strings(out)
	return strings.Join(out, "\x00|")
}

func tags(s *dnssec.RRset) string {
	if len(s.Data) == 0 {
		return "none"
	}
	var out []string
	for _, d := range s.Data {
		if s.Type == dnsmsg.TypeDS || s.Type == dnsmsg.TypeCDS {
			if len(d) > 3 {
				out = append(out, fmt.Sprintf("%d (digest %d)", int(d[0])<<8|int(d[1]), d[3]))
			}
		} else if k, err := dnssec.ParseKey(d); err == nil {
			out = append(out, fmt.Sprint(k.Tag))
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Run checks the keys of a zone.
func Run(cfg Config) (*report.Report, Outcome) {
	if cfg.Now.IsZero() {
		cfg.Now = time.Now()
	}
	start := time.Now()
	c := &run{cfg: cfg, zone: dnsmsg.LowerName(cfg.Zone)}
	c.r = &report.Report{Names: []string{dnsmsg.Dotted(c.zone)}, StartedAt: start, Mode: "keys", ToolVersion: version.Version,
		Labels: report.Labels{Title: "DNSSEC KEYS REPORT", Refs: "RFC 4034 · 4035 · 5011 · 7344 · 9904", Pass: "OK", Core: "WITH FAULTS", Fail: "WITH FAULTS"}}
	out := Outcome{Keys: []Info{}, DS: []string{}}
	if cfg.Ask != nil {
		c.online(&out)
	} else {
		c.coverage(nil)
	}
	c.r.Arrange(groupKeys, groupParent, groupSync, groupAnchor, groupCoverage)
	c.r.Duration = time.Since(start)
	c.r.Compute()
	return c.r, out
}

func (c *run) online(out *Outcome) {
	set, ok, err := c.fetch(c.zone, dnsmsg.TypeDNSKEY, chkSame)
	if !ok {
		c.add(chkPresent, "", report.StatusSkip, "%v", err)
		c.r.Inconclusive = "the keys of the zone could not be read: " + err.Error()
		return
	}
	why := notZone(c.replies, c.zone)
	var ds *dnssec.RRset
	if c.zone != "." {
		parent, err := c.parent()
		if err == nil {
			ds, ok, err = c.fetch(parent, dnsmsg.TypeDS, chkDSSame)
		}
		if err != nil {
			c.add(chkDS, "", report.StatusSkip, "%v", err)
		}
	}
	var keys []dnssec.Key
	for _, d := range set.Data {
		k, err := dnssec.ParseKey(d)
		if err != nil {
			c.add(chkFlags, "", report.StatusFail, "malformed DNSKEY")
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		switch {
		case ds != nil && len(ds.Data) > 0:
			c.add(chkPresent, "", report.StatusFail, "none, but the parent has a DS: resolvers that validate refuse the zone")
		case why != "":
			c.add(chkPresent, "", report.StatusSkip, "%s", why)
			c.r.Inconclusive = why
		default:
			c.add(chkPresent, "", report.StatusInfo, "the zone is not signed")
		}
		c.coverage(keys)
		return
	}
	c.add(chkPresent, "", report.StatusPass, "%s", validate.KeyList(keys))
	c.keyChecks(keys)

	signing := c.signing(set, keys)
	inParent := c.parentChecks(ds, keys, signing)
	c.sync(ds, keys)
	c.anchorChecks(keys, signing)
	c.coverage(keys)
	if ds != nil {
		for _, d := range ds.Data {
			out.DS = append(out.DS, dnsmsg.RDATAText(dnsmsg.TypeDS, d))
		}
	}
	digests := c.cfg.Digests
	if len(digests) == 0 {
		digests = []uint8{2, 4}
	}
	for _, k := range keys {
		out.Keys = append(out.Keys, Info{Tag: k.Tag, Role: Role(k), Flags: k.Flags, Algorithm: dnsmsg.AlgorithmName(k.Algorithm), Bits: k.Bits(),
			Revoked: k.Revoked(), InParent: inParent[k.Tag], Signs: signing[k.Tag], DS: DS(c.zone, k, digests...)})
	}
}

// notZone explains why the name cannot have keys, from the answers about them;
// empty when it is a zone, or may be one.
func notZone(replies []Reply, zone string) string {
	for _, r := range replies {
		if r.Err != nil {
			continue
		}
		if r.Msg.Rcode() == dnsmsg.RcodeNXDomain {
			return "the name does not exist"
		}
		for _, rr := range r.Msg.Authorities {
			if rr.Type == dnsmsg.TypeSOA && !dnsmsg.EqualName(rr.Name, zone) {
				return "it is not a zone: the answer comes from zone " + dnsmsg.Dotted(rr.Name)
			}
		}
	}
	return ""
}

// parent is the zone that has the DS.
func (c *run) parent() (string, error) {
	labels := dnsmsg.Labels(c.zone)
	// The closest ancestor with an SOA at its top is the parent.
	for n := len(labels) - 1; n > 0; n-- {
		name := strings.Join(labels[len(labels)-n:], ".")
		replies, err := c.ask(name, name, dnsmsg.TypeSOA)
		var none *iterate.NotDelegatedError
		if errors.As(err, &none) {
			continue
		}
		if err != nil {
			return "", err
		}
		for _, r := range replies {
			if r.Err != nil {
				continue
			}
			for _, rr := range r.Msg.Answers {
				if rr.Type == dnsmsg.TypeSOA && dnsmsg.EqualName(rr.Name, name) {
					return name, nil
				}
			}
		}
	}
	return ".", nil
}

func (c *run) keyChecks(keys []dnssec.Key) {
	var bad, weak, revoked []string
	tag := map[string]int{}
	for _, k := range keys {
		if k.Protocol != 3 {
			bad = append(bad, fmt.Sprintf("key %s has protocol %d instead of 3", k, k.Protocol))
		}
		if k.Flags&dnssec.FlagZone == 0 {
			bad = append(bad, fmt.Sprintf("key %s is not a zone key (flags %d)", k, k.Flags))
		}
		if tag[k.String()]++; tag[k.String()] == 2 {
			weak = append(weak, fmt.Sprintf("two keys have the tag %s", k))
		}
		if k.Revoked() {
			revoked = append(revoked, k.String())
		} else if w := validate.WeakKey(k); w != "" {
			weak = append(weak, w)
		}
	}
	if len(bad) > 0 {
		c.add(chkFlags, "", report.StatusFail, "%s", strings.Join(bad, "; "))
	} else {
		c.add(chkFlags, "", report.StatusPass, "%s", plural(len(keys), "key", "keys"))
	}
	if len(weak) > 0 {
		ck := chkAlgorithms
		if !slices.ContainsFunc(keys, func(k dnssec.Key) bool { return !k.Revoked() && validate.WeakAlgorithm(k) }) {
			ck = ck.citing(validate.KeySizeRef)
		}
		c.add(ck, "", report.StatusWarn, "%s", strings.Join(weak, "; "))
	} else {
		c.add(chkAlgorithms, "", report.StatusPass, "")
	}
	if len(revoked) > 0 {
		c.add(chkRevoked, "", report.StatusInfo, "%s: being withdrawn", strings.Join(revoked, ", "))
	}
}

// signing returns the tags of the keys whose signature of the key set is good.
func (c *run) signing(set *dnssec.RRset, keys []dnssec.Key) map[uint16]bool {
	good := map[uint16]bool{}
	var names, faults, unknown []string
	tries := 0
	for _, sig := range set.Sigs {
		err := errors.New("the zone does not have that key")
		var by dnssec.Key
		for _, k := range keys {
			if k.Tag != sig.Tag || k.Algorithm != sig.Algorithm {
				continue
			}
			by = k
			if err = sig.CheckTime(c.cfg.Now); err == nil {
				if tries++; tries > dnssec.MaxVerify {
					err = dnssec.ErrTooMany
					break
				}
				err = set.Verify(sig, k)
			}
			if err == nil {
				break
			}
		}
		if errors.Is(err, dnssec.ErrUnsupported) {
			unknown = append(unknown, fmt.Sprintf("signature of key %d not verified: %v", sig.Tag, err))
		} else if err != nil {
			faults = append(faults, fmt.Sprintf("signature of key %s: %v", sig, err))
		} else if !good[by.Tag] {
			good[by.Tag] = true
			names = append(names, fmt.Sprintf("%s until %s", by, sig.Expires().Format(time.RFC3339)))
		}
	}
	switch {
	case len(set.Sigs) == 0:
		c.add(chkSigned, "", report.StatusFail, "the key set is not signed")
	case len(names)+len(faults) == 0:
		c.add(chkSigned, "", report.StatusSkip, "%s", strings.Join(unknown, "; "))
	case len(names) == 0:
		c.add(chkSigned, "", report.StatusFail, "%s", strings.Join(append(faults, unknown...), "; "))
	case len(faults) > 0:
		// The section asks for one good signature, and there is one.
		c.add(chkSigned.citing(report.None("RFC 4035 §2.2")), "", report.StatusWarn, "%s; %s", strings.Join(names, ", "), strings.Join(append(faults, unknown...), "; "))
	default:
		c.add(chkSigned, "", report.StatusPass, "%s", strings.Join(append(names, unknown...), "; "))
	}
	return good
}

func (c *run) parentChecks(ds *dnssec.RRset, keys []dnssec.Key, signing map[uint16]bool) map[uint16]bool {
	in := map[uint16]bool{}
	if ds == nil {
		return in
	}
	if len(ds.Data) == 0 {
		c.add(chkDS, "", report.StatusWarn, "none: the zone is signed but nobody can prove it; these are the records to give to the parent's registry: %s",
			strings.Join(c.wanted(keys), " / "))
		return in
	}
	c.add(chkDS, "", report.StatusPass, "%s", tags(ds))
	usable, unknown := false, false
	active := dnssec.ActiveDS(ds.Data)
	for _, d := range ds.Data {
		name := fmt.Sprintf("DS %d, digest %d", int(d[0])<<8|int(d[1]), d[3])
		found := false
		for _, k := range keys {
			ok, known := dnsmsg.DSMatches(c.zone, d, k.Raw)
			if !known {
				c.add(chkDSMatch, name, report.StatusSkip, "the digest type is not supported here")
				found, unknown = true, true
				break
			}
			if !ok {
				continue
			}
			found = true
			in[k.Tag] = true
			switch {
			case k.Revoked():
				c.add(chkDSMatch, name, report.StatusFail, "key %s is revoked", k)
			case !signing[k.Tag] && !k.Verifiable():
				unknown = true
				c.add(chkDSMatch, name, report.StatusSkip, "key %s, but whether it signs cannot be verified: its algorithm or exponent is not supported here", k)
			case !signing[k.Tag]:
				c.add(chkDSMatch, name, report.StatusWarn, "key %s does not sign the key set", k)
			default:
				usable = usable || slices.ContainsFunc(active, func(x []byte) bool { return bytes.Equal(x, d) })
				c.add(chkDSMatch, name, report.StatusPass, "key %s", k)
			}
			break
		}
		if !found {
			c.add(chkDSMatch, name, report.StatusWarn, "no key of the zone matches it")
		}
	}
	switch {
	case usable:
	case unknown:
		c.add(chkDSMatch, "", report.StatusSkip, "no DS could be followed to a key that signs the key set with what is supported here")
	default:
		c.add(chkDSMatch, "", report.StatusFail, "no DS leads to a key that signs the key set: resolvers that validate refuse the zone")
	}
	if w := validate.WeakDS(ds.Data); w != "" {
		c.add(chkDSDigest, "", report.StatusWarn, "%s", w)
	} else {
		old := false
		for _, d := range ds.Data {
			old = old || d[3] == 1
		}
		if old {
			c.add(chkDSDigest, "", report.StatusInfo, "there is also a SHA-1 digest, which can be removed")
		} else {
			c.add(chkDSDigest, "", report.StatusPass, "")
		}
	}
	return in
}

// wanted are the DS records of the keys that should be in the parent.
func (c *run) wanted(keys []dnssec.Key) []string {
	digests := c.cfg.Digests
	if len(digests) == 0 {
		digests = []uint8{2}
	}
	var out []string
	for _, k := range keys {
		if k.SEP() && !k.Revoked() {
			out = append(out, DS(c.zone, k, digests...)...)
		}
	}
	if len(out) == 0 {
		for _, k := range keys {
			out = append(out, DS(c.zone, k, digests...)...)
		}
	}
	return out
}

func (c *run) sync(ds *dnssec.RRset, keys []dnssec.Key) {
	cds, _, err1 := c.fetch(c.zone, dnsmsg.TypeCDS, chkCDSSame)
	ck, _, err2 := c.fetch(c.zone, dnsmsg.TypeCDNSKEY, chkCDSSame)
	if err1 != nil || err2 != nil {
		if errors.Is(err1, iterate.ErrDeadline) {
			err2 = nil // the same
		}
		c.add(chkCDS, "", report.StatusSkip, "%v", errors.Join(err1, err2))
		return
	}
	if len(cds.Data)+len(ck.Data) == 0 {
		c.add(chkCDSState, "", report.StatusInfo, "the zone does not ask for anything: it has no CDS nor CDNSKEY")
		return
	}
	// The rules of RFC 8078 section 4: one record with these values asks the
	// parent to remove the DS.
	remove := len(cds.Data) == 1 && bytes.Equal(cds.Data[0], []byte{0, 0, 0, 0, 0}) || len(ck.Data) == 1 && bytes.Equal(ck.Data[0], []byte{0, 0, 3, 0, 0})
	c.syncSigned(cds, ck, ds, keys)
	if remove {
		if ds != nil && len(ds.Data) == 0 {
			c.add(chkCDSState, "", report.StatusPass, "the DS was to be removed, and it was")
		} else {
			c.add(chkCDSState, "", report.StatusWarn, "the zone asks for its DS to be removed (RFC 8078 section 4)")
		}
		return
	}
	var faults []string
	wanted := map[uint16]bool{}
	for _, d := range cds.Data {
		if len(d) < 4 {
			continue
		}
		tag, ok := uint16(d[0])<<8|uint16(d[1]), false
		for _, k := range keys {
			match, known := dnsmsg.DSMatches(c.zone, d, k.Raw)
			ok = ok || match || !known
		}
		wanted[tag] = true
		if !ok {
			faults = append(faults, fmt.Sprintf("CDS %d matches no key", tag))
		}
	}
	fromKeys := map[uint16]bool{}
	for _, d := range ck.Data {
		k, err := dnssec.ParseKey(d)
		if err != nil {
			faults = append(faults, "malformed CDNSKEY")
			continue
		}
		fromKeys[k.Tag] = true
		found := false
		for _, other := range keys {
			found = found || bytes.Equal(other.Raw, d)
		}
		if !found {
			faults = append(faults, fmt.Sprintf("CDNSKEY %d is not a key of the zone", k.Tag))
		}
	}
	if len(cds.Data) > 0 && len(ck.Data) > 0 && fmt.Sprint(wanted) != fmt.Sprint(fromKeys) {
		faults = append(faults, fmt.Sprintf("CDS (%s) and CDNSKEY (%s) are about different keys", tags(cds), tags(ck)))
	}
	if len(cds.Data) == 0 {
		wanted = fromKeys
	}
	if len(faults) > 0 {
		c.add(chkCDS, "", report.StatusFail, "%s", strings.Join(faults, "; "))
	} else {
		c.add(chkCDS, "", report.StatusPass, "CDS: %s; CDNSKEY: %s", tags(cds), tags(ck))
	}
	if ds == nil {
		return
	}
	have := map[uint16]bool{}
	for _, d := range ds.Data {
		have[uint16(d[0])<<8|uint16(d[1])] = true
	}
	same := fmt.Sprint(wanted) == fmt.Sprint(have)
	if same && len(cds.Data) > 0 {
		// Compare the records too, only for digests that the zone publishes.
		same = contents(cds) == contents(ds)
	}
	switch {
	case same:
		c.add(chkCDSState, "", report.StatusPass, "nothing: the DS is what the zone asks for")
	case fmt.Sprint(wanted) == fmt.Sprint(have):
		c.add(chkCDSState, "", report.StatusInfo, "the keys are the same, with other digests: the parent has %s, the zone asks for %s", tags(ds), tags(cds))
	default:
		c.add(chkCDSState, "", report.StatusWarn, "change the DS from %s to %s", list(have), list(wanted))
	}
}

func list(tags map[uint16]bool) string {
	var out []int
	for t := range tags {
		out = append(out, int(t))
	}
	sort.Ints(out)
	if len(out) == 0 {
		return "none"
	}
	return strings.Trim(fmt.Sprint(out), "[]")
}

func (c *run) syncSigned(cds, ck, ds *dnssec.RRset, keys []dnssec.Key) {
	for _, set := range []*dnssec.RRset{cds, ck} {
		if len(set.Data) == 0 {
			continue
		}
		name := dnsmsg.TypeName(set.Type)
		var last error = errors.New("not signed")
		good, vouched, maybe, unknown := false, false, false, false
		tries := 0
		for _, sig := range set.Sigs {
			for _, k := range keys {
				if k.Tag != sig.Tag || k.Algorithm != sig.Algorithm {
					continue
				}
				if err := sig.CheckTime(c.cfg.Now); err != nil {
					last = err
					continue
				}
				if tries++; tries > dnssec.MaxVerify {
					last = dnssec.ErrTooMany
					break
				}
				if err := set.Verify(sig, k); errors.Is(err, dnssec.ErrUnsupported) {
					unknown = true
					continue
				} else if err != nil {
					last = err
					continue
				}
				good = true
				if ds != nil {
					for _, d := range dnssec.ActiveDS(ds.Data) {
						ok, _ := dnsmsg.DSMatches(c.zone, d, k.Raw)
						vouched = vouched || ok
					}
					maybe = maybe || dnssec.MayVouch(ds.Data, k)
				}
			}
		}
		switch {
		case !good && unknown:
			c.add(chkCDSSigned, name, report.StatusSkip, "the algorithm of the signature is not supported here")
		case !good:
			c.add(chkCDSSigned, name, report.StatusFail, "%v", last)
		case !vouched && maybe:
			c.add(chkCDSSigned, name, report.StatusSkip, "signed, but the digest of the DS is not supported here")
		case !vouched && ds != nil && len(ds.Data) > 0:
			c.add(chkCDSSigned, name, report.StatusWarn, "signed, but not by a key that the DS vouches for: the parent must ignore it")
		default:
			c.add(chkCDSSigned, name, report.StatusPass, "")
		}
	}
}

func (c *run) anchorChecks(keys []dnssec.Key, signing map[uint16]bool) {
	a := c.cfg.Anchor
	if a == nil {
		return
	}
	var good, fresh, unknown, revoked []string
	present := map[uint16]bool{}
	for _, k := range keys {
		// Revoking a key changes its tag, so revoked keys never match a DS.
		present[k.Tag] = true
		if k.Revoked() {
			raw := append([]byte(nil), k.Raw...)
			raw[1] &^= dnssec.FlagRevoke
			if was, err := dnssec.ParseKey(raw); err == nil && a.Matches(was) {
				present[was.Tag] = true
				revoked = append(revoked, fmt.Sprintf("%d (now %d)", was.Tag, k.Tag))
			}
		}
		switch {
		case a.Matches(k) && signing[k.Tag] && !k.Revoked():
			good = append(good, k.String())
		case a.Matches(k) && !k.Verifiable() && !k.Revoked(), !a.Matches(k) && dnssec.MayVouch(a.DS, k) && !k.Revoked():
			unknown = append(unknown, k.String())
		case !a.Matches(k) && k.SEP() && !k.Revoked():
			fresh = append(fresh, k.String())
		}
	}
	if len(good) == 0 && len(unknown) > 0 {
		c.add(chkAnchor, "", report.StatusSkip, "%s, but it cannot be verified: an algorithm, exponent or digest is not supported here", strings.Join(unknown, ", "))
	} else if len(good) == 0 {
		c.add(chkAnchor, "", report.StatusFail, "no key that signs the key set matches the anchor (%s): update it", tagList(a.Tags()))
	} else {
		c.add(chkAnchor, "", report.StatusPass, "%s", strings.Join(good, ", "))
	}
	if len(fresh) > 0 {
		c.add(chkAnchorNew, "", report.StatusWarn, "%s: a rollover may be under way, and the anchor will need it", strings.Join(fresh, ", "))
	} else {
		c.add(chkAnchorNew, "", report.StatusPass, "")
	}
	var gone []uint16
	for _, t := range a.Tags() {
		if !present[t] {
			gone = append(gone, t)
		}
	}
	var old []string
	if len(revoked) > 0 {
		old = append(old, "the zone revoked "+strings.Join(revoked, ", ")+": take it out of the anchor; resolvers that follow RFC 5011 do it alone")
	}
	if len(gone) > 0 {
		old = append(old, "the zone does not publish "+tagList(gone))
	}
	if len(old) > 0 {
		c.add(chkAnchorOld, "", report.StatusInfo, "%s", strings.Join(old, "; "))
	} else {
		c.add(chkAnchorOld, "", report.StatusPass, "")
	}
}

func tagList(tags []uint16) string {
	seen := map[uint16]bool{}
	for _, t := range tags {
		seen[t] = true
	}
	return list(seen)
}

// Role is what a key signs: with SEP, the key set.
func Role(k dnssec.Key) string {
	if k.SEP() {
		return "KSK"
	}
	return "ZSK"
}

// DS writes the DS records of a key with the digests given.
func DS(zone string, k dnssec.Key, digests ...uint8) []string {
	out := []string{}
	for _, t := range digests {
		if d, ok := dnsmsg.DSDigest(zone, k.Raw, t); ok {
			out = append(out, fmt.Sprintf("%d %d %d %X", k.Tag, k.Algorithm, t, d))
		}
	}
	return out
}
