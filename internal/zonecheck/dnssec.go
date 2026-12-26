package zonecheck

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/validate"
)

func (c *run) dnssec() {
	signatures := 0
	for _, s := range c.sets {
		signatures += len(s.Sigs)
	}
	raw := c.get(c.zone, dnsmsg.TypeDNSKEY)
	if signatures == 0 && len(raw) == 0 {
		c.add(chkSigned, "", report.StatusInfo, "it is not")
		return
	}
	var bad, weak issues
	var keys []dnssec.Key
	algs := map[uint8]bool{}
	for _, n := range c.names {
		if n != c.zone && len(c.get(n, dnsmsg.TypeDNSKEY)) > 0 {
			bad.add("%s has DNSKEY, but it is not the top of the zone", n)
		}
	}
	for _, d := range raw {
		k, err := dnssec.ParseKey(d)
		if err != nil {
			bad.add("malformed key")
			continue
		}
		if k.Protocol != 3 || k.Flags&dnssec.FlagZone == 0 {
			bad.add("key %s has flags %d and protocol %d", k, k.Flags, k.Protocol)
			continue
		}
		keys = append(keys, k)
		if !k.Revoked() {
			algs[k.Algorithm] = true
			if w := validate.WeakKey(k); w != "" {
				weak.add("%s", w)
			}
		}
	}
	if len(raw) == 0 {
		bad.add("the zone has signatures but no DNSKEY")
	}
	c.add(chkSigned, "", report.StatusPass, "%d signatures", signatures)
	c.settle(chkKeys, report.StatusFail, bad, validate.KeyList(keys))
	algorithms := chkAlgorithms
	if weak.count > 0 && !slices.ContainsFunc(keys, func(k dnssec.Key) bool { return !k.Revoked() && validate.WeakAlgorithm(k) }) {
		algorithms = algorithms.citing(validate.KeySizeRef)
	}
	c.settle(algorithms, report.StatusWarn, weak, "")
	c.signatures(keys, algs)
	c.entry(keys)
	c.stray()
	c.denial()
	c.delegations()
}

// signable reports whether the set must be signed.
func (c *run) signable(s *dnssec.RRset) bool {
	return !c.hidden(s.Name) && (!c.cuts[s.Name] || s.Type == dnsmsg.TypeDS || s.Type == dnsmsg.TypeNSEC)
}

func (c *run) signatures(keys []dnssec.Key, algs map[uint8]bool) {
	type outcome struct {
		faults, unsupported []string
		ttl                 string
		until               time.Time
	}
	var todo []*dnssec.RRset
	for _, s := range c.sets {
		if len(s.Data) > 0 && c.signable(s) {
			todo = append(todo, s)
		}
	}
	results := make([]outcome, len(todo))
	pool.Run(len(todo), runtime.GOMAXPROCS(0), func(i int) {
		s, o := todo[i], &results[i]
		good := map[uint8]bool{}
		for _, sig := range s.Sigs {
			if sig.Signer != c.zone {
				o.faults = append(o.faults, fmt.Sprintf("%s: signed by %s", s, dnsmsg.Dotted(sig.Signer)))
				continue
			}
			if sig.OrigTTL != s.TTL || sig.TTL != s.TTL {
				o.ttl = fmt.Sprintf("%s: TTL %d, signature %d, original %d", s, s.TTL, sig.TTL, sig.OrigTTL)
			}
			err := fmt.Errorf("the zone does not have key %s", sig)
			for _, k := range keys {
				if k.Tag == sig.Tag && k.Algorithm == sig.Algorithm {
					if err = s.Verify(sig, k); err == nil {
						break
					}
				}
			}
			if errors.Is(err, dnssec.ErrUnsupported) || err != nil && !dnssec.Supported(sig.Algorithm) {
				o.unsupported = append(o.unsupported, dnsmsg.AlgorithmName(sig.Algorithm))
				good[sig.Algorithm] = true // it cannot be judged
				continue
			}
			if err == nil {
				err = sig.CheckTime(c.cfg.Now)
			}
			if err != nil {
				o.faults = append(o.faults, fmt.Sprintf("%s, key %s: %v", s, sig, err))
				continue
			}
			good[sig.Algorithm] = true
			if e := sig.Expires(); o.until.IsZero() || e.Before(o.until) {
				o.until = e
			}
		}
		for a := range algs {
			if !good[a] && len(o.faults) == 0 {
				o.faults = append(o.faults, fmt.Sprintf("%s: no signature with %s", s, dnsmsg.AlgorithmName(a)))
			}
		}
	})
	var bad, ttl issues
	unsupported := map[string]bool{}
	var until time.Time
	first := ""
	for i, o := range results {
		for _, f := range o.faults {
			bad.add("%s", f)
		}
		if o.ttl != "" {
			ttl.add("%s", o.ttl)
		}
		for _, u := range o.unsupported {
			unsupported[u] = true
		}
		if !o.until.IsZero() && (until.IsZero() || o.until.Before(until)) {
			until, first = o.until, todo[i].String()
		}
	}
	c.settle(chkSigs, report.StatusFail, bad, fmt.Sprintf("%d sets", len(todo)))
	for u := range unsupported {
		c.add(chkSigs, u, report.StatusSkip, "there are signatures with this algorithm that cannot be verified here")
	}
	c.settle(chkSigTTL, report.StatusFail, ttl, "")
	if until.IsZero() {
		return
	}
	left := until.Sub(c.cfg.Now)
	st := report.StatusInfo
	if c.cfg.Expires > 0 {
		st = report.StatusPass
		if left < c.cfg.Expires {
			st = report.StatusWarn
		}
	}
	c.add(chkExpires, "", st, "the first, of %s, ends on %s, in %s", first, until.Format(time.RFC3339), validate.Span(left))
}

// signs reports whether the set of the zone has a signature made with the key.
// Whether it is good is up to signatures.
func signs(set *dnssec.RRset, zone string, k dnssec.Key) bool {
	return slices.ContainsFunc(set.Sigs, func(sig dnssec.Sig) bool {
		return sig.Signer == zone && sig.Tag == k.Tag && sig.Algorithm == k.Algorithm
	})
}

// entry looks for a key-signing key that signs the key set. Validators enter the
// zone through the key in the DS of the parent, usually one with the SEP flag, but
// the flag is only a hint: without the DS, this is no more than a warning.
func (c *run) entry(keys []dnssec.Key) {
	set := c.at[c.zone][dnsmsg.TypeDNSKEY]
	if len(keys) == 0 || len(set.Sigs) == 0 {
		return // other checks say so
	}
	var signing, idle []dnssec.Key
	for _, k := range keys {
		switch {
		case !k.SEP() || k.Revoked():
		case signs(set, c.zone, k):
			signing = append(signing, k)
		default:
			idle = append(idle, k)
		}
	}
	switch {
	case len(signing) > 0:
		c.add(chkEntry, "", report.StatusPass, "%s", validate.KeyList(signing))
	case len(idle) > 0:
		c.add(chkEntry, "", report.StatusWarn, "the key set is not signed by %s: if the DS of the parent is of such a key, resolvers that validate refuse the zone", validate.KeyList(idle))
	default:
		c.add(chkEntry, "", report.StatusInfo, "no key in use has the SEP flag")
	}
}

func (c *run) stray() {
	var bad issues
	for _, s := range c.sets {
		switch {
		case len(s.Data) == 0 && s.Type == dnsmsg.TypeRRSIG:
			bad.add("%s: a signature of signatures", s.Name)
		case len(s.Data) == 0:
			bad.add("%s: a signature without records", s)
		case !c.signable(s) && len(s.Sigs) > 0:
			bad.add("%s: signed, but it does not belong to the zone", s)
		case c.hidden(s.Name) && (s.Type == dnsmsg.TypeNSEC || s.Type == dnsmsg.TypeDS):
			bad.add("%s, below a delegation", s)
		case s.Type == dnsmsg.TypeDS && !c.cuts[s.Name]:
			bad.add("%s, where there is no delegation", s)
		case s.Type == dnsmsg.TypeNSEC && len(s.Data) > 1:
			bad.add("%s: %d records", s, len(s.Data))
		}
	}
	for _, n := range c.names {
		data := 0
		for typ, s := range c.at[n] {
			if len(s.Data) > 0 && typ != dnsmsg.TypeNSEC {
				data++
			}
		}
		if data == 0 && len(c.get(n, dnsmsg.TypeNSEC)) > 0 {
			bad.add("%s has nothing but its NSEC", n)
		}
	}
	c.settle(chkStray, report.StatusWarn, bad, "")
}

// expected are the types that the bitmap of a name must have.
func (c *run) expected(name string, nsec3 bool) map[uint16]bool {
	out := map[uint16]bool{}
	signed := false
	for typ, s := range c.at[name] {
		if len(s.Data) == 0 || c.cuts[name] && typ != dnsmsg.TypeNS && typ != dnsmsg.TypeDS && typ != dnsmsg.TypeNSEC || typ == dnsmsg.TypeNSEC3 {
			continue
		}
		out[typ] = true
		signed = signed || c.signable(s)
	}
	if signed || !nsec3 {
		out[dnsmsg.TypeRRSIG] = true
	}
	return out
}

func difference(want, got map[uint16]bool) string {
	var out []string
	for t := range want {
		if !got[t] {
			out = append(out, "lacks "+dnsmsg.TypeName(t))
		}
	}
	for t := range got {
		if !want[t] {
			out = append(out, "has "+dnsmsg.TypeName(t)+" too many")
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func (c *run) denial() {
	var bad, ttl issues
	var nsec, nsec3 []dnssec.Denial
	negative := uint32(0)
	if c.soa != nil {
		negative = c.soa.Minimum
		if t := c.at[c.zone][dnsmsg.TypeSOA].TTL; t < negative {
			negative = t
		}
	}
	for _, s := range c.sets {
		if s.Type != dnsmsg.TypeNSEC && s.Type != dnsmsg.TypeNSEC3 || c.hidden(s.Name) {
			continue
		}
		if c.soa != nil && len(s.Data) > 0 && s.TTL != negative && s.TTL != c.soa.Minimum {
			ttl.add("%s: %d instead of %d", s, s.TTL, negative)
		}
		for _, d := range s.Data {
			den, err := dnssec.ParseDenial(s.Type, s.Name, d)
			if err != nil {
				bad.add("%s: %v", s, err)
			} else if s.Type == dnsmsg.TypeNSEC {
				nsec = append(nsec, den)
			} else {
				nsec3 = append(nsec3, den)
			}
		}
	}
	params := c.get(c.zone, dnsmsg.TypeNSEC3PARAM)
	switch {
	case len(nsec) == 0 && len(nsec3) == 0:
		bad.add("there are no NSEC nor NSEC3 records")
	case len(params) > 0:
		// Records of other chains may be there during a change.
		c.nsec3(nsec3, params[0], &bad)
	case len(nsec) > 0:
		c.nsec(nsec, &bad)
	default:
		bad.add("there are NSEC3 records but no NSEC3PARAM")
	}
	kind := fmt.Sprintf("%d NSEC records", len(nsec))
	if len(params) > 0 {
		kind = fmt.Sprintf("%d NSEC3 records", len(nsec3))
	}
	c.settle(chkChain, report.StatusFail, bad, kind)
	c.settle(chkDenialTTL, report.StatusWarn, ttl, "")
	if len(params) > 0 {
		p := params[0]
		if n, salt := binary.BigEndian.Uint16(p[2:]), p[4]; n > 0 || salt > 0 {
			c.add(chkNSEC3.citing(validate.NSEC3Ref(n)), "", report.StatusWarn, "%d iterations, %d bytes of salt; resolvers may treat the zone as unsigned", n, salt)
		} else {
			c.add(chkNSEC3, "", report.StatusPass, "")
		}
	}
}

func (c *run) nsec(ds []dnssec.Denial, bad *issues) {
	by := map[string]dnssec.Denial{}
	for _, d := range ds {
		by[d.Owner] = d
	}
	var names []string
	for _, n := range c.names {
		if !c.hidden(n) && len(c.expected(n, true)) > 0 {
			names = append(names, n)
		}
	}
	for i, n := range names {
		d, ok := by[n]
		if !ok {
			bad.add("%s has no NSEC", n)
			continue
		}
		if next := names[(i+1)%len(names)]; d.Next != next {
			bad.add("the NSEC of %s leads to %s instead of %s", n, d.Next, next)
		}
		if diff := difference(c.expected(n, false), d.Types); diff != "" {
			bad.add("the NSEC of %s %s", n, diff)
		}
	}
}

func (c *run) nsec3(all []dnssec.Denial, param []byte, bad *issues) {
	if len(param) < 5 || len(param) < 5+int(param[4]) {
		bad.add("malformed NSEC3PARAM")
		return
	}
	alg, iterations, salt := param[0], binary.BigEndian.Uint16(param[2:]), param[5:5+int(param[4])]
	if alg != 1 || iterations > dnssec.MaxIterations {
		bad.add("hash algorithm %d with %d iterations cannot be checked", alg, iterations)
		return
	}
	var chain []dnssec.Denial
	for _, d := range all {
		if d.Algorithm == alg && d.Iterations == iterations && bytes.Equal(d.Salt, salt) {
			chain = append(chain, d)
		}
	}
	sort.Slice(chain, func(i, j int) bool { return bytes.Compare(chain[i].Hash, chain[j].Hash) < 0 })
	by := map[string]int{}
	for i, d := range chain {
		by[string(d.Hash)] = i
		if next := chain[(i+1)%len(chain)]; !bytes.Equal(d.NextHash, next.Hash) {
			bad.add("the NSEC3 %s does not lead to the next one", d.Owner)
		}
	}
	// Names without data between the zone and the existing ones count too.
	type want struct {
		types    map[uint16]bool
		optional bool // may be left out with opt-out
	}
	wants := map[string]want{}
	for _, n := range c.names {
		if c.hidden(n) || len(c.at[n]) == 1 && len(c.get(n, dnsmsg.TypeNSEC3)) > 0 {
			continue
		}
		types := c.expected(n, true)
		if len(types) == 0 {
			continue
		}
		optional := c.cuts[n] && !types[dnsmsg.TypeDS]
		wants[n] = want{types, optional}
		labels := dnsmsg.Labels(n)
		for i := 1; i < len(labels)-len(dnsmsg.Labels(c.zone)); i++ {
			parent := strings.Join(labels[i:], ".")
			if len(c.at[parent]) == 0 {
				if w, ok := wants[parent]; !ok || w.optional {
					wants[parent] = want{map[uint16]bool{}, optional}
				}
			}
		}
	}
	names := make([]string, 0, len(wants))
	for n := range wants {
		names = append(names, n)
	}
	sort.Strings(names)
	known := map[int]bool{}
	for _, n := range names {
		w := wants[n]
		h, err := dnssec.NSEC3Hash(n, salt, iterations)
		if err != nil {
			bad.add("%s: %v", n, err)
			continue
		}
		i, ok := by[string(h)]
		if ok {
			known[i] = true
			if diff := difference(w.types, chain[i].Types); diff != "" {
				bad.add("the NSEC3 of %s %s", n, diff)
			}
			continue
		}
		covered := false
		if w.optional && len(chain) > 0 {
			at := sort.Search(len(chain), func(i int) bool { return bytes.Compare(chain[i].Hash, h) > 0 })
			covered = chain[(at+len(chain)-1)%len(chain)].OptOut
		}
		if !covered {
			bad.add("%s has no NSEC3", n)
		}
	}
	for i, d := range chain {
		if !known[i] {
			bad.add("the NSEC3 %s is of no name of the zone", d.Owner)
		}
	}
}

func (c *run) delegations() {
	with, total := 0, 0
	var bad issues
	for _, n := range c.names {
		if !c.cuts[n] || c.hidden(n) {
			continue
		}
		total++
		ds := c.get(n, dnsmsg.TypeDS)
		if len(ds) > 0 {
			with++
			if w := validate.WeakDS(ds); w != "" {
				bad.add("%s: %s", n, w)
			}
		}
	}
	if total == 0 {
		return
	}
	if bad.count > 0 {
		c.add(chkDS.citing(report.Must("RFC 9904 §4, RFC 9905 §2")), "", report.StatusWarn, "%d of %d have DS; %s", with, total, bad.String())
	} else {
		c.add(chkDS, "", report.StatusInfo, "%d of %d", with, total)
	}
}

// zonemd checks the digest of the zone (RFC 8976 section 4).
func (c *run) zonemd() {
	digests := c.get(c.zone, dnsmsg.TypeZONEMD)
	if len(digests) == 0 {
		return
	}
	var bad issues
	good, unknown := 0, 0
	for _, d := range digests {
		if len(d) < 18 {
			bad.add("malformed ZONEMD")
			continue
		}
		serial, scheme, hash := binary.BigEndian.Uint32(d), d[4], d[5]
		if c.soa != nil && serial != c.soa.Serial {
			bad.add("it is of serial %d", serial)
			continue
		}
		if scheme != 1 || hash != 1 && hash != 2 {
			unknown++
			continue
		}
		sum := Digest(c.zone, c.cfg.sorted(), hash)
		if !bytes.Equal(sum, d[6:]) {
			bad.add("the digest of the data is %s", hex.EncodeToString(sum))
			continue
		}
		good++
	}
	switch {
	case good > 0:
		c.add(chkZonemd, "", report.StatusPass, "")
	case bad.count > 0:
		c.add(chkZonemd, "", report.StatusFail, "%s", bad.String())
	case unknown > 0:
		c.add(chkZonemd, "", report.StatusSkip, "its scheme or hash is not supported here")
	}
}

func (cfg Config) sorted() []dnsmsg.RR { return Sorted(cfg.Zone, cfg.Records) }

// Digest is the ZONEMD of records in canonical order, with the SIMPLE scheme
// and SHA-384 (1) or SHA-512 (2).
func Digest(zone string, rrs []dnsmsg.RR, hash uint8) []byte {
	h := sha512.New384()
	if hash == 2 {
		h = sha512.New()
	}
	zone = dnsmsg.LowerName(zone)
	rrs = append([]dnsmsg.RR(nil), rrs...)
	// Only here the SOA goes after the types with lower numbers.
	sort.SliceStable(rrs, func(i, j int) bool {
		return rrs[i].Name == zone && rrs[j].Name == zone && rrs[i].Type < rrs[j].Type
	})
	for _, rr := range rrs {
		if rr.Name == zone {
			if rr.Type == dnsmsg.TypeZONEMD {
				continue
			}
			if rr.Type == dnsmsg.TypeRRSIG && len(rr.Data) > 1 && binary.BigEndian.Uint16(rr.Data) == dnsmsg.TypeZONEMD {
				continue
			}
		}
		data, err := dnsmsg.CanonicalRDATA(rr.Type, rr.Data)
		name, nerr := dnsmsg.EncodeName(nil, rr.Name)
		if err != nil || nerr != nil {
			continue
		}
		name = binary.BigEndian.AppendUint16(name, rr.Type)
		name = binary.BigEndian.AppendUint16(name, rr.Class)
		name = binary.BigEndian.AppendUint32(name, rr.TTL)
		name = binary.BigEndian.AppendUint16(name, uint16(len(data)))
		h.Write(name)
		h.Write(data)
	}
	return h.Sum(nil)
}
