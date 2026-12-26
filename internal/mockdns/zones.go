package mockdns

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/zonefile"
)

// Zone is authoritative data in a compact text form, one record per line:
//
//	owner [ttl] TYPE rdata
//
// Names are absolute without the final dot; "@" is the zone name. RDATA may
// also be given as hexadecimal after "\#" (without the RFC 3597 length).
type Zone struct {
	Name    string
	Records string
	Signer  *dnssec.Signer // signs the zone, with NSEC

	// KeySigners are published too, and sign the key set in the place of Signer.
	KeySigners []*dnssec.Signer

	// WrongProof answers about what does not exist with an NSEC record of the
	// zone that says nothing about the name. Its signature is good.
	WrongProof bool
}

// Authority answers for a set of zones as an authoritative server does,
// including referrals at zone cuts. Use Handle as Options.Handler.
type Authority struct {
	// RA makes answers claim that recursion is available.
	RA bool
	// Transfer and Update accept AXFR and dynamic updates.
	Transfer, Update bool
	// Updatable are the only names that updates may change, checked before the
	// prerequisites, as BIND does with update-policy. Empty for all.
	Updatable []string

	mu    sync.Mutex
	zones map[string]map[string][]dnsmsg.RR // zone -> owner -> records
	wrong map[string]bool                   // zones with WrongProof
}

// NewAuthority parses the zones.
func NewAuthority(zones ...Zone) (*Authority, error) {
	a := &Authority{zones: map[string]map[string][]dnsmsg.RR{}, wrong: map[string]bool{}}
	for _, z := range zones {
		apex := lower(z.Name)
		owners := map[string][]dnsmsg.RR{}
		for _, line := range strings.Split(z.Records, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			rr, err := parseRecord(apex, f)
			if err != nil {
				return nil, fmt.Errorf("zone %s: %q: %w", z.Name, strings.TrimSpace(line), err)
			}
			owners[rr.Name] = append(owners[rr.Name], rr)
		}
		if z.Signer != nil {
			var all []dnsmsg.RR
			for _, rrs := range owners {
				all = append(all, rrs...)
			}
			for _, k := range z.KeySigners {
				all = append(all, dnsmsg.RR{Name: apex, Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300, Data: k.Key.Raw})
			}
			signed, err := z.Signer.SignZone(apex, all, 300)
			if err == nil && len(z.KeySigners) > 0 {
				signed, err = signKeys(signed, apex, z.KeySigners)
			}
			if err != nil {
				return nil, fmt.Errorf("zone %s: %w", z.Name, err)
			}
			owners = map[string][]dnsmsg.RR{}
			for _, rr := range signed {
				owners[rr.Name] = append(owners[rr.Name], rr)
			}
		}
		a.zones[apex], a.wrong[apex] = owners, z.WrongProof
	}
	return a, nil
}

// signKeys changes the signatures of the key set for those of signers.
func signKeys(rrs []dnsmsg.RR, apex string, signers []*dnssec.Signer) ([]dnsmsg.RR, error) {
	keys := &dnssec.RRset{Name: apex, Type: dnsmsg.TypeDNSKEY, Class: dnsmsg.ClassIN, TTL: 300}
	var out []dnsmsg.RR
	for _, rr := range rrs {
		if rr.Name == apex && rr.Type == dnsmsg.TypeDNSKEY {
			keys.Data = append(keys.Data, rr.Data)
		}
		if sig, err := dnssec.ParseSig(rr.Data); rr.Type == dnsmsg.TypeRRSIG && err == nil && sig.Covered == dnsmsg.TypeDNSKEY {
			continue
		}
		out = append(out, rr)
	}
	for _, s := range signers {
		sig, err := s.Sign(keys, apex)
		if err != nil {
			return nil, err
		}
		out = append(out, sig)
	}
	return out, nil
}

func lower(name string) string { return strings.ToLower(dnsmsg.Fqdn(name)) }

func parseRecord(apex string, f []string) (dnsmsg.RR, error) {
	rr := dnsmsg.RR{Name: lower(f[0]), Class: dnsmsg.ClassIN, TTL: 300}
	if f[0] == "@" {
		rr.Name = apex
	}
	f = f[1:]
	if len(f) > 0 {
		if ttl, err := strconv.ParseUint(f[0], 10, 32); err == nil {
			rr.TTL = uint32(ttl)
			f = f[1:]
		}
	}
	if len(f) < 2 {
		return rr, fmt.Errorf("incomplete record")
	}
	typ, ok := dnsmsg.TypeByName(f[0])
	if !ok {
		return rr, fmt.Errorf("unknown type %q", f[0])
	}
	rr.Type = typ
	data, err := parseRDATA(typ, f[1:])
	rr.Data = data
	return rr, err
}

func parseRDATA(typ uint16, f []string) ([]byte, error) {
	if f[0] == `\#` {
		return hex.DecodeString(strings.Join(f[1:], ""))
	}
	if typ == dnsmsg.TypeTXT {
		return txtData(strings.Join(f, " ")), nil
	}
	return dnsmsg.ParseRDATA(typ, dnsmsg.Tokens(f...), ".")
}

// Handle answers one query.
func (a *Authority) Handle(req *dnsmsg.Message) *dnsmsg.Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	resp := &dnsmsg.Message{
		ID: req.ID, Questions: req.Questions,
		Flags: dnsmsg.FlagQR | req.Flags&(dnsmsg.FlagRD|0x7800),
	}
	if a.RA {
		resp.Flags |= dnsmsg.FlagRA
	}
	do := false
	if opt, ok := req.OPT(); ok {
		if info, err := dnsmsg.ParseOPT(opt); err == nil {
			do = info.DO
			defer resp.AddOPT(1232, do, 0, 0, nil)
		}
	}
	if len(req.Questions) != 1 {
		resp.SetRcode(dnsmsg.RcodeFormErr)
		return resp
	}
	q := req.Questions[0]
	name := lower(q.Name)
	apex, owners := a.find(name, q.Type)
	transfer := q.Type == dnsmsg.TypeAXFR || q.Type == dnsmsg.TypeIXFR
	if owners == nil || q.Class != dnsmsg.ClassIN || transfer && !(a.Transfer && name == apex) {
		resp.SetRcode(dnsmsg.RcodeRefused)
		return resp
	}
	if req.Opcode() == dnsmsg.OpcodeUpdate {
		a.update(req, resp, apex, owners)
		return resp
	}
	if transfer {
		resp.Flags |= dnsmsg.FlagAA
		resp.Answers = transferRecords(owners, apex)
		return resp
	}

	if cut := findCut(owners, apex, name, q.Type); cut != "" {
		if do {
			ds := ofType(owners[cut], dnsmsg.TypeDS, true)
			if len(ds) == 0 {
				ds = a.denial(apex, cut)
			}
			defer func() { resp.Authorities = append(resp.Authorities, ds...) }()
		}
		for _, ns := range ofType(owners[cut], dnsmsg.TypeNS, false) {
			resp.Authorities = append(resp.Authorities, ns)
			host, _, _ := dnsmsg.DecodeName(ns.Data, 0)
			for _, t := range []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA} {
				resp.Additionals = append(resp.Additionals, ofType(owners[lower(host)], t, false)...)
			}
		}
		return resp
	}

	resp.Flags |= dnsmsg.FlagAA
	for hops := 0; hops < 8; hops++ {
		if found := ofType(owners[name], q.Type, do); len(found) > 0 {
			resp.Answers = append(resp.Answers, found...)
			return resp
		}
		cname := ofType(owners[name], dnsmsg.TypeCNAME, do)
		if len(cname) == 0 {
			break
		}
		resp.Answers = append(resp.Answers, cname...)
		target, _, _ := dnsmsg.DecodeName(cname[0].Data, 0)
		if name = lower(target); !dnsmsg.SubdomainOf(name, apex) {
			return resp
		}
	}
	found := exists(owners, name)
	if !found {
		// The wildcard below the closest encloser (RFC 4592).
		encloser := name
		for !exists(owners, encloser) {
			if labels := dnsmsg.Labels(encloser); len(labels) > 1 {
				encloser = strings.Join(labels[1:], ".")
			} else {
				encloser = "."
			}
		}
		wild := strings.TrimSuffix("*."+encloser, "..")
		if rrs := ofType(owners[wild], q.Type, do); len(rrs) > 0 {
			for _, rr := range rrs {
				rr.Name = name
				resp.Answers = append(resp.Answers, rr)
			}
			if do {
				resp.Authorities = a.denial(apex, name)
			}
			return resp
		}
		if owners[wild] == nil {
			resp.SetRcode(dnsmsg.RcodeNXDomain)
		}
		if do {
			resp.Authorities = append(resp.Authorities, a.denial(apex, name)...)
			if w := covering(owners, wild); !a.wrong[apex] && len(w) > 0 && (len(resp.Authorities) == 0 || w[0].Name != resp.Authorities[0].Name) {
				resp.Authorities = append(resp.Authorities, w...)
			}
		}
	} else if do {
		resp.Authorities = a.denial(apex, name)
	}
	resp.Authorities = append(ofType(owners[apex], dnsmsg.TypeSOA, do), resp.Authorities...)
	return resp
}

// denial returns the NSEC record that says what name has, or that there is no such
// name. In a zone with WrongProof, it returns the first one that does not.
func (a *Authority) denial(apex, name string) []dnsmsg.RR {
	owners := a.zones[apex]
	if !a.wrong[apex] {
		return covering(owners, name)
	}
	names := make([]string, 0, len(owners))
	for owner := range owners {
		names = append(names, owner)
	}
	sort.Strings(names)
	for _, owner := range names {
		for _, rr := range ofType(owners[owner], dnsmsg.TypeNSEC, false) {
			if d, err := dnssec.ParseDenial(rr.Type, owner, rr.Data); err == nil && owner != name && !d.Covers(name) {
				return ofType(owners[owner], dnsmsg.TypeNSEC, true)
			}
		}
	}
	return nil
}

// covering returns the NSEC of name or, without one, the NSEC whose range has it.
func covering(owners map[string][]dnsmsg.RR, name string) []dnsmsg.RR {
	if own := ofType(owners[name], dnsmsg.TypeNSEC, true); len(own) > 0 {
		return own
	}
	for owner, rrs := range owners {
		for _, rr := range ofType(rrs, dnsmsg.TypeNSEC, false) {
			if d, err := dnssec.ParseDenial(rr.Type, owner, rr.Data); err == nil && d.Covers(name) {
				return ofType(rrs, dnsmsg.TypeNSEC, true)
			}
		}
	}
	return nil
}

func transferRecords(owners map[string][]dnsmsg.RR, apex string) []dnsmsg.RR {
	soa := ofType(owners[apex], dnsmsg.TypeSOA, false)
	out := append([]dnsmsg.RR(nil), soa...)
	names := make([]string, 0, len(owners))
	for n := range owners {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, rr := range owners[n] {
			if rr.Type != dnsmsg.TypeSOA {
				out = append(out, rr)
			}
		}
	}
	return append(out, soa...)
}

// update applies a dynamic update (RFC 2136 section 3) without its finer
// rules: enough for the tools to have a server to talk to.
func (a *Authority) update(req, resp *dnsmsg.Message, apex string, owners map[string][]dnsmsg.RR) {
	resp.Questions = req.Questions
	if !a.Update {
		resp.SetRcode(dnsmsg.RcodeRefused)
		return
	}
	if dnsmsg.LowerName(req.Questions[0].Name) != apex {
		resp.SetRcode(dnsmsg.RcodeNotAuth)
		return
	}
	for _, rr := range req.Authorities {
		if len(a.Updatable) > 0 && !slices.Contains(a.Updatable, dnsmsg.LowerName(rr.Name)) {
			resp.SetRcode(dnsmsg.RcodeRefused)
			return
		}
	}
	for _, rr := range req.Answers {
		name := dnsmsg.LowerName(rr.Name)
		have := owners[name]
		if rr.Type != dnsmsg.TypeANY {
			have = ofType(have, rr.Type, false)
		}
		code := map[bool]int{true: dnsmsg.RcodeNXDomain, false: dnsmsg.RcodeNXRRSet}[rr.Type == dnsmsg.TypeANY]
		missing := len(have) == 0
		if rr.Class == dnsmsg.ClassIN {
			missing = !hasData(have, rr.Data)
		}
		if rr.Class == dnsmsg.ClassNONE {
			missing, code = !missing, code+3 // YXDOMAIN is 6 and YXRRSET is 7
			if rr.Type != dnsmsg.TypeANY {
				code = dnsmsg.RcodeYXRRSet
			}
		}
		if missing {
			resp.SetRcode(code)
			return
		}
	}
	for _, rr := range req.Authorities {
		name := dnsmsg.LowerName(rr.Name)
		if !dnsmsg.SubdomainOf(name, apex) {
			resp.SetRcode(dnsmsg.RcodeNotZone)
			return
		}
		var kept []dnsmsg.RR
		for _, old := range owners[name] {
			gone := rr.Class == dnsmsg.ClassANY && (rr.Type == dnsmsg.TypeANY || rr.Type == old.Type) ||
				rr.Class == dnsmsg.ClassNONE && rr.Type == old.Type && bytes.Equal(rr.Data, old.Data) ||
				rr.Class == dnsmsg.ClassIN && rr.Type == old.Type && bytes.Equal(rr.Data, old.Data)
			if !gone || name == apex && (old.Type == dnsmsg.TypeSOA || old.Type == dnsmsg.TypeNS) {
				kept = append(kept, old)
			}
		}
		if rr.Class == dnsmsg.ClassIN {
			kept = append(kept, dnsmsg.RR{Name: name, Type: rr.Type, Class: rr.Class, TTL: rr.TTL, Data: rr.Data})
		}
		if owners[name] = kept; len(kept) == 0 {
			delete(owners, name)
		}
	}
}

func hasData(rrs []dnsmsg.RR, data []byte) bool {
	for _, rr := range rrs {
		if bytes.Equal(rr.Data, data) {
			return true
		}
	}
	return false
}

// find returns the closest zone holding name. DS belongs to the parent side
// of a cut (RFC 4035 section 3.1.4.1), so the zone itself is the last choice.
func (a *Authority) find(name string, qtype uint16) (string, map[string][]dnsmsg.RR) {
	best, bestRank := "", 0
	for apex := range a.zones {
		if !dnsmsg.SubdomainOf(name, apex) {
			continue
		}
		rank := 2
		if apex != "." {
			rank += len(apex)
		}
		if qtype == dnsmsg.TypeDS && apex == name {
			rank = 1
		}
		if rank > bestRank {
			best, bestRank = apex, rank
		}
	}
	return best, a.zones[best]
}

// findCut returns the delegation point between apex and name, or "".
func findCut(owners map[string][]dnsmsg.RR, apex, name string, qtype uint16) string {
	labels := dnsmsg.Labels(name)
	for i := len(labels) - 1; i >= 0; i-- {
		at := strings.Join(labels[i:], ".")
		if at == apex || !dnsmsg.SubdomainOf(at, apex) || at == name && qtype == dnsmsg.TypeDS {
			continue
		}
		if len(ofType(owners[at], dnsmsg.TypeNS, false)) > 0 {
			return at
		}
	}
	return ""
}

// ofType selects the records of a type, plus their signatures if sigs.
func ofType(rrs []dnsmsg.RR, typ uint16, sigs bool) []dnsmsg.RR {
	var out []dnsmsg.RR
	for _, r := range rrs {
		covers := sigs && r.Type == dnsmsg.TypeRRSIG && len(r.Data) > 1 && binary.BigEndian.Uint16(r.Data) == typ
		if r.Type == typ || covers {
			out = append(out, r)
		}
	}
	return out
}

// exists reports whether name has records or is an empty non-terminal.
func exists(owners map[string][]dnsmsg.RR, name string) bool {
	for owner := range owners {
		if dnsmsg.SubdomainOf(owner, name) {
			return true
		}
	}
	return false
}

// ZoneFrom reads a zone written as in a zone file, without $ directives nor records
// on several lines.
func ZoneFrom(name, text string) (Zone, error) {
	z := Zone{Name: name}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		rr, err := zonefile.ParseRecord(line, name, 300)
		if err != nil {
			return z, fmt.Errorf("%q: %w", line, err)
		}
		z.Records += fmt.Sprintf("%s %d %s \\# %x\n", strings.TrimSuffix(rr.Name, "."), rr.TTL, dnsmsg.TypeName(rr.Type), rr.Data)
	}
	return z, nil
}
