package mockdns

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"dnstoolkit/internal/dnsmsg"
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
}

// Authority answers for a set of zones as an authoritative server does,
// including referrals at zone cuts. Use Handle as Options.Handler.
type Authority struct {
	// RA makes answers claim that recursion is available.
	RA    bool
	zones map[string]map[string][]dnsmsg.RR // zone -> owner -> records
}

// NewAuthority parses the zones.
func NewAuthority(zones ...Zone) (*Authority, error) {
	a := &Authority{zones: map[string]map[string][]dnsmsg.RR{}}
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
		a.zones[apex] = owners
	}
	return a, nil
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
	need := map[uint16]int{dnsmsg.TypeMX: 2, dnsmsg.TypeSOA: 7, dnsmsg.TypeDS: 4, dnsmsg.TypeDNSKEY: 4}[typ]
	if len(f) < need {
		return nil, fmt.Errorf("needs %d fields", need)
	}
	num := func(s string, bits int) uint32 {
		n, _ := strconv.ParseUint(s, 10, bits)
		return uint32(n)
	}
	switch typ {
	case dnsmsg.TypeA, dnsmsg.TypeAAAA:
		ip, err := netip.ParseAddr(f[0])
		if err != nil || ip.Is4() != (typ == dnsmsg.TypeA) {
			return nil, fmt.Errorf("bad address")
		}
		return ip.AsSlice(), nil
	case dnsmsg.TypeNS, dnsmsg.TypeCNAME, dnsmsg.TypePTR:
		return dnsmsg.PackName(f[0])
	case dnsmsg.TypeMX:
		return mxData(uint16(num(f[0], 16)), f[1]), nil
	case dnsmsg.TypeTXT:
		return txtData(strings.Join(f, " ")), nil
	case dnsmsg.TypeSOA:
		return soaData(f[0], f[1], num(f[2], 32), num(f[3], 32), num(f[4], 32), num(f[5], 32), num(f[6], 32)), nil
	case dnsmsg.TypeDS, dnsmsg.TypeDNSKEY:
		head := binary.BigEndian.AppendUint16(nil, uint16(num(f[0], 16)))
		head = append(head, byte(num(f[1], 8)), byte(num(f[2], 8)))
		decode := hex.DecodeString
		if typ == dnsmsg.TypeDNSKEY {
			decode = base64.StdEncoding.DecodeString
		}
		tail, err := decode(strings.Join(f[3:], ""))
		return append(head, tail...), err
	}
	return nil, fmt.Errorf(`write this type as \# hex`)
}

// Handle answers one query.
func (a *Authority) Handle(req *dnsmsg.Message) *dnsmsg.Message {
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
	if owners == nil || q.Class != dnsmsg.ClassIN {
		resp.SetRcode(dnsmsg.RcodeRefused)
		return resp
	}

	if cut := findCut(owners, apex, name, q.Type); cut != "" {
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
	if !exists(owners, name) {
		resp.SetRcode(dnsmsg.RcodeNXDomain)
	}
	resp.Authorities = ofType(owners[apex], dnsmsg.TypeSOA, do)
	return resp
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
	labels := strings.Split(name, ".")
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
