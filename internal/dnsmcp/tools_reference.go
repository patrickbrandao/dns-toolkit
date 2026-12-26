package dnsmcp

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/diagnose"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/query"
)

func referenceTools() []*tool {
	return []*tool{
		{
			name: "dns_decode", title: "Decode a DNS message", group: "reference", target: "data", local: true,
			desc: "Decodes a DNS message in hexadecimal or base64 (also base64url, as in DNS over HTTPS, and with the two bytes of length of TCP): header, flags, EDNS options and records. For bytes from a log or a capture.",
			in:   props{"data": mcp.Str("the message").Max(180000)}, required: []string{"data"},
			run: decodeMessage,
		},
		{
			name: "dns_calc", title: "DNS calculator", group: "reference", target: "value", local: true,
			desc: "Exact calculations that should not be done by heart. idn: name with accents to and from punycode. reverse: PTR name of an address, or reverse zones of a network. " +
				"nsec3: hash of a name. ds: key tag and DS from a DNSKEY (value is the owner). serial: compare two SOA serials, or the steps to go back to a lower one. time: RRSIG times and Unix epochs. ttl: periods such as 1h30m. name: size and labels.",
			in: props{
				"op":         mcp.Enum("what to calculate", "idn", "reverse", "nsec3", "ds", "serial", "time", "ttl", "name"),
				"value":      mcp.Str("name, address, network, serial, time or period").Max(400),
				"other":      mcp.Str("ds: data of the DNSKEY, as 257 3 13 base64; serial: the serial wanted").Max(6000),
				"salt":       mcp.Str("nsec3: salt in hexadecimal; - is none").Max(510).Def("-"),
				"iterations": mcp.Int("nsec3: extra iterations", 0, 2500).Def(0),
			},
			required: []string{"op", "value"},
			run:      calculate,
		},
		{
			name: "dns_explain", title: "Explain a DNS term", group: "reference", target: "topic", local: true,
			desc: "What a code or an identifier means and what to do about it: RCODEs (SERVFAIL), extended errors (EDE 9), record types, DNSSEC algorithms, header flags, terms (glue, record score, DMARC), and the check IDs of these tools (delegation.glue).",
			in:   props{"topic": mcp.Str("such as SERVFAIL, EDE 22, TLSA, algorithm 13, AD or ns.tcp").Max(100)}, required: []string{"topic"},
			run: explain,
		},
	}
}

func decodeMessage(c *call) (map[string]any, error) {
	s := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "", ":", "", "0x", "", `\x`, "").Replace(c.str("data"))
	raw, err := hex.DecodeString(s)
	if err != nil {
		b := strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(s), "=")
		if raw, err = base64.RawStdEncoding.DecodeString(b); err != nil {
			return nil, errors.New("the data is neither hexadecimal nor base64")
		}
	}
	m, err := dnsmsg.Unpack(raw)
	if len(raw) > 14 && int(raw[0])<<8|int(raw[1]) == len(raw)-2 {
		if t, terr := dnsmsg.Unpack(raw[2:]); terr == nil {
			m, err = t, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("this is not a whole DNS message: %w", err)
	}
	section := func(rrs []dnsmsg.RR) []any {
		out := []any{}
		for _, rr := range rrs {
			if rr.Type != dnsmsg.TypeOPT {
				out = append(out, query.Line(m, rr))
			}
		}
		return out
	}
	questions, options := []any{}, []any{}
	for _, q := range m.Questions {
		questions = append(questions, fmt.Sprintf("%s %s %s", dnsmsg.Fqdn(q.Name), dnsmsg.ClassName(q.Class), dnsmsg.TypeName(q.Type)))
	}
	d := map[string]any{"id": int(m.ID), "response": m.QR(), "opcode": query.OpcodeName(m.Opcode()), "rcode": m.ExtendedRcodeName(), "flags": query.Flags(m), "size": len(raw),
		"question": questions, "answer": section(m.Answers), "authority": section(m.Authorities), "additional": section(m.Additionals)}
	if rr, ok := m.OPT(); ok {
		if o, err := dnsmsg.ParseOPT(rr); err == nil {
			for _, x := range o.Options {
				name, text := query.OptionText(x)
				options = append(options, strings.TrimSpace(name+" "+text))
			}
			d["edns"] = map[string]any{"udp_size": int(o.UDPSize), "dnssec_ok": o.DO, "version": int(o.Version), "options": options}
		}
	}
	d["summary"] = fmt.Sprintf("%s, %d questions, %d answers", m.ExtendedRcodeName(), len(m.Questions), len(m.Answers))
	return d, nil
}

func calculate(c *call) (map[string]any, error) {
	v, other := strings.TrimSpace(c.str("value")), strings.TrimSpace(c.str("other"))
	say := func(d map[string]any, format string, a ...any) (map[string]any, error) {
		d["summary"] = fmt.Sprintf(format, a...)
		return d, nil
	}
	switch c.str("op") {
	case "idn":
		wire, shown := diagnose.IDN(v)
		if _, err := dnsmsg.PackName(wire); err != nil {
			return nil, err
		}
		return say(map[string]any{"dns": wire, "shown": shown}, "%s is %s in the DNS", shown, wire)
	case "reverse":
		if a, err := netip.ParseAddr(v); err == nil {
			n := query.ReverseName(a.Unmap())
			return say(map[string]any{"name": n}, "%s", n)
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, errors.New("give an address, or a network such as 192.0.2.0/24")
		}
		return reverseZones(p.Masked())
	case "nsec3":
		salt := []byte{}
		if s := c.str("salt"); s != "-" {
			var err error
			if salt, err = hex.DecodeString(s); err != nil {
				return nil, errors.New("the salt is not hexadecimal")
			}
		}
		h, err := dnssec.NSEC3Hash(v, salt, uint16(c.num("iterations")))
		if err != nil {
			return nil, err
		}
		return say(map[string]any{"hash": dnsmsg.Base32Hex(h)}, "%s (RFC 9276 asks for no salt and 0 iterations)", dnsmsg.Base32Hex(h))
	case "ds":
		data, err := dnsmsg.ParseRDATA(dnsmsg.TypeDNSKEY, dnsmsg.Tokens(strings.Fields(other)...), ".")
		if err != nil {
			return nil, fmt.Errorf("other must have the data of the DNSKEY, as 257 3 13 base64: %w", err)
		}
		out := []any{}
		for _, t := range []uint8{2, 4} {
			if d, ok := dnsmsg.DSDigest(dnsmsg.Fqdn(v), data, t); ok {
				out = append(out, fmt.Sprintf("%s IN DS %d %d %d %X", dnsmsg.Fqdn(v), dnsmsg.KeyTag(data), data[3], t, d))
			}
		}
		if len(out) == 0 {
			return nil, errors.New("the DS cannot be calculated")
		}
		return say(map[string]any{"key_tag": int(dnsmsg.KeyTag(data)), "algorithm": dnsmsg.AlgorithmName(data[3]), "ds": out}, "key tag %d; publish %v", dnsmsg.KeyTag(data), out[0])
	case "serial":
		return serial(v, other, time.Now())
	case "time":
		return times(v, time.Now())
	case "ttl":
		n, err := dnsmsg.ParsePeriod(v)
		if err != nil {
			return nil, err
		}
		return say(map[string]any{"seconds": n, "period": lookup.Age(n)}, "%d seconds, %s", n, lookup.Age(n))
	}
	wire, err := dnsmsg.PackName(v)
	if err != nil {
		return nil, err
	}
	labels := dnsmsg.Labels(v)
	d := map[string]any{"wire_bytes": len(wire), "labels": len(labels), "canonical": dnsmsg.LowerName(v), "hex": hex.EncodeToString(wire)}
	return say(d, "%d of 255 bytes, %d labels", len(wire), len(labels))
}

// reverseZones lists the zones in in-addr.arpa or ip6.arpa that cover a network.
func reverseZones(p netip.Prefix) (map[string]any, error) {
	step, per := 8, 1
	if p.Addr().Is6() {
		step, per = 4, 1
	}
	name := strings.Split(strings.TrimSuffix(query.ReverseName(p.Addr()), "."), ".")
	total := p.Addr().BitLen() / step
	zones := []any{}
	note := ""
	keep := (p.Bits() + step - 1) / step * per
	if p.Addr().Is4() && p.Bits() > 24 && p.Bits() < 32 {
		// RFC 2317: a zone inside the /24, to which its owner makes a CNAME of each address.
		base := strings.Join(name[1:], ".")
		zones = append(zones, fmt.Sprintf("%s/%d.%s", name[0], p.Bits(), base))
		note = "smaller than a /24: the owner of " + base + " must delegate this name and make a CNAME for each address (RFC 2317)"
	} else {
		count := 1 << (keep*step - p.Bits())
		a := p.Addr()
		for i := 0; i < count; i++ {
			n := strings.Split(strings.TrimSuffix(query.ReverseName(a), "."), ".")
			zones = append(zones, strings.Join(n[total-keep:], "."))
			b := a.AsSlice()
			at := (keep*step - 1) / 8 // the byte that the next zone changes
			if step == 4 && keep%2 == 1 {
				b[at] += 0x10
			} else {
				b[at]++
			}
			a, _ = netip.AddrFromSlice(b)
		}
	}
	d := map[string]any{"zones": zones, "summary": fmt.Sprintf("%d reverse zones, from %v", len(zones), zones[0])}
	if note != "" {
		d["note"], d["summary"] = note, note
	}
	return d, nil
}

// serial compares serials as RFC 1982 says, and finds how to go to another one.
func serial(v, other string, now time.Time) (map[string]any, error) {
	parse := func(s string) (uint32, error) {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("%q is not a serial, from 0 to 4294967295", clip(s, 30))
		}
		return uint32(n), nil
	}
	a, err := parse(v)
	if err != nil {
		return nil, err
	}
	if other == "" {
		today := now.UTC().Year()*1000000 + int(now.UTC().Month())*10000 + now.UTC().Day()*100
		next := a + 1
		if int32(uint32(today)-a) > 0 {
			next = uint32(today)
		}
		return map[string]any{"next": next, "summary": fmt.Sprintf("the next serial may be %d", next)}, nil
	}
	b, err := parse(other)
	if err != nil {
		return nil, err
	}
	switch d := int32(b - a); {
	case d == 0:
		return map[string]any{"order": "equal", "summary": "they are the same: secondaries see no change"}, nil
	case b-a == 1<<31:
		return map[string]any{"order": "undefined", "steps": []any{a + 1<<31 - 1, b}, "summary": fmt.Sprintf("the order is not defined; go first to %d", a+1<<31-1)}, nil
	case d > 0:
		return map[string]any{"order": "newer", "summary": fmt.Sprintf("%d is newer than %d: secondaries will copy the zone", b, a)}, nil
	}
	mid := a + 1<<31 - 1
	return map[string]any{"order": "older", "steps": []any{mid, b}, "problem": true, "summary": fmt.Sprintf("%d is older than %d, and secondaries will ignore it. "+
		"To get there: publish %d, wait until every secondary has it, and then %d (RFC 1982)", b, a, mid, b)}, nil
}

func times(v string, now time.Time) (map[string]any, error) {
	var t time.Time
	if x, err := time.Parse("20060102150405", v); err == nil {
		t = x
	} else if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 && n < 1<<33 {
		t = time.Unix(n, 0)
	} else if x, err := time.Parse(time.RFC3339, v); err == nil {
		t = x
	} else if v == "now" {
		t = now
	} else {
		return nil, errors.New("give a time as in an RRSIG (20260101000000), in seconds since 1970, or as 2026-01-01T00:00:00Z")
	}
	t = t.UTC()
	when := "in " + t.Sub(now).Round(time.Second).String()
	if t.Before(now) {
		when = now.Sub(t).Round(time.Second).String() + " ago"
	}
	return map[string]any{"rrsig": t.Format("20060102150405"), "epoch": t.Unix(), "utc": t.Format(time.RFC3339), "summary": t.Format(time.RFC3339) + ", " + when}, nil
}

func explain(c *call) (map[string]any, error) {
	topic := strings.TrimSpace(c.str("topic"))
	key := strings.ToLower(topic)
	found := map[string]any{}
	if t, ok := adviceFor(key); ok {
		found["check"] = map[string]any{"id": key, "cause": t.Cause, "fix": t.Fix, "next_tool": t.Next}
	}
	if s, ok := terms[key]; ok {
		found["meaning"] = s
	}
	fields := strings.FieldsFunc(key, func(r rune) bool { return r == ' ' || r == ':' || r == '#' })
	n := -1
	if len(fields) > 0 {
		if x, err := strconv.Atoi(fields[len(fields)-1]); err == nil {
			n = x
		}
	}
	about := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(key, w) {
				return true
			}
		}
		return len(fields) == 1
	}
	if n >= 0 && about("ede", "extended") {
		if name := dnsmsg.EDEName(n); name != "" {
			m := map[string]any{"code": n, "name": name}
			if s := edeHelp[n]; s != "" {
				m["meaning"] = s
			}
			found["extended_error"] = m
		}
	}
	if n >= 0 && n < 1<<12 && about("rcode") {
		name := dnsmsg.RcodeName(n)
		found["rcode"] = map[string]any{"code": n, "name": name, "meaning": terms[strings.ToLower(name)]}
	}
	if n >= 0 && n < 256 && about("alg") {
		found["algorithm"] = map[string]any{"number": n, "name": dnsmsg.AlgorithmName(uint8(n)), "usable_here": dnssec.Supported(uint8(n))}
	}
	if n >= 0 && n < 1<<16 && about("type") {
		found["type"] = map[string]any{"number": n, "name": dnsmsg.TypeName(uint16(n)), "meaning": typeHelp[dnsmsg.TypeName(uint16(n))]}
	} else if t, ok := dnsmsg.TypeByName(strings.ToUpper(topic)); ok {
		found["type"] = map[string]any{"number": int(t), "name": dnsmsg.TypeName(t), "meaning": typeHelp[dnsmsg.TypeName(t)]}
	}
	if len(found) == 0 {
		near := []string{}
		for k := range advice {
			if strings.Contains(k, key) || strings.HasPrefix(k, strings.Split(key, ".")[0]+".") {
				near = append(near, k)
			}
		}
		for k, s := range terms {
			if strings.Contains(k, key) || strings.Contains(strings.ToLower(s), key) {
				near = append(near, k)
			}
		}
		sort.Strings(near)
		if len(near) == 0 {
			return nil, fmt.Errorf("nothing is known here about %q; the resources dns://playbook/... and dns://reference/... have more", clip(topic, 60))
		}
		return map[string]any{"related": near[:min(len(near), 30)], "summary": "no entry with that name; there are related ones"}, nil
	}
	found["summary"] = "see the meaning"
	if s, ok := found["meaning"].(string); ok {
		found["summary"] = s
	}
	return found, nil
}
