// Package rrcheck judges what a record says: whether its values are valid, agree with
// each other and follow the RFC of the type. It does no I/O, so what depends on other
// records, on the zone or on servers is not here.
package rrcheck

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

const (
	fail = report.StatusFail // it does not work, or goes against a rule
	warn = report.StatusWarn // it works, but not as it seems, or badly
	info = report.StatusInfo // worth knowing; it may be on purpose
)

// Problem is something wrong with a record or a set of records.
type Problem struct {
	Status report.Status
	Ref    report.Ref
	Text   string
	// Refused is for what makes BIND refuse to load the whole zone.
	Refused bool
	// Record is which of the set it is about, from 1; 0 is all of them.
	Record int
}

// set is the records under judgement, all with the same name and type.
type set struct {
	name string // in lowercase, without the final dot
	typ  uint16
	data [][]byte
	out  []Problem
	at   int // the record under judgement, from 1; 0 for the set
}

func (s *set) add(st report.Status, ref report.Ref, format string, a ...any) {
	// The text quotes the record, which may come from the network.
	s.out = append(s.out, Problem{Status: st, Ref: ref, Text: client.Clean(fmt.Sprintf(format, a...)), Record: s.at})
}

// refused is add for a FAIL that keeps BIND from loading the zone.
func (s *set) refused(ref report.Ref, format string, a ...any) {
	s.add(fail, ref, format, a...)
	s.out[len(s.out)-1].Refused = true
}

// each judges one record at a time, and whole the set.
type rules struct {
	rfc   string // where the content is described
	each  func(s *set, d []byte)
	whole func(s *set)
}

var byType = map[uint16]rules{
	dnsmsg.TypeA:          {rfc: "RFC 1035 §3.4.1", each: address},
	dnsmsg.TypeAAAA:       {rfc: "RFC 3596 §2.1", each: address},
	dnsmsg.TypeNS:         {rfc: "RFC 1035 §3.3.11", each: target(0)},
	dnsmsg.TypeCNAME:      {rfc: "RFC 1035 §3.3.1", each: alias},
	dnsmsg.TypeDNAME:      {rfc: "RFC 6672 §2.1", each: alias},
	dnsmsg.TypePTR:        {rfc: "RFC 1035 §3.3.12", each: target(0)},
	dnsmsg.TypeSOA:        {rfc: "RFC 1035 §3.3.13", each: soa},
	dnsmsg.TypeMX:         {rfc: "RFC 1035 §3.3.9", each: target(2), whole: nullMX},
	typeAFSDB:             {rfc: "RFC 1183 §1", each: afsdb},
	typeKX:                {rfc: "RFC 2230 §3", each: target(2)},
	dnsmsg.TypeSRV:        {rfc: "RFC 2782", each: srv, whole: srvSet},
	dnsmsg.TypeTXT:        {rfc: "RFC 1035 §3.3.14", each: txt, whole: txtSet},
	dnsmsg.TypeNAPTR:      {rfc: "RFC 3403 §4.1", each: naptr},
	typeURI:               {rfc: "RFC 7553 §4", each: uri},
	dnsmsg.TypeSVCB:       {rfc: "RFC 9460 §2", each: svcb, whole: svcbSet},
	dnsmsg.TypeHTTPS:      {rfc: "RFC 9460 §9", each: svcb, whole: svcbSet},
	dnsmsg.TypeCAA:        {rfc: "RFC 8659 §4", each: caa, whole: caaSet},
	dnsmsg.TypeTLSA:       {rfc: "RFC 6698 §2.1", each: tlsa},
	typeSMIMEA:            {rfc: "RFC 8162 §2", each: tlsa},
	typeSSHFP:             {rfc: "RFC 4255 §3.1", each: sshfp, whole: sshfpSet},
	typeOPENPGPKEY:        {rfc: "RFC 7929 §2.1", each: openpgpkey},
	typeCERT:              {rfc: "RFC 4398 §2", each: cert},
	typeDHCID:             {rfc: "RFC 4701 §3", each: dhcid},
	typeIPSECKEY:          {rfc: "RFC 4025 §2", each: ipseckey},
	typeHIP:               {rfc: "RFC 8005 §5", each: hip},
	typeLOC:               {rfc: "RFC 1876 §2", each: loc},
	dnsmsg.TypeDS:         {rfc: "RFC 4034 §5.1", each: ds, whole: dsSet},
	typeDLV:               {rfc: "RFC 4431 §2", each: ds, whole: dsSet},
	dnsmsg.TypeCDS:        {rfc: "RFC 7344 §3.1", each: ds, whole: dsSet},
	dnsmsg.TypeCDNSKEY:    {rfc: "RFC 7344 §3.2", each: cdnskey, whole: removal},
	dnsmsg.TypeNSEC3PARAM: {rfc: "RFC 5155 §4", each: nsec3param},
	typeCSYNC:             {rfc: "RFC 7477 §2.1", each: csync, whole: csyncSet},
	typeDSYNC:             {rfc: "RFC 9859 §2", each: dsync},
	dnsmsg.TypeZONEMD:     {rfc: "RFC 8976 §2.2", each: zonemd, whole: zonemdSet},
	typeRESINFO:           {rfc: "RFC 9606 §4", each: resinfo, whole: resinfoSet},
}

// The types that dnsmsg does not name.
const (
	typeAFSDB      = 18
	typeLOC        = 29
	typeKX         = 36
	typeCERT       = 37
	typeSSHFP      = 44
	typeIPSECKEY   = 45
	typeDHCID      = 49
	typeSMIMEA     = 53
	typeHIP        = 55
	typeOPENPGPKEY = 61
	typeCSYNC      = 62
	typeDSYNC      = 66
	typeURI        = 256
	typeRESINFO    = 261
	typeDLV        = 32769
)

// Judged reports whether there are rules for the content of a type.
func Judged(typ uint16) bool { _, ok := byType[typ]; return ok }

// Source is where the content of a type is described.
func Source(typ uint16) report.Ref { return report.None(byType[typ].rfc) }

// Set judges the records of a name and type. The data must have the format of the type
// (dnsmsg.CheckRDATA), without compression.
func Set(name string, typ uint16, data [][]byte) []Problem {
	r := byType[typ]
	s := &set{name: dnsmsg.LowerName(name), typ: typ, data: data}
	for i, d := range data {
		s.at = i + 1
		if r.each != nil && dnsmsg.CheckRDATA(typ, d) == nil {
			r.each(s, d)
		}
	}
	s.at = 0
	if r.whole != nil {
		r.whole(s)
	}
	return s.out
}

func u16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

// nameAt is the name in the data, in lowercase and without the final dot.
func nameAt(d []byte, off int) string {
	name, _, err := dnsmsg.DecodeName(d, off)
	if err != nil {
		return "."
	}
	return dnsmsg.LowerName(name)
}

// IsAddress reports whether a name is an IPv4 address written where a name goes, with or
// without the name of a zone after it.
func IsAddress(name string) bool {
	labels := dnsmsg.Labels(name)
	if len(labels) < 4 || len(labels) > 4 && (labels[4] == "in-addr" || !strings.ContainsAny(labels[4], "abcdefghijklmnopqrstuvwxyz")) {
		return false
	}
	_, err := netip.ParseAddr(strings.Join(labels[:4], "."))
	return err == nil
}

var special = []struct {
	net  netip.Prefix
	what string
	st   report.Status
	ref  report.Ref
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "is not the address of any host", warn, report.None("RFC 6890 §2.2.2")},
	{netip.MustParsePrefix("169.254.0.0/16"), "only works inside a link", warn, report.None("RFC 6890 §2.2.2")},
	{netip.MustParsePrefix("224.0.0.0/4"), "is of multicast", info, report.None("RFC 5771 §3")},
	{netip.MustParsePrefix("240.0.0.0/4"), "is reserved", warn, report.None("RFC 6890 §2.2.2")},
	{netip.MustParsePrefix("10.0.0.0/8"), "is private: others cannot reach it, and it shows the internal network", info, report.None("RFC 1918 §5")},
	{netip.MustParsePrefix("172.16.0.0/12"), "is private: others cannot reach it, and it shows the internal network", info, report.None("RFC 1918 §5")},
	{netip.MustParsePrefix("192.168.0.0/16"), "is private: others cannot reach it, and it shows the internal network", info, report.None("RFC 1918 §5")},
	{netip.MustParsePrefix("100.64.0.0/10"), "is of the internal network of a provider", info, report.None("RFC 6598 §4")},
	{netip.MustParsePrefix("::/128"), "is not the address of any host", warn, report.None("RFC 4291 §2.5.2")},
	{netip.MustParsePrefix("::ffff:0:0/96"), "is an IPv4 address in IPv6 form: write it in an A record", warn, report.None("RFC 4291 §2.5.5.2")},
	{netip.MustParsePrefix("fe80::/10"), "only works inside a link", warn, report.None("RFC 4472 §2.1")},
	{netip.MustParsePrefix("fec0::/10"), "is of a range that is not used any more", warn, report.None("RFC 3879 §4")},
	{netip.MustParsePrefix("fc00::/7"), "is private: others cannot reach it", info, report.None("RFC 4193 §4.4")},
	{netip.MustParsePrefix("ff00::/8"), "is of multicast", info, report.None("RFC 4291 §2.7")},
}

func address(s *set, d []byte) {
	a, _ := netip.AddrFromSlice(d)
	// Lists of blocked addresses use the others of 127.0.0.0/8 as codes (RFC 5782).
	if a == netip.MustParseAddr("127.0.0.1") || a == netip.IPv6Loopback() {
		if s.name != "localhost" && !strings.HasPrefix(s.name, "localhost.") {
			s.add(warn, report.None("RFC 6890 §2.2.2"), "%s is the host itself of whoever asks", a)
		}
		return
	}
	for _, x := range special {
		if x.net.Contains(a) {
			s.add(x.st, x.ref, "%s %s", a, x.what)
			return
		}
	}
}

// target is for the types that only have a name, after some octets.
func target(off int) func(s *set, d []byte) {
	return func(s *set, d []byte) { s.target(nameAt(d, off)) }
}

func (s *set) target(name string) {
	if IsAddress(name) {
		s.add(fail, report.None("RFC 1035 §3.3"), "%s is an address, and a name goes there", name)
	}
}

func alias(s *set, d []byte) {
	t := nameAt(d, 0)
	switch {
	case t == s.name:
		s.add(fail, report.None("RFC 1034 §3.6.2"), "it points to itself")
	case s.typ == dnsmsg.TypeDNAME && dnsmsg.SubdomainOf(t, s.name):
		s.add(fail, report.None("RFC 6672 §2.2"), "it points below itself, to %s, and never ends", t)
	case len(dnsmsg.Labels(t)) == 4:
		s.target(t)
	}
}

func soa(s *set, d []byte) {
	_, n, err := dnsmsg.DecodeName(d, 0)
	if err != nil {
		return
	}
	if mail := nameAt(d, n); strings.Contains(strings.SplitN(mail, ".", 2)[0], "@") {
		s.add(warn, report.None("RFC 1035 §8"), "the mail address is written with a dot in the place of the @: %s", mail)
	}
}

func nullMX(s *set) {
	for _, d := range s.data {
		if len(s.data) > 1 && len(d) > 2 && nameAt(d, 2) == "." {
			s.add(fail, report.Must("RFC 7505 §3"), "\"MX 0 .\" says that there is no mail, but there are other MX records")
			return
		}
	}
}

func afsdb(s *set, d []byte) {
	if t := u16(d); t != 1 && t != 2 {
		s.add(warn, report.None("RFC 1183 §1"), "the subtype %d does not exist", t)
	}
	s.target(nameAt(d, 2))
}

// service reports whether a name has the labels of a service and a protocol together,
// such as _sip._tcp.
func service(name string) bool {
	labels := dnsmsg.Labels(name)
	for i := 1; i < len(labels); i++ {
		if strings.HasPrefix(labels[i], "_") && (strings.HasPrefix(labels[i-1], "_") || labels[i-1] == "*") {
			return true
		}
	}
	return false
}

// underscored reports whether any label of the name begins with _.
func underscored(name string) bool {
	return strings.HasPrefix(name, "_") || strings.Contains(name, "._")
}

func srv(s *set, d []byte) {
	port, t := u16(d[4:]), nameAt(d, 6)
	s.target(t)
	if t != "." && port == 0 {
		s.add(warn, report.None("RFC 2782"), "the port is 0")
	}
}

func srvSet(s *set) {
	if !service(s.name) {
		s.add(warn, report.None("RFC 2782"), "the name does not have the service and the protocol, as in _sip._tcp: nobody asks for it")
	}
	for _, d := range s.data {
		if len(s.data) > 1 && len(d) > 6 && nameAt(d, 6) == "." {
			s.add(warn, report.None("RFC 2782"), "a target of \".\" says that there is no service, but there are other SRV records")
			return
		}
	}
}

func uri(s *set, d []byte) {
	text := string(d[4:])
	u, err := url.Parse(text)
	switch {
	case text == "":
		s.refused(report.Must("RFC 7553 §4.4"), "the target is empty")
	case err != nil || u.Scheme == "" || strings.ContainsAny(text, " \t<>\""):
		s.add(fail, report.None("RFC 7553 §4.4"), "%q is not a URI", text)
	case !underscored(s.name):
		s.add(warn, report.None("RFC 7553 §4.1"), "the name does not have the service, as in _http._tcp")
	}
}

func naptr(s *set, d []byte) {
	var fields [3]string
	at := 4
	for i := range fields {
		n := int(d[at])
		fields[i] = string(d[at+1 : at+1+n])
		at += 1 + n
	}
	flags, exp, next := strings.ToUpper(fields[0]), fields[2], nameAt(d, at)
	ref := report.None("RFC 3403 §4.1")
	if strings.Trim(flags, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
		s.add(fail, ref, "the flags %q are not letters or digits", fields[0])
	} else if flags != "" && (len(flags) > 1 || !strings.Contains("SAUP", flags)) {
		s.add(warn, report.None("RFC 3404 §4.3"), "the flag %q is not of any known application (S, A, U, P)", fields[0])
	}
	switch {
	case exp != "" && next != ".":
		s.add(fail, report.Should("RFC 3403 §4.1"), "it has an expression and also the name %s: only one of them can be used", next)
	case exp == "" && next == "." && strings.Trim(fields[1], " ") == "":
		s.add(warn, ref, "it has no service, no expression and no name: it does nothing")
	case exp == "" && next == ".":
		s.add(warn, ref, "it has no expression and no name, so it leads nowhere")
	case flags == "U" && exp == "":
		s.add(fail, report.None("RFC 3404 §4.3"), "the flag U gives a URI, which needs an expression")
	case (flags == "S" || flags == "A") && next == ".":
		s.add(warn, report.None("RFC 3404 §4.3"), "the flag %s gives a name, but there is none", flags)
	}
	if exp != "" {
		if why := substitution(exp); why != "" {
			s.refused(report.None("RFC 3402 §3.2"), "the expression %q %s", exp, why)
		}
	}
}

// substitution says what is wrong with an expression such as !^.*$!sip:info@example.com!i.
func substitution(exp string) string {
	delim := exp[0]
	if delim >= '1' && delim <= '9' || delim == 'i' || delim == '\\' || delim == 0 {
		return "begins with a character that cannot separate its parts"
	}
	var parts []string
	part := []byte{}
	for i := 1; i < len(exp); i++ {
		switch {
		case exp[i] == '\\' && i+1 < len(exp):
			if exp[i+1] != delim {
				part = append(part, '\\')
			}
			i++
			part = append(part, exp[i])
		case exp[i] == delim:
			parts, part = append(parts, string(part)), []byte{}
		default:
			part = append(part, exp[i])
		}
	}
	if len(parts) != 2 {
		return fmt.Sprintf("does not have its two parts between three %q", delim)
	}
	if f := string(part); strings.Trim(f, "i") != "" {
		return fmt.Sprintf("has the flag %q, and only i exists", f)
	}
	re, err := regexp.CompilePOSIX(parts[0])
	if err != nil {
		if strings.Contains(parts[0], "[[:") || strings.Contains(parts[0], `\`) {
			return "" // Go does not know all that POSIX allows
		}
		return "is not valid: " + strings.TrimPrefix(err.Error(), "error parsing regexp: ")
	}
	for i := 0; i+1 < len(parts[1]); i++ {
		if parts[1][i] != '\\' {
			continue
		}
		i++
		if n := parts[1][i]; n >= '1' && n <= '9' && int(n-'0') > re.NumSubexp() {
			return fmt.Sprintf(`uses \%c, but has %d groups`, n, re.NumSubexp())
		}
	}
	return ""
}

func loc(s *set, d []byte) {
	if d[0] != 0 {
		s.add(warn, report.None("RFC 1876 §2"), "the version %d does not exist", d[0])
		return
	}
	for i, max := range []int64{90, 180} {
		if v := int64(binary.BigEndian.Uint32(d[4+4*i:])) - 1<<31; v > max*3600000 || -v > max*3600000 {
			s.refused(report.None("RFC 1876 §2"), "the %s is over %d degrees", []string{"latitude", "longitude"}[i], max)
		}
	}
}

func resinfo(s *set, d []byte) {
	ref := report.None("RFC 9606 §5")
	seen := map[string]bool{}
	for _, item := range dnsmsg.CharStrings(d) {
		key, value, has := strings.Cut(string(item), "=")
		key = strings.ToLower(key)
		if seen[key] {
			s.add(warn, ref, "%s appears twice, and only the first counts", key)
		}
		seen[key] = true
		switch key {
		case "qnamemin":
			if has {
				s.add(warn, ref, "qnamemin takes no value")
			}
		case "exterr":
			for _, r := range strings.Split(value, ",") {
				from, to, _ := strings.Cut(r, "-")
				if to == "" {
					to = from
				}
				a, err1 := strconv.ParseUint(from, 10, 16)
				b, err2 := strconv.ParseUint(to, 10, 16)
				if err1 != nil || err2 != nil || a > b {
					s.add(fail, ref, "%q is not a code nor a range of extended errors", r)
				}
			}
		case "infourl":
			if u, err := url.Parse(value); err != nil || u.Scheme != "https" || u.Host == "" {
				s.add(fail, ref, "%q is not a URL of https", value)
			}
		default:
			if !strings.HasPrefix(key, "temp-") {
				s.add(warn, report.Must("RFC 9606 §4"), "the key %q is not registered, and does not begin with temp-", key)
			}
		}
	}
}

func resinfoSet(s *set) {
	if len(s.data) > 1 {
		s.refused(report.Must("RFC 9606 §3"), "there are %d records, and only one is allowed", len(s.data))
	}
}
