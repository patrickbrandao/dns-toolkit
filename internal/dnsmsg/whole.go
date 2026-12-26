package dnsmsg

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// whole is a field that takes the rest of the RDATA, whose parts depend on each
// other. Names inside it are never compressed, and keep their case in the canonical
// form: none of these types is in the list of RFC 4034 section 6.2.
type whole struct {
	text  func(b []byte) (string, bool)
	parse func(words []Token, origin string) ([]byte, error)
}

var wholes = map[field]whole{
	fWKS:      {wksText, parseWKS},
	fAPL:      {aplText, parseAPL},
	fIPSECKEY: {ipseckeyText, parseIPSECKEY},
	fHIP:      {hipText, parseHIP},
	fAMTRELAY: {amtrelayText, parseAMTRELAY},
	fNSAP:     {nsapText, parseNSAP},
}

// strictBase64 refuses text with bits left over at the end, as BIND does: it was cut or
// mistyped.
var strictBase64 = base64.StdEncoding.Strict()

var errFields = errors.New("missing fields")

// number reads a decimal number of a zone file.
func number(s string, bits int) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, bits)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number of %d bits", s, bits)
	}
	return n, nil
}

// wksPorts are the services that zone files name most. Others are written as numbers.
var wksPorts = map[string]uint16{"ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "time": 37, "nameserver": 42,
	"nicname": 43, "whois": 43, "domain": 53, "tftp": 69, "gopher": 70, "finger": 79, "http": 80, "kerberos": 88, "hostname": 101, "pop2": 109, "pop3": 110,
	"sunrpc": 111, "auth": 113, "sftp": 115, "nntp": 119, "ntp": 123, "imap": 143, "snmp": 161, "irc": 194, "ldap": 389, "https": 443}

// wksText renders WKS RDATA (RFC 1035 section 3.4.2).
func wksText(b []byte) (string, bool) {
	if len(b) < 5 || len(b) > 5+8192 {
		return "", false
	}
	out := []string{netip.AddrFrom4([4]byte(b[:4])).String(), itoa(int(b[4]))}
	for i, octet := range b[5:] {
		for bit := 0; bit < 8; bit++ {
			if octet&(0x80>>bit) != 0 {
				out = append(out, itoa(i*8+bit))
			}
		}
	}
	return strings.Join(out, " "), true
}

func parseWKS(words []Token, _ string) ([]byte, error) {
	if len(words) < 2 {
		return nil, errFields
	}
	a, err := netip.ParseAddr(words[0].Text)
	if err != nil || !a.Is4() {
		return nil, fmt.Errorf("invalid address %q", words[0].Text)
	}
	proto, known := map[string]uint64{"icmp": 1, "tcp": 6, "udp": 17}[strings.ToLower(words[1].Text)]
	if !known {
		if proto, err = number(words[1].Text, 8); err != nil {
			return nil, err
		}
	}
	var bits []byte
	for _, w := range words[2:] {
		port, known := wksPorts[strings.ToLower(w.Text)]
		if !known {
			n, err := number(w.Text, 16)
			if err != nil {
				return nil, err
			}
			port = uint16(n)
		}
		for len(bits) <= int(port>>3) {
			bits = append(bits, 0)
		}
		bits[port>>3] |= 0x80 >> (port & 7)
	}
	return append(append(a.AsSlice(), byte(proto)), bits...), nil
}

// aplText renders APL RDATA, which may be empty (RFC 3123).
func aplText(b []byte) (string, bool) {
	var out []string
	for len(b) > 0 {
		if len(b) < 4 {
			return "", false
		}
		family, bits, n := binary.BigEndian.Uint16(b), int(b[2]), int(b[3]&0x7F)
		size := map[uint16]int{1: 4, 2: 16}[family]
		if size == 0 || n > size || bits > size*8 || len(b) < 4+n || n > 0 && b[3+n] == 0 { // no zero octets at the end
			return "", false
		}
		addr := make([]byte, size)
		copy(addr, b[4:4+n])
		a, _ := netip.AddrFromSlice(addr)
		not := ""
		if b[3]&0x80 != 0 {
			not = "!"
		}
		out = append(out, fmt.Sprintf("%s%d:%s/%d", not, family, a, bits))
		b = b[4+n:]
	}
	return strings.Join(out, " "), true
}

func parseAPL(words []Token, _ string) ([]byte, error) {
	var out []byte
	for _, w := range words {
		rest, not := strings.CutPrefix(w.Text, "!")
		family, prefix, ok := strings.Cut(rest, ":")
		addr, length, ok2 := strings.Cut(prefix, "/")
		a, err := netip.ParseAddr(addr)
		if !ok || !ok2 || err != nil || a.Zone() != "" || family != map[bool]string{true: "1", false: "2"}[a.Is4()] {
			return nil, fmt.Errorf("%q is not a prefix such as 1:192.0.2.0/24 or !2:2001:db8::/32", w.Text)
		}
		bits, err := number(length, 8)
		if err != nil || int(bits) > a.BitLen() {
			return nil, fmt.Errorf("invalid prefix length %q", length)
		}
		raw := a.AsSlice()
		for len(raw) > 0 && raw[len(raw)-1] == 0 {
			raw = raw[:len(raw)-1]
		}
		n := byte(len(raw))
		if not {
			n |= 0x80
		}
		out = append(append(out, 0, family[0]-'0', byte(bits), n), raw...)
	}
	return out, nil
}

// gatewayText reads the gateway of IPSECKEY or the relay of AMTRELAY, and gives what
// comes after it.
func gatewayText(kind byte, b []byte) (text string, rest []byte, ok bool) {
	switch size := map[byte]int{1: 4, 2: 16}[kind]; {
	case kind == 0:
		return ".", b, true
	case size > 0 && len(b) >= size:
		a, _ := netip.AddrFromSlice(b[:size])
		return a.String(), b[size:], true
	case kind == 3:
		name, next, err := uncompressedName(b)
		return Dotted(name), b[next:], err == nil
	}
	return "", nil, false
}

// uncompressedName reads the name at the start of b.
func uncompressedName(b []byte) (name string, next int, err error) {
	for next < len(b) && b[next] != 0 {
		if b[next] > 63 {
			return "", 0, errRDATA
		}
		next += 1 + int(b[next])
	}
	if next >= len(b) {
		return "", 0, errRDATA
	}
	next++
	name, _, err = DecodeName(b[:next], 0)
	return name, next, err
}

func parseGateway(kind uint64, text, origin string) ([]byte, error) {
	switch kind {
	case 0:
		if text != "." {
			return nil, fmt.Errorf("with type 0 there is no address: write a dot instead of %q", text)
		}
		return nil, nil
	case 1, 2:
		a, err := netip.ParseAddr(text)
		if err != nil || a.Zone() != "" || a.Is4() != (kind == 1) {
			return nil, fmt.Errorf("%q is not an address of type %d", text, kind)
		}
		return a.AsSlice(), nil
	case 3:
		name, err := AbsoluteName(text, origin)
		if err != nil {
			return nil, err
		}
		return EncodeName(nil, name)
	}
	return nil, fmt.Errorf("the type %d is not known", kind)
}

// ipseckeyText renders IPSECKEY RDATA (RFC 4025).
func ipseckeyText(b []byte) (string, bool) {
	if len(b) < 3 {
		return "", false
	}
	gateway, key, ok := gatewayText(b[1], b[3:])
	return strings.TrimSpace(fmt.Sprintf("%d %d %d %s %s", b[0], b[1], b[2], gateway, base64.StdEncoding.EncodeToString(key))), ok
}

func parseIPSECKEY(words []Token, origin string) ([]byte, error) {
	if len(words) < 4 {
		return nil, errFields
	}
	var out []byte
	var kind uint64
	for i, w := range words[:3] {
		n, err := number(w.Text, 8)
		if err != nil {
			return nil, err
		}
		if i == 1 {
			kind = n
		}
		out = append(out, byte(n))
	}
	gateway, err := parseGateway(kind, words[3].Text, origin)
	if err != nil {
		return nil, err
	}
	key, err := strictBase64.DecodeString(join(words[4:]))
	return append(append(out, gateway...), key...), err
}

// amtrelayText renders AMTRELAY RDATA (RFC 8777).
func amtrelayText(b []byte) (string, bool) {
	if len(b) < 2 {
		return "", false
	}
	relay, rest, ok := gatewayText(b[1]&0x7F, b[2:])
	return fmt.Sprintf("%d %d %d %s", b[0], b[1]>>7, b[1]&0x7F, relay), ok && len(rest) == 0
}

func parseAMTRELAY(words []Token, origin string) ([]byte, error) {
	if len(words) != 4 {
		return nil, errors.New("AMTRELAY has four fields: precedence, discovery, type and relay")
	}
	precedence, err := number(words[0].Text, 8)
	if err != nil {
		return nil, err
	}
	discovery, err := number(words[1].Text, 1)
	if err != nil {
		return nil, err
	}
	kind, err := number(words[2].Text, 7)
	if err != nil {
		return nil, err
	}
	relay, err := parseGateway(kind, words[3].Text, origin)
	return append([]byte{byte(precedence), byte(discovery<<7 | kind)}, relay...), err
}

// hipText renders HIP RDATA (RFC 8005): the tag, the key and the rendezvous servers.
func hipText(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	hit, key := int(b[0]), int(binary.BigEndian.Uint16(b[2:]))
	if hit == 0 || key == 0 || len(b) < 4+hit+key {
		return "", false
	}
	out := []string{itoa(int(b[1])), strings.ToUpper(hex.EncodeToString(b[4 : 4+hit])), base64.StdEncoding.EncodeToString(b[4+hit : 4+hit+key])}
	for b = b[4+hit+key:]; len(b) > 0; {
		name, next, err := uncompressedName(b)
		if err != nil {
			return "", false
		}
		out, b = append(out, Dotted(name)), b[next:]
	}
	return strings.Join(out, " "), true
}

func parseHIP(words []Token, origin string) ([]byte, error) {
	if len(words) < 3 {
		return nil, errFields
	}
	alg, err := number(words[0].Text, 8)
	if err != nil {
		return nil, err
	}
	hit, err := hex.DecodeString(words[1].Text)
	if err != nil || len(hit) == 0 || len(hit) > 255 {
		return nil, fmt.Errorf("invalid host identity tag %q", words[1].Text)
	}
	key, err := strictBase64.DecodeString(words[2].Text)
	if err != nil || len(key) == 0 || len(key) > 65535 {
		return nil, errors.New("the host identity is not valid base64; it must be a single word")
	}
	out := binary.BigEndian.AppendUint16([]byte{byte(len(hit)), byte(alg)}, uint16(len(key)))
	out = append(append(out, hit...), key...)
	for _, w := range words[3:] {
		name, err := AbsoluteName(w.Text, origin)
		if err != nil {
			return nil, err
		}
		if out, err = EncodeName(out, name); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// nsapText renders NSAP RDATA (RFC 1706).
func nsapText(b []byte) (string, bool) {
	return "0x" + strings.ToUpper(hex.EncodeToString(b)), len(b) > 0
}

func parseNSAP(words []Token, _ string) ([]byte, error) {
	digits, ok := strings.CutPrefix(strings.ToLower(join(words)), "0x")
	b, err := hex.DecodeString(strings.ReplaceAll(digits, ".", ""))
	if !ok || err != nil || len(b) == 0 {
		return nil, errors.New("an NSAP address is written as 0x and hexadecimal digits")
	}
	return b, nil
}

// certTypes has the mnemonics of the types of certificate (RFC 4398 section 2.1).
var certTypes = map[string]uint16{"PKIX": 1, "SPKI": 2, "PGP": 3, "IPKIX": 4, "ISPKI": 5, "IPGP": 6, "ACPKIX": 7, "IACPKIX": 8, "URI": 253, "OID": 254}

// CharStrings splits the RDATA of TXT and similar types in its strings; nil when it is
// malformed.
func CharStrings(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		n := 1 + int(b[0])
		if n > len(b) {
			return nil
		}
		out, b = append(out, b[1:n]), b[n:]
	}
	return out
}

// SvcParam is a parameter of an SVCB or HTTPS record.
type SvcParam struct {
	Key   uint16
	Value []byte
}

func (p SvcParam) String() string { return svcParamName(p.Key) }

// Valid reports whether the value has the format of its key.
func (p SvcParam) Valid() bool { _, ok := svcParamValue(p.Key, p.Value); return ok }

// SvcParams splits the parameters of an SVCB or HTTPS record. ok is false when they are
// malformed, out of order or repeated.
func SvcParams(b []byte) (params []SvcParam, ok bool) {
	for len(b) >= 4 {
		n := 4 + int(binary.BigEndian.Uint16(b[2:]))
		if n > len(b) {
			return params, false
		}
		params, b = append(params, SvcParam{binary.BigEndian.Uint16(b), b[4:n]}), b[n:]
	}
	return params, len(b) == 0 && sort.SliceIsSorted(params, func(i, j int) bool { return params[i].Key <= params[j].Key })
}
