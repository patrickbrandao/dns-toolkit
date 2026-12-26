package dnsmsg

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// field is one element of an RDATA layout.
type field byte

const (
	fU8 field = iota
	fU16
	fU32
	fPeriod // 32-bit seconds, accepts units as in 1h30m
	fTime   // YYYYMMDDHHmmSS
	fAlg    // DNSSEC algorithm, accepts mnemonics
	fType
	fIPv4
	fIPv6
	fName      // lowercased in the canonical form
	fNameExact // case kept in the canonical form
	fStr       // character-string
	fStrs      // one or more, to the end
	fTag       // CAA tag
	fOctets    // quoted text without a length, to the end
	fHex       // to the end
	fB64       // to the end
	fSalt      // length and hexadecimal, "-" when empty
	fHash      // length and base32hex
	fBitmap    // type bitmap, to the end
	fSvc       // SvcParams, to the end
	fEUI48
	fEUI64
	fNode64 // four groups of four hexadecimal digits
	fLOC
	fCertType // accepts mnemonics
	fScheme   // of DSYNC, accepts and writes the mnemonic (RFC 9859 section 2.2)
	fU64
	fWKS // this and those below: see whole.go
	fAPL
	fIPSECKEY
	fHIP
	fAMTRELAY
	fNSAP
)

// layouts describes the RDATA of every type this package can read and write as
// text. Types that are not here only have the generic form of RFC 3597.
var layouts = map[uint16][]field{
	1: {fIPv4}, 2: {fName}, 3: {fName}, 4: {fName}, 5: {fName}, 7: {fName}, 8: {fName}, 9: {fName}, 12: {fName},
	6:  {fName, fName, fU32, fPeriod, fPeriod, fPeriod, fPeriod},
	13: {fStr, fStr}, 14: {fName, fName}, 15: {fU16, fName}, 16: {fStrs}, 17: {fName, fName}, 18: {fU16, fName},
	19: {fStr}, 20: {fStrs}, 21: {fU16, fName}, 24: {fType, fAlg, fU8, fU32, fTime, fTime, fU16, fName, fB64},
	25: {fU16, fU8, fAlg, fB64}, 26: {fU16, fName, fName}, 28: {fIPv6}, 29: {fLOC}, 33: {fU16, fU16, fU16, fName},
	35: {fU16, fU16, fStr, fStr, fStr, fName}, 36: {fU16, fName}, 37: {fCertType, fU16, fAlg, fB64}, 39: {fName},
	43: {fU16, fAlg, fU8, fHex}, 44: {fU8, fU8, fHex},
	46: {fType, fAlg, fU8, fU32, fTime, fTime, fU16, fName, fB64},
	47: {fNameExact, fBitmap}, 48: {fU16, fU8, fAlg, fB64}, 49: {fB64},
	50: {fU8, fU8, fU16, fSalt, fHash, fBitmap}, 51: {fU8, fU8, fU16, fSalt},
	52: {fU8, fU8, fU8, fHex}, 53: {fU8, fU8, fU8, fHex}, 59: {fU16, fAlg, fU8, fHex}, 60: {fU16, fU8, fAlg, fB64},
	61: {fB64}, 62: {fU32, fU16, fBitmap}, 63: {fU32, fU8, fU8, fHex}, 64: {fU16, fNameExact, fSvc}, 65: {fU16, fNameExact, fSvc},
	66: {fType, fScheme, fU16, fNameExact}, 99: {fStrs}, 104: {fU16, fNode64}, 105: {fU16, fIPv4}, 106: {fU16, fNode64}, 107: {fU16, fNameExact},
	108: {fEUI48}, 109: {fEUI64}, 256: {fU16, fU16, fOctets}, 257: {fU8, fTag, fOctets}, 258: {fStrs}, 261: {fStrs},
	11: {fWKS}, 22: {fNSAP}, 23: {fNameExact}, 27: {fStr, fStr, fStr}, 31: {fHex}, 32: {fHex}, 42: {fAPL}, 45: {fIPSECKEY}, 55: {fHIP},
	56: {fStrs}, 57: {fU16, fU8, fAlg, fB64}, 58: {fNameExact, fNameExact}, 67: {fB64}, 68: {fB64}, 260: {fAMTRELAY},
	262: {fStrs}, 263: {fStrs}, 264: {fU64},
	32768: {fU16, fAlg, fU8, fHex}, 32769: {fU16, fAlg, fU8, fHex},
}

// HasLayout reports whether the format of the type is known, so its RDATA can
// be checked.
func HasLayout(typ uint16) bool { return layouts[typ] != nil }

var fixedSize = map[field]int{
	fU8: 1, fScheme: 1, fU16: 2, fCertType: 2, fU32: 4, fU64: 8, fPeriod: 4, fTime: 4, fAlg: 1, fType: 2, fIPv4: 4, fIPv6: 16, fEUI48: 6, fEUI64: 8, fNode64: 8, fLOC: 16,
}

var errRDATA = errors.New("dns: malformed RDATA")

// eachField walks RDATA at src[off:end]. Names may be compressed, in which case
// src must be the whole message. A type without a layout is one opaque field.
func eachField(typ uint16, src []byte, off, end int, visit func(f field, raw []byte, name string)) error {
	for _, f := range layouts[typ] {
		if f == fName || f == fNameExact {
			if off >= end {
				return errRDATA
			}
			name, next, err := DecodeName(src, off)
			if err != nil {
				return err
			}
			if next > end {
				return errRDATA
			}
			visit(f, nil, name)
			off = next
			continue
		}
		n, fixed := fixedSize[f]
		switch {
		case fixed:
		case f == fStr || f == fTag || f == fSalt || f == fHash:
			if off >= end {
				return errRDATA
			}
			n = 1 + int(src[off])
		default:
			n = end - off
		}
		if off+n > end {
			return errRDATA
		}
		raw := src[off : off+n]
		switch f {
		case fStrs:
			if n == 0 {
				return errRDATA
			}
			for p := 0; p < n; p += 1 + int(raw[p]) {
				if p+1+int(raw[p]) > n {
					return errRDATA
				}
			}
		case fBitmap:
			if _, ok := bitmapTypes(raw); !ok {
				return errRDATA
			}
		case fSvc:
			if _, ok := svcParams(raw); !ok {
				return errRDATA
			}
		default:
			if w, ok := wholes[f]; ok {
				if _, ok := w.text(raw); !ok {
					return errRDATA
				}
			}
		}
		visit(f, raw, "")
		off += n
	}
	if layouts[typ] != nil && off != end {
		return errRDATA
	}
	return nil
}

// Expand returns the RDATA of rr without name compression. It fails when the
// RDATA does not have the format of its type.
func (m *Message) Expand(rr RR) ([]byte, error) {
	src, off := rr.Data, 0
	if m.Wire != nil {
		src, off = m.Wire, rr.DataOffset
	}
	return expandRDATA(rr.Type, src, off, off+len(rr.Data))
}

// expandRDATA writes the names that are fields of the types in lower in lowercase.
func expandRDATA(typ uint16, src []byte, off, end int, lower ...field) ([]byte, error) {
	if layouts[typ] == nil || off == end { // an empty RDATA is valid in updates
		return append([]byte(nil), src[off:end]...), nil
	}
	var out []byte
	var bad error
	err := eachField(typ, src, off, end, func(f field, raw []byte, name string) {
		if f != fName && f != fNameExact {
			out = append(out, raw...)
			return
		}
		if slices.Contains(lower, f) {
			name = LowerName(name)
		}
		var nerr error
		if out, nerr = EncodeName(out, name); nerr != nil && bad == nil {
			bad = nerr
		}
	})
	if err == nil {
		err = bad
	}
	return out, err
}

// CanonicalRDATA is the form signatures are computed on (RFC 4034 section 6.2):
// data must not be compressed.
func CanonicalRDATA(typ uint16, data []byte) ([]byte, error) {
	return expandRDATA(typ, data, 0, len(data), fName)
}

// LowerNames returns uncompressed RDATA with every name in lowercase, also those
// whose case counts in signatures. It is for comparing: the case of names never
// makes a different record (RFC 4343).
func LowerNames(typ uint16, data []byte) ([]byte, error) {
	return expandRDATA(typ, data, 0, len(data), fName, fNameExact)
}

// CheckRDATA reports whether uncompressed RDATA has the format of its type.
func CheckRDATA(typ uint16, data []byte) error {
	return eachField(typ, data, 0, len(data), func(field, []byte, string) {})
}

// LowerName is name in lowercase and without the final dot.
func LowerName(name string) string { return strings.ToLower(Fqdn(name)) }

// RDATAText renders uncompressed RDATA as in a zone file, with absolute names.
func RDATAText(typ uint16, data []byte) string {
	if text, ok := rdataText(typ, data, true); ok {
		return text
	}
	return strings.TrimSpace(fmt.Sprintf(`\# %d %s`, len(data), strings.ToUpper(hex.EncodeToString(data))))
}

// Dotted is name as written in zone files when it is absolute.
func Dotted(name string) string {
	if name = Fqdn(name); name == "." {
		return name
	}
	return name + "."
}

func rdataText(typ uint16, data []byte, dots bool) (string, bool) {
	if layouts[typ] == nil {
		return "", false
	}
	var out []string
	add := func(s string) { out = append(out, s) }
	valid := true
	err := eachField(typ, data, 0, len(data), func(f field, raw []byte, name string) {
		switch f {
		case fName, fNameExact:
			if dots {
				name = Dotted(name)
			}
			add(name)
		case fU8, fAlg:
			add(itoa(int(raw[0])))
		case fScheme:
			if raw[0] == 1 {
				add("NOTIFY")
			} else {
				add(itoa(int(raw[0])))
			}
		case fU16, fCertType:
			add(itoa(int(binary.BigEndian.Uint16(raw))))
		case fU32, fPeriod:
			add(strconv.FormatUint(uint64(binary.BigEndian.Uint32(raw)), 10))
		case fU64:
			add(strconv.FormatUint(binary.BigEndian.Uint64(raw), 10))
		case fTime:
			add(time.Unix(int64(binary.BigEndian.Uint32(raw)), 0).UTC().Format(sigTime))
		case fType:
			add(TypeName(binary.BigEndian.Uint16(raw)))
		case fIPv4, fIPv6:
			a, _ := netip.AddrFromSlice(raw)
			add(a.String())
		case fStr:
			add(escapeValue(raw[1:]))
		case fTag:
			add(escapeLabel(raw[1:])) // only letters and digits are valid, but it came from the network
			valid = valid && validTag(raw[1:])
		case fStrs:
			for p := 0; p < len(raw); p += 1 + int(raw[p]) {
				add(escapeValue(raw[p+1 : p+1+int(raw[p])]))
			}
		case fOctets:
			add(escapeValue(raw))
		case fHex:
			add(strings.ToUpper(hex.EncodeToString(raw)))
		case fB64:
			add(base64.StdEncoding.EncodeToString(raw))
		case fSalt:
			if len(raw) == 1 {
				add("-")
			} else {
				add(strings.ToUpper(hex.EncodeToString(raw[1:])))
			}
		case fHash:
			add(Base32Hex(raw[1:]))
		case fBitmap:
			types, _ := bitmapTypes(raw)
			for _, t := range types {
				add(TypeName(t))
			}
		case fSvc:
			text, _ := svcParams(raw)
			add(strings.TrimSpace(text))
			valid = valid && svcReadable(raw)
		case fEUI48, fEUI64, fNode64:
			sep, size := "-", 1
			if f == fNode64 {
				sep, size = ":", 2
			}
			var parts []string
			for i := 0; i < len(raw); i += size {
				parts = append(parts, hex.EncodeToString(raw[i:i+size]))
			}
			add(strings.Join(parts, sep))
		case fLOC:
			text, ok := locText(raw)
			valid = valid && ok
			add(text)
		default:
			text, _ := wholes[f].text(raw)
			add(text)
		}
	})
	return strings.TrimSpace(strings.Join(out, " ")), err == nil && valid
}

// validTag reports whether a CAA tag has only letters and digits (RFC 8659 section 4.1).
func validTag(tag []byte) bool {
	for _, c := range tag {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return len(tag) > 0
}

const sigTime = "20060102150405"

var base32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// Base32Hex encodes an NSEC3 hash as in owner names (RFC 5155 section 3.3).
func Base32Hex(b []byte) string { return base32hex.EncodeToString(b) }

// ParseBase32Hex is the inverse of Base32Hex.
func ParseBase32Hex(s string) ([]byte, error) {
	s = strings.ToUpper(s)
	b, err := base32hex.DecodeString(s)
	if err == nil && Base32Hex(b) != s {
		err = errors.New("base32hex text has bits left over")
	}
	return b, err
}

func bitmapTypes(b []byte) ([]uint16, bool) {
	var out []uint16
	last := -1
	for len(b) > 0 {
		if len(b) < 2 || int(b[0]) <= last || b[1] == 0 || b[1] > 32 || len(b) < 2+int(b[1]) {
			return nil, false
		}
		last = int(b[0])
		for i, octet := range b[2 : 2+int(b[1])] {
			for bit := 0; bit < 8; bit++ {
				if octet&(0x80>>bit) != 0 {
					out = append(out, uint16(last<<8|i<<3|bit))
				}
			}
		}
		b = b[2+int(b[1]):]
	}
	return out, true
}

// TypeBitmap encodes types as in NSEC and NSEC3 records (RFC 4034 section 4.1.2).
func TypeBitmap(types []uint16) []byte {
	types = append([]uint16(nil), types...)
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	var out []byte
	for i := 0; i < len(types); {
		window := types[i] >> 8
		var bits [32]byte
		n := 0
		for ; i < len(types) && types[i]>>8 == window; i++ {
			low := types[i] & 0xFF
			bits[low>>3] |= 0x80 >> (low & 7)
			n = int(low>>3) + 1
		}
		out = append(append(out, byte(window), byte(n)), bits[:n]...)
	}
	return out
}

// Algorithms has the DNSSEC algorithm mnemonics (the IANA registry, RFC 9904).
var Algorithms = map[uint8]string{
	1: "RSAMD5", 2: "DH", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "NSEC3RSASHA1", 8: "RSASHA256", 10: "RSASHA512",
	12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}

// AlgorithmName is the mnemonic, or the number when there is none.
func AlgorithmName(a uint8) string {
	if n, ok := Algorithms[a]; ok {
		return n
	}
	return itoa(int(a))
}

// Token is a word of a zone file. Escapes are not resolved.
type Token struct {
	Text   string
	Quoted bool
}

// Tokens makes unquoted tokens, except for words written between quotes.
func Tokens(words ...string) []Token {
	out := make([]Token, len(words))
	for i, w := range words {
		if len(w) > 1 && w[0] == '"' && w[len(w)-1] == '"' {
			out[i] = Token{w[1 : len(w)-1], true}
		} else {
			out[i] = Token{Text: w}
		}
	}
	return out
}

// AbsoluteName resolves a name of a zone file against origin.
func AbsoluteName(s, origin string) (string, error) {
	if s == "@" {
		return Fqdn(origin), nil
	}
	if s == "" {
		return "", ErrEmptyLabel
	}
	name := s
	if !strings.HasSuffix(s, ".") || escapedAt(s, len(s)-1) {
		name = s + "." + Fqdn(origin)
		if Fqdn(origin) == "." {
			name = s
		}
	}
	wire, err := EncodeName(nil, name)
	if err != nil {
		return "", err
	}
	out, _, err := DecodeName(wire, 0)
	return out, err
}

// ParsePeriod reads seconds, or a period with units such as 1h30m or 2W.
func ParsePeriod(s string) (uint32, error) {
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(n), nil
	}
	units := map[byte]uint64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}
	var total, n uint64
	digits := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			n, digits = n*10+uint64(c-'0'), true
			if n > 1<<32 {
				return 0, fmt.Errorf("period %q is too long", s)
			}
			continue
		}
		u := units[c|0x20]
		if u == 0 || !digits {
			return 0, fmt.Errorf("invalid period %q", s)
		}
		total += n * u
		n, digits = 0, false
	}
	if digits || total == 0 && !strings.ContainsAny(s, "0") || total > 1<<32-1 {
		return 0, fmt.Errorf("invalid period %q", s)
	}
	return uint32(total), nil
}

// ParseRDATA reads the RDATA of a record as written in a zone file, including
// the generic form of RFC 3597.
func ParseRDATA(typ uint16, words []Token, origin string) ([]byte, error) {
	if len(words) > 0 && words[0].Text == `\#` && !words[0].Quoted {
		if len(words) < 2 {
			return nil, errors.New(`\# needs a length`)
		}
		n, err := strconv.Atoi(words[1].Text)
		if err != nil {
			return nil, fmt.Errorf("invalid length %q", words[1].Text)
		}
		data, err := hex.DecodeString(join(words[2:]))
		if err != nil {
			return nil, err
		}
		if len(data) != n {
			return nil, fmt.Errorf(`\# %d has %d bytes`, n, len(data))
		}
		return data, CheckRDATA(typ, data)
	}
	layout := layouts[typ]
	if layout == nil {
		return nil, fmt.Errorf(`the text form of %s is not supported; write it as \# (RFC 3597)`, TypeName(typ))
	}
	var out []byte
	for _, f := range layout {
		if len(words) == 0 && f != fHex && f != fB64 && f != fBitmap && f != fSvc && f != fAPL {
			return nil, errors.New("missing fields")
		}
		used, data, err := parseField(f, words, origin)
		if err != nil {
			return nil, err
		}
		out = append(out, data...)
		words = words[used:]
	}
	if len(words) > 0 {
		return nil, fmt.Errorf("extra text %q", words[0].Text)
	}
	if len(out) > 65535 {
		return nil, ErrTooLarge
	}
	return out, CheckRDATA(typ, out)
}

func join(words []Token) string {
	var sb strings.Builder
	for _, w := range words {
		sb.WriteString(w.Text)
	}
	return sb.String()
}

func parseField(f field, words []Token, origin string) (used int, data []byte, err error) {
	charString := func(w Token) ([]byte, error) {
		b, err := Unescape(w.Text)
		if err == nil && len(b) > 255 {
			err = fmt.Errorf("character-string of %d bytes; the limit is 255", len(b))
		}
		return append([]byte{byte(len(b))}, b...), err
	}
	used = 1
	var n uint64
	switch f {
	case fScheme:
		if strings.EqualFold(words[0].Text, "NOTIFY") {
			return 1, []byte{1}, nil
		}
		n, err = number(words[0].Text, 8)
		data = []byte{byte(n)}
	case fU8:
		n, err = number(words[0].Text, 8)
		data = []byte{byte(n)}
	case fU16:
		n, err = number(words[0].Text, 16)
		data = binary.BigEndian.AppendUint16(nil, uint16(n))
	case fCertType:
		code, known := certTypes[strings.ToUpper(words[0].Text)]
		if !known {
			n, err = number(words[0].Text, 16)
			code = uint16(n)
		}
		data = binary.BigEndian.AppendUint16(nil, code)
	case fU64:
		n, err = number(words[0].Text, 64)
		data = binary.BigEndian.AppendUint64(nil, n)
	case fU32:
		n, err = number(words[0].Text, 32)
		data = binary.BigEndian.AppendUint32(nil, uint32(n))
	case fPeriod:
		var p uint32
		p, err = ParsePeriod(words[0].Text)
		data = binary.BigEndian.AppendUint32(nil, p)
	case fTime:
		if t, terr := time.Parse(sigTime, words[0].Text); terr == nil {
			data = binary.BigEndian.AppendUint32(nil, uint32(t.Unix()))
		} else {
			n, err = number(words[0].Text, 32)
			data = binary.BigEndian.AppendUint32(nil, uint32(n))
		}
	case fAlg:
		for a, name := range Algorithms {
			if strings.EqualFold(name, words[0].Text) {
				return 1, []byte{a}, nil
			}
		}
		n, err = number(words[0].Text, 8)
		data = []byte{byte(n)}
	case fType:
		t, ok := TypeByName(strings.ToUpper(words[0].Text))
		if !ok {
			err = fmt.Errorf("unknown type %q", words[0].Text)
		}
		data = binary.BigEndian.AppendUint16(nil, t)
	case fIPv4, fIPv6:
		a, perr := netip.ParseAddr(words[0].Text)
		if perr != nil || a.Is4() != (f == fIPv4) || a.Zone() != "" {
			return 0, nil, fmt.Errorf("invalid address %q", words[0].Text)
		}
		data = a.AsSlice()
	case fName, fNameExact:
		var name string
		if name, err = AbsoluteName(words[0].Text, origin); err == nil {
			data, err = EncodeName(nil, name)
		}
	case fStr:
		data, err = charString(words[0])
	case fTag:
		if n := len(words[0].Text); n == 0 || n > 255 { // RFC 8659 section 4.1
			return 0, nil, fmt.Errorf("a tag has 1 to 255 characters, not %d", n)
		}
		data = append([]byte{byte(len(words[0].Text))}, words[0].Text...)
		for _, c := range words[0].Text {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				err = fmt.Errorf("invalid tag %q", words[0].Text)
			}
		}
	case fStrs:
		used = len(words)
		for _, w := range words {
			s, serr := charString(w)
			if serr != nil {
				return 0, nil, serr
			}
			data = append(data, s...)
		}
	case fOctets:
		data, err = Unescape(words[0].Text)
	case fHex:
		used = len(words)
		data, err = hex.DecodeString(join(words))
	case fB64:
		used = len(words)
		data, err = strictBase64.DecodeString(join(words))
	case fSalt:
		if words[0].Text != "-" {
			data, err = hex.DecodeString(words[0].Text)
		}
		if len(data) > 255 {
			err = errors.New("the salt is too long")
		}
		data = append([]byte{byte(len(data))}, data...)
	case fHash:
		data, err = ParseBase32Hex(words[0].Text)
		if n := len(data); err == nil && (n == 0 || n > 255) { // RFC 5155 section 3.1.6
			err = fmt.Errorf("a hash has 1 to 255 octets, not %d", n)
		}
		data = append([]byte{byte(len(data))}, data...)
	case fBitmap:
		used = len(words)
		var types []uint16
		for _, w := range words {
			t, ok := TypeByName(strings.ToUpper(w.Text))
			if !ok {
				return 0, nil, fmt.Errorf("unknown type %q", w.Text)
			}
			types = append(types, t)
		}
		data = TypeBitmap(types)
	case fSvc:
		used = len(words)
		data, err = parseSvcParams(words)
	case fEUI48, fEUI64, fNode64:
		data, err = hex.DecodeString(strings.NewReplacer("-", "", ":", "").Replace(words[0].Text))
		if err == nil && len(data) != fixedSize[f] {
			err = fmt.Errorf("%q does not have %d bytes", words[0].Text, fixedSize[f])
		}
	case fLOC:
		used = len(words)
		data, err = parseLOC(words)
	default:
		used = len(words)
		data, err = wholes[f].parse(words, origin)
	}
	if err != nil {
		return 0, nil, err
	}
	return used, data, nil
}

// parseSvcParams reads key=value pairs (RFC 9460 section 2.1). The tokenizer
// gives key="value" as one word with the quotes inside.
func parseSvcParams(words []Token) ([]byte, error) {
	type param struct {
		key uint16
		val []byte
	}
	var params []param
	for _, w := range words {
		name, val, hasVal := strings.Cut(w.Text, "=")
		if len(val) > 1 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		key, ok := numbered(name, "key")
		for k, n := range svcParamNames {
			if n == name {
				key, ok = k, true
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown service parameter %q", name)
		}
		p := param{key: key}
		var err error
		switch {
		case !hasVal:
		case name == "mandatory":
			var keys []int
			for _, k := range strings.Split(val, ",") {
				kk, ok := numbered(k, "key")
				for n, s := range svcParamNames {
					if s == k {
						kk, ok = n, true
					}
				}
				if !ok {
					return nil, fmt.Errorf("unknown service parameter %q", k)
				}
				keys = append(keys, int(kk))
			}
			sort.Ints(keys)
			for _, k := range keys {
				p.val = binary.BigEndian.AppendUint16(p.val, uint16(k))
			}
		case name == "alpn":
			raw, uerr := Unescape(val)
			err = uerr
			var item []byte
			flush := func() {
				if len(item) == 0 || len(item) > 255 {
					err = fmt.Errorf("invalid alpn %q", val)
				}
				p.val = append(append(p.val, byte(len(item))), item...)
				item = nil
			}
			for i := 0; i < len(raw); i++ {
				switch {
				case raw[i] == '\\' && i+1 < len(raw):
					i++
					item = append(item, raw[i])
				case raw[i] == ',':
					flush()
				default:
					item = append(item, raw[i])
				}
			}
			flush()
		case name == "port":
			n, perr := strconv.ParseUint(val, 10, 16)
			p.val, err = binary.BigEndian.AppendUint16(nil, uint16(n)), perr
		case name == "ipv4hint" || name == "ipv6hint":
			for _, s := range strings.Split(val, ",") {
				a, aerr := netip.ParseAddr(s)
				if aerr != nil || a.Is4() != (name == "ipv4hint") {
					return nil, fmt.Errorf("invalid address %q in %s", s, name)
				}
				p.val = append(p.val, a.AsSlice()...)
			}
		case name == "ech":
			p.val, err = strictBase64.DecodeString(val)
		default:
			p.val, err = Unescape(val)
		}
		if err != nil {
			return nil, fmt.Errorf("service parameter %s: %w", name, err)
		}
		if _, ok := svcParamValue(p.key, p.val); !ok {
			return nil, fmt.Errorf("service parameter %s has an invalid value", name)
		}
		params = append(params, p)
	}
	sort.SliceStable(params, func(i, j int) bool { return params[i].key < params[j].key })
	var out []byte
	for i, p := range params {
		if i > 0 && params[i-1].key == p.key {
			return nil, fmt.Errorf("service parameter %s appears twice", svcParamName(p.key))
		}
		out = binary.BigEndian.AppendUint16(out, p.key)
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.val)))
		out = append(out, p.val...)
	}
	return out, nil
}

// locText renders LOC RDATA (RFC 1876).
func locText(b []byte) (string, bool) {
	if len(b) != 16 || b[0] != 0 {
		return "", false
	}
	coord := func(v uint32, pos, neg string) string {
		d, dir := int64(v)-1<<31, pos
		if d < 0 {
			d, dir = -d, neg
		}
		return fmt.Sprintf("%d %d %d.%03d %s", d/3600000, d/60000%60, d/1000%60, d%1000, dir)
	}
	size := func(v byte) string {
		cm := int64(v >> 4)
		for i := 0; i < int(v&15); i++ {
			cm *= 10
		}
		if cm%100 == 0 {
			return fmt.Sprintf("%dm", cm/100)
		}
		return fmt.Sprintf("%d.%02dm", cm/100, cm%100)
	}
	alt := int64(binary.BigEndian.Uint32(b[12:])) - 10000000
	sign := ""
	if alt < 0 {
		alt, sign = -alt, "-"
	}
	return fmt.Sprintf("%s %s %s%d.%02dm %s %s %s", coord(binary.BigEndian.Uint32(b[4:]), "N", "S"),
		coord(binary.BigEndian.Uint32(b[8:]), "E", "W"), sign, alt/100, alt%100, size(b[1]), size(b[2]), size(b[3])), true
}

func parseLOC(words []Token) ([]byte, error) {
	bad := errors.New("invalid LOC")
	out := []byte{0, 0x12, 0x16, 0x13} // 1 m, 10000 m and 10 m
	coord := func(pos, neg string, max float64) error {
		var parts [3]float64
		for i := 0; ; i++ {
			if len(words) == 0 {
				return bad
			}
			w := strings.ToUpper(words[0].Text)
			words = words[1:]
			if w == pos || w == neg {
				ms := int64(parts[0]*3600000 + parts[1]*60000 + parts[2]*1000 + 0.5)
				if i == 0 || float64(ms) > max*3600000 || parts[1] >= 60 || parts[2] >= 60 {
					return bad
				}
				if w == neg {
					ms = -ms
				}
				out = binary.BigEndian.AppendUint32(out, uint32(ms+1<<31))
				return nil
			}
			v, err := strconv.ParseFloat(w, 64)
			if i > 2 || err != nil || v < 0 {
				return bad
			}
			parts[i] = v
		}
	}
	if err := coord("N", "S", 90); err != nil {
		return nil, err
	}
	if err := coord("E", "W", 180); err != nil {
		return nil, err
	}
	for i, w := range words {
		v, err := strconv.ParseFloat(strings.TrimSuffix(strings.ToLower(w.Text), "m"), 64)
		if err != nil || i > 3 {
			return nil, bad
		}
		if i == 0 {
			if v < -100000 || v > 42849672.95 {
				return nil, bad
			}
			out = binary.BigEndian.AppendUint32(out, uint32(int64(v*100+10000000.5)))
			continue
		}
		cm, e := int64(v*100+0.5), byte(0)
		for cm > 9 {
			cm, e = cm/10, e+1
		}
		if v < 0 || e > 9 {
			return nil, bad
		}
		out[i] = byte(cm)<<4 | e
	}
	if len(words) == 0 {
		return nil, bad
	}
	return out, nil
}

// BitmapTypes lists the types of an NSEC or NSEC3 bitmap; nil if malformed.
func BitmapTypes(b []byte) []uint16 {
	types, _ := bitmapTypes(b)
	return types
}
