package dnsmsg

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// svcParamNames are the registered keys this package can decode (RFC 9460
// §14.3.2, RFC 9461).
var svcParamNames = map[uint16]string{
	0: "mandatory", 1: "alpn", 2: "no-default-alpn", 3: "port", 4: "ipv4hint", 5: "ech", 6: "ipv6hint", 7: "dohpath",
}

func svcParamName(key uint16) string {
	if n, ok := svcParamNames[key]; ok {
		return n
	}
	return fmt.Sprintf("key%d", key)
}

// svcParams renders SvcParams in presentation format (RFC 9460 §2.1), with a
// leading space before each one. ok is false when b is malformed.
func svcParams(b []byte) (text string, ok bool) {
	var sb strings.Builder
	for len(b) > 0 {
		if len(b) < 4 {
			return "", false
		}
		key, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if 4+l > len(b) {
			return "", false
		}
		v := b[4 : 4+l]
		b = b[4+l:]
		val, valid := svcParamValue(key, v)
		switch {
		case !valid: // a known key with a wrong value: the generic form loses nothing
			fmt.Fprintf(&sb, " key%d=%s", key, escapeValue(v))
		case val == "":
			sb.WriteString(" " + svcParamName(key))
		default:
			sb.WriteString(" " + svcParamName(key) + "=" + val)
		}
	}
	return sb.String(), true
}

// svcReadable reports whether the text of the parameters gives them back: the keys
// must be in order, once each, and with the values of their formats (RFC 9460 section 2.2).
func svcReadable(b []byte) bool {
	for last := -1; len(b) >= 4; {
		key, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		v := b[4 : 4+l]
		if _, valid := svcParamValue(key, v); !valid || int(key) <= last {
			return false
		}
		for i := 2; key == 0 && i+2 <= len(v); i += 2 { // the list of mandatory keys too
			if binary.BigEndian.Uint16(v[i:]) <= binary.BigEndian.Uint16(v[i-2:]) {
				return false
			}
		}
		last, b = int(key), b[4+l:]
	}
	return true
}

func svcParamValue(key uint16, v []byte) (string, bool) {
	var list []string
	switch key {
	case 0:
		for ; len(v) >= 2; v = v[2:] {
			list = append(list, svcParamName(binary.BigEndian.Uint16(v)))
		}
		return strings.Join(list, ","), len(v) == 0 && len(list) > 0
	case 1:
		for len(v) > 0 {
			n := int(v[0])
			if n == 0 || 1+n > len(v) {
				return "", false
			}
			// Inside an identifier, a comma and a backslash are escaped for the
			// list and then again for the value (RFC 9460 §A.1).
			list = append(list, listEscaper.Replace(string(v[1:1+n])))
			v = v[1+n:]
		}
		return escapeValue([]byte(strings.Join(list, ","))), len(list) > 0
	case 2:
		return "", len(v) == 0
	case 3:
		if len(v) != 2 {
			return "", false
		}
		return fmt.Sprint(binary.BigEndian.Uint16(v)), true
	case 4, 6:
		size := 4
		if key == 6 {
			size = 16
		}
		if len(v) == 0 || len(v)%size != 0 {
			return "", false
		}
		for ; len(v) > 0; v = v[size:] {
			a, _ := netip.AddrFromSlice(v[:size])
			list = append(list, a.String())
		}
		return strings.Join(list, ","), true
	case 5:
		return base64.StdEncoding.EncodeToString(v), len(v) > 0
	}
	if len(v) == 0 {
		return "", true
	}
	return escapeValue(v), true
}

var listEscaper = strings.NewReplacer(`\`, `\\`, `,`, `\,`)

// escapeValue quotes a value, with \DDD for bytes that are not printable
// (RFC 1035 §5.1).
func escapeValue(v []byte) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for _, c := range v {
		switch {
		case c == '"' || c == '\\':
			sb.WriteString(`\` + string(rune(c)))
		case c < 32 || c > 126:
			fmt.Fprintf(&sb, `\%03d`, c)
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}
