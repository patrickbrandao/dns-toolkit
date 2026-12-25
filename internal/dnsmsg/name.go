package dnsmsg

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Errors returned by the name codec.
var (
	ErrNameTooLong  = errors.New("dns: domain name exceeds 255 octets")
	ErrLabelTooLong = errors.New("dns: label exceeds 63 octets")
	ErrEmptyLabel   = errors.New("dns: empty label")
	ErrBadPointer   = errors.New("dns: invalid compression pointer")
	ErrTruncated    = errors.New("dns: truncated message")
	ErrBadEscape    = errors.New("dns: invalid escape")
)

// Fqdn normalises a domain name for display: it strips a single trailing dot
// and returns "." for the root.
func Fqdn(name string) string {
	if name == "" || name == "." {
		return "."
	}
	if strings.HasSuffix(name, ".") && !escapedAt(name, len(name)-1) {
		return name[:len(name)-1]
	}
	return name
}

// escapedAt reports whether the byte at i follows an odd number of backslashes.
func escapedAt(s string, i int) bool {
	n := 0
	for i--; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// Labels splits a name in presentation format; escapes are kept. The root has none.
func Labels(name string) []string {
	name = Fqdn(name)
	if name == "." {
		return nil
	}
	return splitLabels(name)
}

// splitLabels splits at each dot that is not escaped, also at the end.
func splitLabels(name string) []string {
	if !strings.Contains(name, "\\") {
		return strings.Split(name, ".")
	}
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' && !escapedAt(name, i) {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

// Unescape resolves the \X and \DDD escapes of RFC 1035 section 5.1.
func Unescape(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		if i++; i >= len(s) {
			return nil, ErrBadEscape
		}
		if s[i] < '0' || s[i] > '9' {
			out = append(out, s[i])
			continue
		}
		if i+3 > len(s) {
			return nil, ErrBadEscape
		}
		n, err := strconv.ParseUint(s[i:i+3], 10, 8)
		if err != nil {
			return nil, ErrBadEscape
		}
		out = append(out, byte(n))
		i += 2
	}
	return out, nil
}

// EncodeName appends the uncompressed wire encoding of name to dst.
// A trailing dot is optional. The root name is "." or "".
func EncodeName(dst []byte, name string) ([]byte, error) {
	if name == "" || name == "." {
		return append(dst, 0), nil
	}
	start := len(dst)
	for _, label := range splitLabels(Fqdn(name)) {
		if strings.Contains(label, "\\") {
			raw, err := Unescape(label)
			if err != nil {
				return nil, fmt.Errorf("%w in %q", err, name)
			}
			label = string(raw)
		}
		if label == "" {
			return nil, fmt.Errorf("%w in %q", ErrEmptyLabel, name)
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("%w: %q in %q", ErrLabelTooLong, label, name)
		}
		dst = append(dst, byte(len(label)))
		dst = append(dst, label...)
	}
	dst = append(dst, 0)
	if len(dst)-start > 255 {
		return nil, fmt.Errorf("%w: %q", ErrNameTooLong, name)
	}
	return dst, nil
}

// DecodeName reads a possibly compressed name from msg at off. It returns the
// canonical (lowercase-free but dot-escaped) presentation form and the offset
// immediately after the name in the original message. Names over 255 octets,
// counted without compression, are an error (RFC 1035 section 3.1).
func DecodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	size := 1 // the root label
	next := -1
	jumps := 0
	pos := off
	for {
		if pos >= len(msg) {
			return "", 0, ErrTruncated
		}
		l := int(msg[pos])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				pos++
				if next < 0 {
					next = pos
				}
				if len(labels) == 0 {
					return ".", next, nil
				}
				return strings.Join(labels, "."), next, nil
			}
			if pos+1+l > len(msg) {
				return "", 0, ErrTruncated
			}
			if size += 1 + l; size > 255 {
				return "", 0, ErrNameTooLong
			}
			labels = append(labels, escapeLabel(msg[pos+1:pos+1+l]))
			pos += 1 + l
		case 0xC0:
			if pos+1 >= len(msg) {
				return "", 0, ErrTruncated
			}
			ptr := int(msg[pos]&0x3F)<<8 | int(msg[pos+1])
			if ptr >= len(msg) {
				return "", 0, fmt.Errorf("%w: offset %d", ErrBadPointer, ptr)
			}
			if next < 0 {
				next = pos + 2
			}
			jumps++
			if jumps > 64 {
				return "", 0, fmt.Errorf("%w: pointer loop", ErrBadPointer)
			}
			if ptr >= pos {
				// Only to a prior occurrence of the name (RFC 1035 section 4.1.4).
				return "", 0, fmt.Errorf("%w: forward pointer", ErrBadPointer)
			}
			pos = ptr
		default:
			return "", 0, fmt.Errorf("%w: unknown label type 0x%02x", ErrBadPointer, l&0xC0)
		}
	}
}

func escapeLabel(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case strings.IndexByte(`.\"();@$`, c) >= 0: // special in zone files
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c < 0x21 || c > 0x7E:
			fmt.Fprintf(&sb, "\\%03d", c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// EqualName compares two presentation-format names case-insensitively,
// ignoring a single trailing dot.
func EqualName(a, b string) bool {
	a, b = asciiLower(Fqdn(a)), asciiLower(Fqdn(b))
	if a == b || !strings.Contains(a+b, `\`) {
		return a == b
	}
	// The same label may be escaped in more than one way.
	x, errX := EncodeName(nil, a)
	y, errY := EncodeName(nil, b)
	return errX == nil && errY == nil && asciiLower(string(x)) == asciiLower(string(y))
}

// asciiLower changes only A to Z. DNS has no other letters (RFC 4343), and the
// functions for Unicode join octets that are different.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for ; i < len(b); i++ {
				if b[i] >= 'A' && b[i] <= 'Z' {
					b[i] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// ToggleCase returns name with the ASCII case of every letter inverted in an
// alternating pattern. It is used for DNS 0x20 encoding (draft-vixie-dnsext-dns0x20).
func ToggleCase(name string) string {
	var sb strings.Builder
	upper := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
			if upper {
				c -= 'a' - 'A'
			}
			upper = !upper
		case c >= 'A' && c <= 'Z':
			if !upper {
				c += 'a' - 'A'
			}
			upper = !upper
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

// SanitizeName validates a user-supplied name and returns it as DecodeName writes
// it, so that it can be compared as text with the names of a message.
func SanitizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("empty domain name")
	}
	wire, err := EncodeName(nil, name)
	if err != nil {
		return "", err
	}
	name, _, err = DecodeName(wire, 0)
	return name, err
}
