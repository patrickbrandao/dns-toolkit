package dnsmsg

import (
	"errors"
	"fmt"
	"strings"
)

// Errors returned by the name codec.
var (
	ErrNameTooLong  = errors.New("dns: domain name exceeds 255 octets")
	ErrLabelTooLong = errors.New("dns: label exceeds 63 octets")
	ErrEmptyLabel   = errors.New("dns: empty label")
	ErrBadPointer   = errors.New("dns: invalid compression pointer")
	ErrTruncated    = errors.New("dns: truncated message")
)

// Fqdn normalises a domain name for display: it strips a single trailing dot
// and returns "." for the root.
func Fqdn(name string) string {
	if name == "" || name == "." {
		return "."
	}
	return strings.TrimSuffix(name, ".")
}

// EncodeName appends the uncompressed wire encoding of name to dst.
// A trailing dot is optional. The root name is "." or "".
func EncodeName(dst []byte, name string) ([]byte, error) {
	name = Fqdn(name)
	if name == "." {
		return append(dst, 0), nil
	}
	labels := strings.Split(name, ".")
	start := len(dst)
	for _, label := range labels {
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
// immediately after the name in the original message.
func DecodeName(msg []byte, off int) (string, int, error) {
	var labels []string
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
			if len(labels) > 0 && ptr >= pos {
				// Pointers must point backwards; reject horizontal loops.
				return "", 0, fmt.Errorf("%w: forward pointer", ErrBadPointer)
			}
			pos = ptr
		default:
			return "", 0, fmt.Errorf("%w: unknown label type 0x%02x", ErrBadPointer, l&0xC0)
		}
		if len(labels) > 127 {
			return "", 0, ErrNameTooLong
		}
	}
}

func escapeLabel(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '.' || c == '\\':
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
	return strings.EqualFold(Fqdn(a), Fqdn(b))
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

// SanitizeName validates a user-supplied name and returns it normalised.
func SanitizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("empty domain name")
	}
	if _, err := EncodeName(nil, name); err != nil {
		return "", err
	}
	return name, nil
}
