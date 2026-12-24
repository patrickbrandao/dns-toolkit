package ui

import (
	"bytes"
	"strings"

	"dnstoolkit/internal/report"
)

// JSON returns valid JSON with its names, strings, numbers and literals in
// colours, or as it is without colours. Line breaks and spaces do not change.
func (p *Printer) JSON(data []byte) []byte {
	if !p.Color {
		return data
	}
	var b bytes.Buffer
	for i := 0; i < len(data); {
		start := i
		switch c := data[i]; {
		case c == '"':
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
			i = min(i+1, len(data))
			token := string(data[start:i])
			b.WriteString(p.paint(p.stringStyle(token, data[i:]), token))
		case c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z':
			for i < len(data) && !bytes.ContainsRune([]byte(",]} \n\r\t"), rune(data[i])) {
				i++
			}
			code := Yellow
			if c >= 'a' {
				code = Magenta
			}
			b.WriteString(p.paint(code, string(data[start:i])))
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.Bytes()
}

// stringStyle tells names from values. A status has the colour that it has in
// the printed report.
func (p *Printer) stringStyle(token string, after []byte) string {
	if after = bytes.TrimLeft(after, " \t\r\n"); len(after) > 0 && after[0] == ':' {
		return Cyan
	}
	switch s := report.Status(strings.Trim(token, `"`)); s {
	case report.StatusPass, report.StatusFail, report.StatusWarn, report.StatusInfo, report.StatusSkip:
		code, _, _ := p.statusStyle(s)
		return code
	}
	return Green
}
