// Package zonefile reads and writes zones in the master file format (RFC 1035
// section 5), with $TTL (RFC 2308), $INCLUDE and BIND's $GENERATE.
package zonefile

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"dnstoolkit/internal/dnsmsg"
)

// Record is a record and where it was written. RDATA is not compressed.
type Record struct {
	dnsmsg.RR
	File string
	Line int
}

// String is the record as a line of a zone file, with absolute names.
func (r Record) String() string { return Format(r.RR) }

// Format writes a record whose RDATA is not compressed.
func Format(rr dnsmsg.RR) string {
	return fmt.Sprintf("%s %d %s %s %s", dnsmsg.Dotted(rr.Name), rr.TTL, dnsmsg.ClassName(rr.Class),
		dnsmsg.TypeName(rr.Type), dnsmsg.RDATAText(rr.Type, rr.Data))
}

// Error is a problem in a line. Reading goes on after it.
type Error struct {
	File string
	Line int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg) }

const (
	maxRecords  = 5_000_000
	maxIncludes = 16
	maxGenerate = 65536
)

type parser struct {
	records  []Record
	errs     []*Error
	ttl      uint32
	haveTTL  bool // by $TTL
	lastTTL  uint32
	haveLast bool
	class    uint16
	include  bool // $INCLUDE allowed
}

// Parse reads a zone. origin is the zone name; file is used in messages and to
// find included files, which are only followed when include is set.
func Parse(r io.Reader, file, origin string, include bool) ([]Record, []*Error) {
	p := &parser{class: dnsmsg.ClassIN, include: include}
	p.read(r, file, origin, 0)
	return p.records, p.errs
}

// ParseRecord reads a single record written as in a zone file.
func ParseRecord(line, origin string, defaultTTL uint32) (dnsmsg.RR, error) {
	p := &parser{class: dnsmsg.ClassIN, ttl: defaultTTL, haveTTL: true}
	p.read(strings.NewReader(line), "record", origin, 0)
	switch {
	case len(p.errs) > 0:
		return dnsmsg.RR{}, fmt.Errorf("%s", p.errs[0].Msg)
	case len(p.records) != 1:
		return dnsmsg.RR{}, fmt.Errorf("%d records instead of one", len(p.records))
	}
	return p.records[0].RR, nil
}

func (p *parser) fail(file string, line int, format string, a ...any) {
	p.errs = append(p.errs, &Error{file, line, fmt.Sprintf(format, a...)})
}

func (p *parser) read(r io.Reader, file, origin string, depth int) {
	lex := &lexer{r: bufio.NewReader(r), line: 1}
	owner := ""
	for {
		e, err := lex.next()
		if err != nil && err != io.EOF {
			p.fail(file, e.line, "%v", err)
			if lex.dead {
				return
			}
			continue
		}
		if len(e.words) > 0 {
			switch first := strings.ToUpper(e.words[0].Text); {
			case !e.blank && strings.HasPrefix(first, "$") && !e.words[0].Quoted:
				origin = p.directive(first, e, file, origin, depth)
			default:
				owner = p.record(e, file, origin, owner)
			}
		}
		if err == io.EOF {
			return
		}
		if len(p.records) > maxRecords {
			p.fail(file, e.line, "more than %d records", maxRecords)
			return
		}
	}
}

func (p *parser) directive(name string, e entry, file, origin string, depth int) string {
	args := e.words[1:]
	need := func(min, max int) bool {
		if len(args) < min || len(args) > max {
			p.fail(file, e.line, "%s: wrong number of arguments", name)
			return false
		}
		return true
	}
	switch name {
	case "$ORIGIN":
		if need(1, 1) {
			o, err := dnsmsg.AbsoluteName(args[0].Text, origin)
			if err != nil {
				p.fail(file, e.line, "$ORIGIN: %v", err)
				return origin
			}
			return o
		}
	case "$TTL":
		if need(1, 1) {
			ttl, err := dnsmsg.ParsePeriod(args[0].Text)
			if err != nil {
				p.fail(file, e.line, "$TTL: %v", err)
				return origin
			}
			p.ttl, p.haveTTL = ttl, true
		}
	case "$INCLUDE":
		if !need(1, 2) {
			return origin
		}
		if !p.include {
			p.fail(file, e.line, "$INCLUDE is not followed here")
			return origin
		}
		if depth >= maxIncludes {
			p.fail(file, e.line, "$INCLUDE: more than %d levels", maxIncludes)
			return origin
		}
		sub := origin
		if len(args) == 2 {
			var err error
			if sub, err = dnsmsg.AbsoluteName(args[1].Text, origin); err != nil {
				p.fail(file, e.line, "$INCLUDE: %v", err)
				return origin
			}
		}
		path := args[0].Text
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(file), path)
		}
		f, err := os.Open(path)
		if err != nil {
			p.fail(file, e.line, "$INCLUDE: %v", err)
			return origin
		}
		defer f.Close()
		p.read(f, path, sub, depth+1)
	case "$GENERATE":
		if len(args) < 4 {
			p.fail(file, e.line, "$GENERATE: wrong number of arguments")
			return origin
		}
		p.generate(e, file, origin)
	default:
		p.fail(file, e.line, "unknown directive %s", name)
	}
	return origin
}

// generate expands "$GENERATE start-stop[/step] owner [ttl] [class] type rdata".
func (p *parser) generate(e entry, file, origin string) {
	span, stepText, hasStep := strings.Cut(e.words[1].Text, "/")
	from, to, ok := strings.Cut(span, "-")
	start, err1 := strconv.Atoi(from)
	stop, err2 := strconv.Atoi(to)
	step := 1
	var err3 error
	if hasStep {
		step, err3 = strconv.Atoi(stepText)
	}
	if !ok || err1 != nil || err2 != nil || err3 != nil || start < 0 || stop < start || step < 1 {
		p.fail(file, e.line, "$GENERATE: invalid range %q", e.words[1].Text)
		return
	}
	if (stop-start)/step >= maxGenerate {
		p.fail(file, e.line, "$GENERATE: more than %d records", maxGenerate)
		return
	}
	// Counting, because i may go past the largest integer with a large step.
	count := (stop-start)/step + 1
	for i := start; count > 0; i, count = i+step, count-1 {
		g := entry{line: e.line}
		for _, w := range e.words[2:] {
			text, err := substitute(w.Text, i)
			if err != nil {
				p.fail(file, e.line, "$GENERATE: %v", err)
				return
			}
			g.words = append(g.words, dnsmsg.Token{Text: text, Quoted: w.Quoted})
		}
		before := len(p.errs)
		p.record(g, file, origin, "")
		if len(p.errs) > before {
			return // the others would fail in the same way
		}
	}
}

// substitute replaces $ and ${offset[,width[,base]]} by the iterator.
func substitute(s string, i int) (string, error) {
	var sb strings.Builder
	for p := 0; p < len(s); p++ {
		switch {
		case s[p] == '\\' && p+1 < len(s):
			if s[p+1] != '$' {
				sb.WriteByte('\\')
			}
			p++
			sb.WriteByte(s[p])
		case s[p] != '$':
			sb.WriteByte(s[p])
		case p+1 < len(s) && s[p+1] == '$':
			p++
			sb.WriteByte('$')
		case p+1 < len(s) && s[p+1] == '{':
			end := strings.IndexByte(s[p:], '}')
			if end < 0 {
				return "", fmt.Errorf("missing } in %q", s)
			}
			f := strings.Split(s[p+2:p+end], ",")
			offset, err := strconv.Atoi(f[0])
			width, base := 0, "d"
			if err == nil && len(f) > 1 {
				width, err = strconv.Atoi(f[1])
			}
			if len(f) > 2 {
				base = f[2]
			}
			if err != nil || len(f) > 3 || width < 0 || width > 255 {
				return "", fmt.Errorf("invalid modifier in %q", s)
			}
			switch base {
			case "d", "o", "x", "X":
				sb.WriteString(fmt.Sprintf("%0*"+base, width, i+offset))
			case "n", "N": // nibbles, for ip6.arpa
				hex := fmt.Sprintf("%0*x", (width+1)/2, i+offset)
				if base == "N" {
					hex = strings.ToUpper(hex)
				}
				for j := len(hex) - 1; j >= 0; j-- {
					sb.WriteByte(hex[j])
					if j > 0 {
						sb.WriteByte('.')
					}
				}
			default:
				return "", fmt.Errorf("invalid modifier in %q", s)
			}
			p += end
		default:
			sb.WriteString(strconv.Itoa(i))
		}
	}
	return sb.String(), nil
}

// record adds the record of e and returns its owner, for lines that omit it.
func (p *parser) record(e entry, file, origin, owner string) string {
	words := e.words
	if !e.blank {
		name, err := dnsmsg.AbsoluteName(words[0].Text, origin)
		if err != nil {
			p.fail(file, e.line, "owner name: %v", err)
			return owner
		}
		owner, words = name, words[1:]
	} else if owner == "" {
		p.fail(file, e.line, "the first record has no owner name")
		return owner
	}
	rr := dnsmsg.RR{Name: owner, Class: p.class}
	haveTTL, haveClass := false, false
	for len(words) > 0 { // TTL and class come in any order
		w := strings.ToUpper(words[0].Text)
		if c, ok := dnsmsg.ClassByName(w); ok && !haveClass {
			rr.Class, haveClass = c, true
		} else if ttl, err := dnsmsg.ParsePeriod(w); err == nil && !haveTTL {
			rr.TTL, haveTTL = ttl, true
		} else {
			break
		}
		words = words[1:]
	}
	if len(words) == 0 {
		p.fail(file, e.line, "%s: missing record type", owner)
		return owner
	}
	typ, ok := dnsmsg.TypeByName(strings.ToUpper(words[0].Text))
	if !ok {
		p.fail(file, e.line, "unknown record type %q", words[0].Text)
		return owner
	}
	rr.Type = typ
	data, err := dnsmsg.ParseRDATA(typ, words[1:], origin)
	if err != nil {
		p.fail(file, e.line, "%s %s: %v", owner, dnsmsg.TypeName(typ), err)
		return owner
	}
	rr.Data = data
	switch {
	case haveTTL:
		p.lastTTL, p.haveLast = rr.TTL, true
	case p.haveTTL:
		rr.TTL = p.ttl
	case p.haveLast:
		rr.TTL = p.lastTTL
	case typ == dnsmsg.TypeSOA && len(data) >= 4:
		// Without $TTL, the SOA minimum is the usual fallback.
		for _, b := range data[len(data)-4:] {
			rr.TTL = rr.TTL<<8 | uint32(b)
		}
		p.lastTTL, p.haveLast = rr.TTL, true
	default:
		p.fail(file, e.line, "%s %s: no TTL and no $TTL before it", owner, dnsmsg.TypeName(typ))
		return owner
	}
	if rr.TTL > 1<<31-1 {
		p.fail(file, e.line, "%s %s: TTL %d is above 2147483647 (RFC 2181 section 8)", owner, dnsmsg.TypeName(typ), rr.TTL)
		return owner
	}
	p.records = append(p.records, Record{rr, file, e.line})
	return owner
}

// entry is a logical line: one directive or record.
type entry struct {
	words []dnsmsg.Token
	line  int
	blank bool // starts with a space, so the owner is the previous one
}

type lexer struct {
	r    *bufio.Reader
	line int
	dead bool
}

// next returns the next entry, joining lines inside parentheses. With io.EOF
// the entry may still have words.
func (l *lexer) next() (entry, error) {
	e := entry{line: l.line}
	depth := 0
	var problem error
	for {
		text, err := l.r.ReadBytes('\n')
		if err != nil && err != io.EOF {
			l.dead = true
			return e, err
		}
		if len(text) > 1<<20 {
			l.dead = true
			return e, fmt.Errorf("line of %d bytes", len(text))
		}
		text = bytes.TrimRight(text, "\r\n")
		if depth == 0 {
			e = entry{line: l.line, blank: len(text) > 0 && (text[0] == ' ' || text[0] == '\t')}
		}
		if perr := e.split(string(text), &depth); perr != nil && problem == nil {
			problem = perr
		}
		if err == nil {
			l.line++
		}
		switch {
		case err == io.EOF && depth > 0:
			l.dead = true
			return e, fmt.Errorf("missing ) at the end of the file")
		case depth > 0:
			continue
		case problem != nil:
			l.dead = err == io.EOF
			return e, problem
		case err == io.EOF:
			return e, io.EOF
		case len(e.words) > 0:
			return e, nil
		}
	}
}

func (e *entry) split(s string, depth *int) error {
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == ';':
			return nil
		case c == '(':
			*depth++
			i++
		case c == ')':
			if *depth--; *depth < 0 {
				*depth = 0
				return fmt.Errorf(") without (")
			}
			i++
		case c == '"':
			end := closingQuote(s, i+1)
			if end < 0 {
				return fmt.Errorf("missing closing quote")
			}
			e.words = append(e.words, dnsmsg.Token{Text: s[i+1 : end], Quoted: true})
			i = end + 1
		default:
			start := i
			for i < len(s) && !strings.ContainsRune(" \t;()", rune(s[i])) {
				if s[i] == '\\' {
					i++
				} else if s[i] == '"' { // key="value"
					end := closingQuote(s, i+1)
					if end < 0 {
						return fmt.Errorf("missing closing quote")
					}
					i = end
				}
				i++
			}
			if i > len(s) {
				i = len(s)
			}
			e.words = append(e.words, dnsmsg.Token{Text: s[start:i]})
		}
	}
	return nil
}

func closingQuote(s string, i int) int {
	for ; i < len(s); i++ {
		if s[i] == '\\' {
			i++
		} else if s[i] == '"' {
			return i
		}
	}
	return -1
}
