// Package maildns checks what a domain publishes in the DNS for its mail: MX, SPF
// (RFC 7208), DKIM (RFC 6376), DMARC (RFC 9989), MTA-STS (RFC 8461), TLS reports
// (RFC 8460) and BIMI.
package maildns

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/query"
)

// Limits of RFC 7208 section 4.6.4.
const (
	maxSPFLookups = 10
	maxSPFVoid    = 2
	maxSPFNames   = 10 // addresses of an mx, and names of a ptr
)

// Term is a mechanism or a modifier of an SPF record.
type Term struct {
	Text      string
	Qualifier byte // + - ~ ?
	Name      string
	Value     string // after : or =
	Prefix    netip.Prefix
	V4, V6    int // of the CIDR suffix, 32 and 128 without one
	Modifier  bool
}

// SPFRecords finds the SPF records among the texts of a name.
func SPFRecords(texts []string) []string {
	out := []string{}
	for _, t := range texts {
		if low := strings.ToLower(t); low == "v=spf1" || strings.HasPrefix(low, "v=spf1 ") {
			out = append(out, t)
		}
	}
	return out
}

// ParseSPF reads a record. A single error makes the whole record invalid.
func ParseSPF(text string) ([]Term, error) {
	terms := []Term{}
	seen := map[string]bool{}
	for _, word := range strings.Fields(text)[1:] {
		t := Term{Text: word, Qualifier: '+', V4: 32, V6: 128}
		if i := strings.IndexAny(word, ":=/"); i >= 0 && word[i] == '=' {
			t.Modifier, t.Name, t.Value = true, strings.ToLower(word[:i]), word[i+1:]
			if t.Name == "redirect" || t.Name == "exp" {
				if seen[t.Name] {
					return nil, fmt.Errorf("%s= appears twice", t.Name)
				}
				seen[t.Name] = true
				if t.Value == "" {
					return nil, fmt.Errorf("%s= has no domain", t.Name)
				}
				if err := checkMacros(t.Value); err != nil {
					return nil, fmt.Errorf("%q: %w", word, err)
				}
			}
			terms = append(terms, t)
			continue
		}
		rest := word
		if strings.IndexByte("+-~?", rest[0]) >= 0 {
			t.Qualifier, rest = rest[0], rest[1:]
		}
		name, value, hasValue := strings.Cut(rest, ":")
		cidr := ""
		if !hasValue {
			name, cidr, _ = strings.Cut(name, "/")
			if cidr != "" {
				cidr = "/" + cidr
			}
		}
		t.Name, t.Value = strings.ToLower(name), value
		switch t.Name {
		case "ip4", "ip6":
			if !strings.Contains(value, "/") {
				value += map[string]string{"ip4": "/32", "ip6": "/128"}[t.Name]
			}
			p, err := netip.ParsePrefix(value)
			if err != nil || p.Addr().Is4() != (t.Name == "ip4") {
				return nil, fmt.Errorf("%q does not have a valid address", word)
			}
			t.Prefix = p.Masked()
		case "a", "mx":
			if i := strings.IndexByte(value, '/'); i >= 0 {
				t.Value, cidr = value[:i], value[i:]
			}
			if hasValue && t.Value == "" {
				return nil, fmt.Errorf("%q has no domain", word)
			}
			if err := t.lengths(cidr); err != nil {
				return nil, fmt.Errorf("%q: %w", word, err)
			}
		case "include", "exists":
			if value == "" {
				return nil, fmt.Errorf("%q has no domain", word)
			}
		case "ptr":
		case "all":
			if hasValue || cidr != "" {
				return nil, fmt.Errorf("%q: all takes no value", word)
			}
		default:
			return nil, fmt.Errorf("%q is not a mechanism of SPF", word)
		}
		if err := checkMacros(t.Value); err != nil {
			return nil, fmt.Errorf("%q: %w", word, err)
		}
		terms = append(terms, t)
	}
	return terms, nil
}

// lengths reads "/24", "//64" or "/24//64".
func (t *Term) lengths(s string) error {
	if s == "" {
		return nil
	}
	v4, v6, dual := strings.Cut(s, "//")
	read := func(s string, max int, to *int) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > max {
			return fmt.Errorf("the prefix length %q is not valid", s)
		}
		*to = n
		return nil
	}
	if v4 != "" {
		if err := read(strings.TrimPrefix(v4, "/"), 32, &t.V4); err != nil {
			return err
		}
	}
	if dual {
		return read(v6, 128, &t.V6)
	}
	return nil
}

func checkMacros(s string) error {
	_, err := expand(s, macros{})
	return err
}

// macros are the values of the macros of a session.
type macros struct {
	ip                   netip.Addr
	sender, domain, helo string
}

// expand replaces the macros of RFC 7208 section 7.
func expand(s string, m macros) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i == len(s) {
			return "", fmt.Errorf("a %% alone at the end")
		}
		switch s[i] {
		case '%':
			b.WriteByte('%')
		case '_':
			b.WriteByte(' ')
		case '-':
			b.WriteString("%20")
		case '{':
			end := strings.IndexByte(s[i:], '}')
			if end < 2 {
				return "", fmt.Errorf("a macro that does not end")
			}
			v, err := m.value(s[i+1 : i+end])
			if err != nil {
				return "", err
			}
			b.WriteString(v)
			i += end
		default:
			return "", fmt.Errorf("%%%c is not a macro", s[i])
		}
	}
	return b.String(), nil
}

func (m macros) value(spec string) (string, error) {
	local, domain := "postmaster", m.sender
	if i := strings.LastIndexByte(m.sender, '@'); i >= 0 {
		domain = m.sender[i+1:]
		if i > 0 {
			local = m.sender[:i]
		}
	}
	var v string
	switch spec[0] | 0x20 {
	case 's':
		v = local + "@" + domain
	case 'l':
		v = local
	case 'o':
		v = domain
	case 'd':
		v = m.domain
	case 'h':
		v = m.helo
	case 'v':
		v = "in-addr"
		if m.ip.Is6() {
			v = "ip6"
		}
	case 'i':
		v = m.ip.String()
		if m.ip.Is6() {
			raw := m.ip.As16()
			parts := []string{}
			for _, x := range raw {
				parts = append(parts, strconv.FormatInt(int64(x>>4), 16), strconv.FormatInt(int64(x&15), 16))
			}
			v = strings.Join(parts, ".")
		}
	case 'p', 'c', 'r', 't':
		v = "unknown"
	default:
		return "", fmt.Errorf("%%{%s} is not a macro", spec)
	}
	rest := spec[1:]
	n := 0
	for len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
		n = min(n*10+int(rest[0]-'0'), 128)
		rest = rest[1:]
	}
	if len(spec) > 1 && spec[1] >= '0' && spec[1] <= '9' && n == 0 {
		return "", fmt.Errorf("%%{%s} asks for no labels", spec)
	}
	reverse := len(rest) > 0 && rest[0]|0x20 == 'r'
	if reverse {
		rest = rest[1:]
	}
	if strings.Trim(rest, ".-+,/_=") != "" {
		return "", fmt.Errorf("%%{%s} is not a macro", spec)
	}
	if rest == "" {
		rest = "."
	}
	if spec[1:] != "" {
		parts := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(rest, r) })
		if reverse {
			for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
				parts[i], parts[j] = parts[j], parts[i]
			}
		}
		if n > 0 && n < len(parts) {
			parts = parts[len(parts)-n:]
		}
		v = strings.Join(parts, ".")
	}
	if spec[0] >= 'A' && spec[0] <= 'Z' {
		v = url.QueryEscape(v)
	}
	return v, nil
}

// SPFResult is the outcome of the evaluation of a sender.
type SPFResult struct {
	Result  string   `json:"result"` // pass, fail, softfail, neutral, none, temperror, permerror
	Reason  string   `json:"reason"`
	Matched string   `json:"matched,omitempty"` // the mechanism that decided, and of which domain
	Lookups int      `json:"lookups"`
	Void    int      `json:"void_lookups"`
	Steps   []string `json:"steps"`
}

type spfRun struct {
	r *lookup.Resolver
	macros
	out  SPFResult
	deep int
}

// Evaluate says what SPF answers about mail from a sender through an address
// (check_host of RFC 7208).
func Evaluate(r *lookup.Resolver, ip netip.Addr, sender, helo string) SPFResult {
	domain := sender
	if i := strings.LastIndexByte(sender, '@'); i >= 0 {
		domain = sender[i+1:]
	}
	if domain == "" { // the null sender is judged by the name of the server
		domain = helo
		sender = "postmaster@" + helo
	}
	run := &spfRun{r: r, macros: macros{ip.Unmap(), sender, domain, helo}}
	run.out.Steps = []string{}
	run.out.Result, run.out.Reason = run.check(domain)
	return run.out
}

func (s *spfRun) step(format string, a ...any) {
	if len(s.out.Steps) < 60 {
		s.out.Steps = append(s.out.Steps, strings.Repeat("  ", s.deep)+fmt.Sprintf(format, a...))
	}
}

const permTooMany = "more than 10 DNS lookups (RFC 7208 §4.6.4)"

func (s *spfRun) check(domain string) (result, reason string) {
	texts, res := s.r.TXT(domain)
	if res.Failed() {
		return "temperror", fmt.Sprintf("the TXT of %s could not be read: %v", domain, res.Err)
	}
	records := SPFRecords(texts)
	switch {
	case len(records) == 0:
		return "none", domain + " has no SPF record"
	case len(records) > 1:
		return "permerror", domain + " has more than one SPF record"
	}
	s.step("%s: %s", domain, records[0])
	terms, err := ParseSPF(records[0])
	if err != nil {
		return "permerror", domain + ": " + err.Error()
	}
	names := map[byte]string{'+': "pass", '-': "fail", '~': "softfail", '?': "neutral"}
	redirect := ""
	for _, t := range terms {
		if t.Modifier {
			if t.Name == "redirect" {
				redirect = t.Value
			}
			continue
		}
		match, failure, why := s.match(t, domain)
		if failure != "" {
			return failure, why
		}
		if match {
			s.step("%s matches: %s", t.Text, names[t.Qualifier])
			if t.Name != "include" { // which already said what matched inside
				s.out.Matched = t.Text + " of " + domain
			}
			return names[t.Qualifier], fmt.Sprintf("%s matches %s of %s", s.ip, t.Text, domain)
		}
	}
	if redirect != "" && !hasAll(terms) {
		if s.count() {
			return "permerror", permTooMany
		}
		m := s.macros
		m.domain = domain
		target, err := expand(redirect, m)
		if err != nil {
			return "permerror", err.Error()
		}
		s.step("redirect to %s", target)
		result, reason = s.check(target)
		if result == "none" {
			return "permerror", "redirect= to " + target + ", which has no SPF record"
		}
		return result, reason
	}
	return "neutral", "nothing in the record of " + domain + " matches"
}

func hasAll(terms []Term) bool {
	for _, t := range terms {
		if t.Name == "all" {
			return true
		}
	}
	return false
}

// count takes note of a lookup, and says when there are too many.
func (s *spfRun) count() bool { s.out.Lookups++; return s.out.Lookups > maxSPFLookups }

func (s *spfRun) void(res lookup.Result) bool {
	if !res.Failed() && len(res.Records) == 0 {
		s.out.Void++
	}
	return s.out.Void > maxSPFVoid
}

func (s *spfRun) match(t Term, domain string) (match bool, failure, why string) {
	switch t.Name {
	case "all":
		return true, "", ""
	case "ip4", "ip6":
		return t.Prefix.Contains(s.ip), "", ""
	}
	if s.count() {
		return false, "permerror", permTooMany
	}
	target := domain
	if t.Value != "" {
		m := s.macros
		m.domain = domain
		var err error
		if target, err = expand(t.Value, m); err != nil {
			return false, "permerror", err.Error()
		}
	}
	const tooVoid = "more than 2 lookups found nothing (RFC 7208 §4.6.4)"
	typ := dnsmsg.TypeA
	bits := t.V4
	if s.ip.Is6() {
		typ, bits = dnsmsg.TypeAAAA, t.V6
	}
	inside := func(name string) (bool, lookup.Result) {
		res := s.r.Get(name, typ)
		for _, rec := range res.Records {
			if a, ok := netip.AddrFromSlice(rec.Data); ok {
				if p, err := a.Prefix(bits); err == nil && p.Contains(s.ip) {
					return true, res
				}
			}
		}
		return false, res
	}
	switch t.Name {
	case "include":
		s.step("%s", t.Text)
		s.deep++
		if s.deep > 20 {
			return false, "permerror", "the includes are too deep"
		}
		result, reason := s.check(target)
		s.deep--
		switch result {
		case "pass":
			return true, "", ""
		case "temperror", "permerror":
			return false, result, reason
		case "none":
			return false, "permerror", "include of " + target + ", which has no SPF record"
		}
	case "a":
		ok, res := inside(target)
		if res.Failed() {
			return false, "temperror", res.Err.Error()
		}
		if s.void(res) {
			return false, "permerror", tooVoid
		}
		return ok, "", ""
	case "mx":
		res := s.r.Get(target, dnsmsg.TypeMX)
		if res.Failed() {
			return false, "temperror", res.Err.Error()
		}
		if s.void(res) {
			return false, "permerror", tooVoid
		}
		if len(res.Records) > maxSPFNames {
			return false, "permerror", target + " has more than 10 MX records"
		}
		for _, rec := range res.Records {
			if ok, _ := inside(lookup.Name(rec.Data, 2)); ok {
				return true, "", ""
			}
		}
	case "exists":
		res := s.r.Get(target, dnsmsg.TypeA)
		if res.Failed() {
			return false, "temperror", res.Err.Error()
		}
		if s.void(res) {
			return false, "permerror", tooVoid
		}
		return len(res.Records) > 0, "", ""
	case "ptr":
		res := s.r.Get(query.ReverseName(s.ip), dnsmsg.TypePTR)
		if s.void(res) {
			return false, "permerror", tooVoid
		}
		for i, rec := range res.Records {
			if i == maxSPFNames {
				break
			}
			host := lookup.Name(rec.Data, 0)
			bits = s.ip.BitLen()
			if dnsmsg.SubdomainOf(host, target) {
				if ok, _ := inside(host); ok {
					return true, "", ""
				}
			}
		}
	}
	return false, "", ""
}

// tree is what a record costs and allows, with everything that it includes.
type tree struct {
	lookups, void int
	nets          map[string]bool
	includes      []string
	problems      []string
	ptr           bool
	loop          bool
}

// walkSPF follows every include, as the worst sender would make a receiver do.
func walkSPF(r *lookup.Resolver, domain string, terms []Term, t *tree, path []string, deadline time.Time) {
	for _, p := range path {
		if dnsmsg.EqualName(p, domain) {
			t.loop = true
			t.problems = append(t.problems, "the record of "+domain+" includes itself")
			return
		}
	}
	if len(path) > 12 || t.lookups > 100 || time.Now().After(deadline) {
		return
	}
	path = append(path[:len(path):len(path)], domain)
	redirect := ""
	for _, x := range terms {
		target := x.Value
		if target == "" {
			target = domain
		}
		dynamic := strings.Contains(target, "%")
		switch x.Name {
		case "ip4", "ip6":
			t.nets[x.Prefix.String()] = true
			continue
		case "redirect":
			redirect = x.Value
			continue
		case "all", "exp":
			continue
		case "ptr":
			t.ptr = true
		}
		if x.Modifier {
			continue
		}
		t.lookups++
		if dynamic {
			continue
		}
		switch x.Name {
		case "include":
			t.includes = append(t.includes, target)
			follow(r, target, "include", t, path, deadline)
		case "a":
			t.addresses(r, target, x)
		case "mx":
			res := r.Get(target, dnsmsg.TypeMX)
			if !res.Failed() && len(res.Records) == 0 {
				t.void++
			}
			if len(res.Records) > maxSPFNames {
				t.problems = append(t.problems, target+" has more than 10 MX records")
			}
			for _, rec := range res.Records {
				t.addresses(r, lookup.Name(rec.Data, 2), x)
			}
		}
	}
	if redirect != "" && !hasAll(terms) {
		t.lookups++
		if !strings.Contains(redirect, "%") {
			follow(r, redirect, "redirect", t, path, deadline)
		}
	}
}

func follow(r *lookup.Resolver, target, how string, t *tree, path []string, deadline time.Time) {
	texts, res := r.TXT(target)
	records := SPFRecords(texts)
	switch {
	case res.Failed():
		t.problems = append(t.problems, fmt.Sprintf("%s of %s: %v", how, target, res.Err))
	case len(records) == 0:
		if len(res.Records) == 0 {
			t.void++
		}
		t.problems = append(t.problems, fmt.Sprintf("%s of %s, which has no SPF record", how, target))
	case len(records) > 1:
		t.problems = append(t.problems, target+" has more than one SPF record")
	default:
		inner, err := ParseSPF(records[0])
		if err != nil {
			t.problems = append(t.problems, target+": "+err.Error())
			return
		}
		walkSPF(r, target, inner, t, path, deadline)
	}
}

func (t *tree) addresses(r *lookup.Resolver, name string, x Term) {
	addrs, failed, _ := r.Addresses(name)
	if failed == nil && len(addrs) == 0 {
		t.void++
		t.problems = append(t.problems, name+" (of "+x.Text+") has no address")
	}
	for _, a := range addrs {
		bits := x.V4
		if a.Is6() {
			bits = x.V6
		}
		if p, err := a.Prefix(bits); err == nil {
			t.nets[p.String()] = true
		}
	}
}
