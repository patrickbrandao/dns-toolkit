package diagnose

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/report"
)

// CAA is who may issue certificates for a name.
type CAA struct {
	Name     string    `json:"name"`
	FoundAt  string    `json:"found_at,omitempty"`
	Issue    []string  `json:"issue"`
	Wildcard []string  `json:"issuewild,omitempty"`
	Report   []string  `json:"iodef,omitempty"`
	Other    []string  `json:"other,omitempty"`
	Rules    []CAARule `json:"rules,omitempty"`
}

// CAARule is a value of issue or issuewild, read as an authority does.
type CAARule struct {
	Tag       string   `json:"tag"`
	Authority string   `json:"authority"`            // empty: nobody
	Account   string   `json:"accounturi,omitempty"` // only for this account
	Methods   []string `json:"validationmethods,omitempty"`
	// Problem is why nobody can ever be authorized by it.
	Problem  string   `json:"problem,omitempty"`
	Warnings []string `json:"warnings,omitempty"`

	malformed bool
}

// CAARequest is a certificate that someone wants. Each field may be empty.
type CAARequest struct {
	Authority string // domain of the authority, such as letsencrypt.org
	Account   string // URI of the account there
	Method    string // how the control of the name is proved, such as dns-01
}

// The grammar of RFC 8659 section 4.2 and RFC 8657 section 4.
var (
	caaIssuer = regexp.MustCompile(`^[A-Za-z0-9](-*[A-Za-z0-9])*(\.[A-Za-z0-9](-*[A-Za-z0-9])*)*$`)
	caaTag    = regexp.MustCompile(`^[A-Za-z0-9](-*[A-Za-z0-9])*$`)
	caaValue  = regexp.MustCompile(`^[\x21-\x3a\x3c-\x7e]*$`)
	caaMethod = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	leAccount = regexp.MustCompile(`^https://acme-v0(1\.api\.letsencrypt\.org/acme/reg|2\.api\.letsencrypt\.org/acme/acct)/[0-9]+$`)
)

// caaMethods are the validation methods for host names, and whether each may be used for
// a wildcard. All but the last are registered at IANA:
// https://www.iana.org/assignments/acme/acme.xhtml#acme-validation-methods
// The last is a draft that authorities already use.
var caaMethods = map[string]bool{
	"http-01": false, "tls-alpn-01": false,
	"dns-01": true, "dns-account-01": true, "onion-csr-01": true, "dns-persist-01": true,
}

// proves says whether a method, by its label, can prove the control of a name. Labels that
// begin with ca- are defined by each authority.
func proves(method string, wildcard bool) bool {
	method = strings.ToLower(method)
	forWildcard, known := caaMethods[method]
	return strings.HasPrefix(method, "ca-") || known && (forWildcard || !wildcard)
}

// parseCAA reads a value of issue or issuewild.
func parseCAA(tag, value string) CAARule {
	const wsp = " \t"
	parts := strings.Split(value, ";")
	rule := CAARule{Tag: tag, Authority: strings.ToLower(strings.Trim(parts[0], wsp))}
	bad := func(format string, a ...any) CAARule {
		return CAARule{Tag: tag, Problem: client.Clean(fmt.Sprintf(format, a...)), malformed: true}
	}
	if rule.Authority != "" && !caaIssuer.MatchString(rule.Authority) {
		return bad("%q is not a domain", rule.Authority)
	}
	params := parts[1:]
	if len(params) == 1 && strings.Trim(params[0], wsp) == "" {
		params = nil // a semicolon alone, as in ";"
	}
	accounts, lists := 0, 0
	methods := ""
	for i, p := range params {
		name, v, ok := strings.Cut(p, "=")
		name, v = strings.Trim(name, wsp), strings.Trim(v, wsp)
		switch {
		case !ok && name == "" && i == len(params)-1:
			return bad("it ends with a semicolon after the parameters")
		case !ok:
			return bad("%q is not name=value", name)
		case !caaTag.MatchString(name):
			return bad("%q is not the name of a parameter", name)
		case strings.ContainsAny(v, wsp):
			return bad("the value of %s has a space inside", name)
		case !caaValue.MatchString(v):
			return bad("the value of %s has a character that is not allowed", name)
		}
		switch name {
		case "accounturi":
			accounts++
			rule.Account = v
		case "validationmethods":
			lists++
			methods = v
		default:
			for _, known := range []string{"accounturi", "validationmethods"} {
				if distance(strings.ToLower(name), known) <= 2 {
					rule.Warnings = append(rule.Warnings, fmt.Sprintf("%q is not %s: an authority ignores the parameters it does not know, and then nothing is limited", name, known))
				}
			}
		}
	}
	if lists > 0 && methods != "" {
		rule.Methods = strings.Split(methods, ",")
	}
	if rule.Authority == "" {
		return rule // it authorizes nobody, on purpose
	}
	rule.judge(accounts, lists)
	return rule
}

// judge finds out whether any request can meet the conditions of the rule.
func (rule *CAARule) judge(accounts, lists int) {
	u, err := url.Parse(rule.Account)
	switch {
	case accounts > 1:
		rule.Problem = "accounturi appears more than once, and then no account serves"
	case accounts == 1 && (err != nil || u.Scheme == "" || u.Host == "" && u.Opaque == "" && u.Path == ""):
		rule.Problem = fmt.Sprintf("accounturi is not a URI: %q", rule.Account)
	case lists > 1:
		rule.Problem = "validationmethods appears more than once: RFC 8657 does not say what to do, and Let's Encrypt refuses"
	case lists == 1 && len(rule.Methods) == 0:
		rule.Problem = "validationmethods is empty, and then no method serves"
	}
	if rule.Problem != "" {
		return
	}
	if rule.Authority == "letsencrypt.org" && accounts == 1 && !leAccount.MatchString(rule.Account) {
		rule.Warnings = append(rule.Warnings, "accounturi does not look like those of Let's Encrypt, https://acme-v02.api.letsencrypt.org/acme/acct/ and a number")
	}
	wildcard := rule.Tag == "issuewild"
	var useless []string
	for i, m := range rule.Methods {
		if !caaMethod.MatchString(m) {
			// RFC 8657 forbids it, but does not say what to do. Let's Encrypt stops
			// reading here, and takes the methods that come before.
			if i == len(useless) {
				rule.Problem = fmt.Sprintf("%q is not the name of a validation method", m)
				return
			}
			rule.Warnings = append(rule.Warnings, fmt.Sprintf("%q is not the name of a validation method, and an authority may refuse because of it", m))
			rule.Methods = rule.Methods[:i]
			break
		}
		if !proves(m, wildcard) {
			why := "is not a method for host names"
			if proves(m, false) {
				why = "cannot prove the control of a wildcard"
			}
			useless = append(useless, m+" "+why)
		} else if m != strings.ToLower(m) {
			rule.Warnings = append(rule.Warnings, m+" is not in lower case, and authorities may not take it")
		}
	}
	if len(useless) > 0 && len(useless) == len(rule.Methods) {
		rule.Problem = "no method serves: " + strings.Join(useless, ", ")
		return
	}
	rule.Warnings = append(rule.Warnings, useless...)
}

// conditions are what the rule asks for besides the authority.
func (rule CAARule) conditions() []string {
	var out []string
	if rule.Account != "" {
		out = append(out, "for the account "+rule.Account)
	}
	if len(rule.Methods) > 0 {
		out = append(out, "with "+strings.Join(rule.Methods, " or "))
	}
	return out
}

// refuses is why the rule does not authorize the request, or "". left are the conditions
// that the request says nothing about.
func (rule CAARule) refuses(req CAARequest, wildcard bool) (why string, left []string) {
	switch {
	case rule.Problem != "":
		return rule.Problem, nil
	case rule.Account != "" && req.Account != "" && rule.Account != req.Account:
		return "it is for another account, " + rule.Account, nil
	case len(rule.Methods) > 0 && !slices.ContainsFunc(rule.Methods, func(m string) bool { return proves(m, wildcard) }):
		return "none of its methods can prove the control of a wildcard: " + strings.Join(rule.Methods, ", "), nil
	case len(rule.Methods) > 0 && req.Method != "" && !slices.ContainsFunc(rule.Methods, func(m string) bool { return strings.EqualFold(m, req.Method) }):
		return "it only takes " + strings.Join(rule.Methods, " or "), nil
	}
	if req.Account != "" {
		rule.Account = ""
	}
	if req.Method != "" {
		rule.Methods = nil
	}
	return "", rule.conditions()
}

// CheckCAA finds the CAA records that apply to a name, climbing as a certificate
// authority does (RFC 8659 section 3), and says whether the certificate requested may be
// issued, if there is an authority in req.
func CheckCAA(r *lookup.Resolver, name string, req CAARequest) (*report.Report, CAA) {
	b := begin("caa", "CAA", name)
	name, wildcard := strings.CutPrefix(lookup.Host(dnsmsg.LowerName(name)), "*.")
	out := CAA{Name: name, Issue: []string{}}
	ref := report.Must("RFC 8659 §3")
	const title = "Certificate authorities that may issue"
	labels := dnsmsg.Labels(name)
	critical := ""
	for i := range labels {
		at := strings.Join(labels[i:], ".")
		res := r.Get(at, dnsmsg.TypeCAA)
		if res.Failed() {
			b.add("caa.records", title, at, fail, true, ref, "the question for CAA failed (%v): authorities must then refuse to issue", res.Err)
			return b.end(), out
		}
		if len(res.Records) == 0 {
			continue
		}
		out.FoundAt = at
		for _, rec := range res.Records {
			d := rec.Data
			if len(d) < 2 || int(d[1])+2 > len(d) {
				continue
			}
			tag, value := strings.ToLower(string(d[2:2+d[1]])), string(d[2+int(d[1]):])
			switch tag {
			case "issue":
				out.Issue = append(out.Issue, value)
				out.Rules = append(out.Rules, parseCAA(tag, value))
			case "issuewild":
				out.Wildcard = append(out.Wildcard, value)
				out.Rules = append(out.Rules, parseCAA(tag, value))
			case "iodef":
				out.Report = append(out.Report, value)
			default:
				out.Other = append(out.Other, tag+" "+value)
				if d[0]&0x80 != 0 && tag != "issuemail" && tag != "issuevmc" {
					critical = client.Clean(tag)
					b.add("caa.critical", "No unknown critical tag", at, fail, true, report.Must("RFC 8659 §4.1"), "the tag %s is critical and not known: nobody may issue", critical)
				}
			}
		}
		break
	}
	// issuewild, when there is one, is all that counts for a wildcard, and never counts
	// for other names (RFC 8659 section 4.3).
	tag, values := "issue", out.Issue
	if wildcard && len(out.Wildcard) > 0 {
		tag, values = "issuewild", out.Wildcard
	}
	switch {
	case out.FoundAt == "":
		b.add("caa.records", title, name, info, false, ref, "no CAA: any authority may issue a certificate for it")
	case len(values) == 0 && len(out.Wildcard) > 0:
		b.add("caa.records", title, name, info, false, ref, "the CAA of %s limits only who issues wildcards: %s", out.FoundAt, client.Clean(strings.Join(out.Wildcard, ", ")))
	case len(values) == 0:
		b.add("caa.records", title, name, info, false, ref, "the CAA of %s does not limit who issues", out.FoundAt)
	default:
		b.add("caa.records", title, name, pass, false, ref, "from %s: %s", out.FoundAt, client.Clean(strings.Join(values, ", ")))
	}
	b.caaRules(out)
	if req.Authority = strings.ToLower(req.Authority); req.Authority != "" {
		b.caaAllowed(out, tag, req, critical, wildcard)
	}
	return b.end(), out
}

func (b *builder) caaRules(c CAA) {
	if len(c.Rules) == 0 {
		return
	}
	var malformed, broken, warned, limits []string
	for _, rule := range c.Rules {
		who := rule.Tag + " " + rule.Authority + ": "
		switch {
		case rule.malformed:
			malformed = append(malformed, rule.Tag+": "+rule.Problem)
			continue
		case rule.Problem != "":
			broken = append(broken, who+rule.Problem)
			continue
		}
		for _, w := range rule.Warnings {
			warned = append(warned, who+w)
		}
		left := rule.conditions()
		if len(left) == 0 || rule.Authority == "" {
			continue
		}
		limits = append(limits, who+strings.Join(left, " and "))
		if slices.ContainsFunc(c.Rules, func(o CAARule) bool {
			return o.Tag == rule.Tag && o.Authority == rule.Authority && o.Problem == "" && len(o.conditions()) == 0
		}) {
			warned = append(warned, who+"another record allows it without conditions, so these limit nothing")
		}
	}
	const title = "Values of issue and issuewild can be read"
	ref := report.Must("RFC 8659 §4.2")
	if len(malformed) > 0 {
		b.add("caa.syntax", title, c.FoundAt, fail, true, ref, "%s. An authority must take such a value as one that names nobody", client.Clean(strings.Join(malformed, "; ")))
	} else {
		b.add("caa.syntax", title, c.FoundAt, pass, true, ref, "")
	}
	if len(broken)+len(warned)+len(limits) == 0 {
		return
	}
	status, list := pass, limits
	if len(broken) > 0 {
		status, list = fail, append(broken, warned...)
	} else if len(warned) > 0 {
		status, list = warn, warned
	}
	b.add("caa.parameters", "Conditions of accounturi and validationmethods can be met", c.FoundAt, status, true, report.Must("RFC 8657 §3, §4"), "%s", client.Clean(strings.Join(list, "; ")))
}

func (b *builder) caaAllowed(c CAA, tag string, req CAARequest, critical string, wildcard bool) {
	name, ca := c.Name, req.Authority
	if wildcard {
		name = "*." + name
	}
	add := func(status report.Status, format string, a ...any) {
		b.add("caa.allowed", "The authority asked may issue", name, status, true, report.Must("RFC 8659 §3"), "%s", client.Clean(fmt.Sprintf(format, a...)))
	}
	if critical != "" {
		add(fail, "%s must refuse: the tag %s is critical and not known", ca, critical)
		return
	}
	if wildcard && req.Method != "" && !proves(req.Method, true) && proves(req.Method, false) {
		add(fail, "%s cannot prove the control of a wildcard: use dns-01", req.Method)
		return
	}
	var reasons, conditions []string
	limited, named := false, false
	for _, rule := range c.Rules {
		if rule.Tag != tag {
			continue
		}
		limited = true
		if rule.Authority != ca {
			continue
		}
		named = true
		why, left := rule.refuses(req, wildcard)
		switch {
		case why != "":
			reasons = append(reasons, why)
		case len(left) == 0:
			add(pass, "%s", ca)
			return
		default:
			conditions = append(conditions, strings.Join(left, " and "))
		}
	}
	switch {
	case !limited:
		add(pass, "%s: no record limits it", ca)
	case len(conditions) > 0:
		add(pass, "%s, but only %s", ca, strings.Join(conditions, ", or "))
	case named:
		add(fail, "%s is in the list, but will refuse: %s", ca, strings.Join(reasons, "; "))
	default:
		add(fail, "%s is not in the list, and will refuse", ca)
	}
}

// distance is how many letters have to be added, taken out or changed to make b of a.
func distance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		diagonal := row[0]
		row[0] = i
		for j := 1; j <= len(b); j++ {
			cost := diagonal
			if a[i-1] != b[j-1] {
				cost++
			}
			diagonal = row[j]
			row[j] = min(cost, row[j]+1, row[j-1]+1)
		}
	}
	return row[len(b)]
}
