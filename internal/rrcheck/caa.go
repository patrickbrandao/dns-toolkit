package rrcheck

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"dnstoolkit/internal/client"
)

// CAARule is a value of issue or issuewild, read as an authority does.
type CAARule struct {
	Tag       string   `json:"tag"`
	Authority string   `json:"authority"`            // empty: nobody
	Account   string   `json:"accounturi,omitempty"` // only for this account
	Methods   []string `json:"validationmethods,omitempty"`
	// Problem is why nobody can ever be authorized by it.
	Problem  string   `json:"problem,omitempty"`
	Warnings []string `json:"warnings,omitempty"`

	Malformed bool `json:"-"` // nobody can read it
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

// Proves says whether a method, by its label, can prove the control of a name. Labels that
// begin with ca- are defined by each authority.
func Proves(method string, wildcard bool) bool {
	method = strings.ToLower(method)
	forWildcard, known := caaMethods[method]
	return strings.HasPrefix(method, "ca-") || known && (forWildcard || !wildcard)
}

// ParseCAA reads a value of issue or issuewild.
func ParseCAA(tag, value string) CAARule {
	const wsp = " \t"
	parts := strings.Split(value, ";")
	rule := CAARule{Tag: tag, Authority: strings.ToLower(strings.Trim(parts[0], wsp))}
	bad := func(format string, a ...any) CAARule {
		return CAARule{Tag: tag, Problem: client.Clean(fmt.Sprintf(format, a...)), Malformed: true}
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
		if !Proves(m, wildcard) {
			why := "is not a method for host names"
			if Proves(m, false) {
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

// Conditions are what the rule asks for besides the authority.
func (rule CAARule) Conditions() []string {
	var out []string
	if rule.Account != "" {
		out = append(out, "for the account "+rule.Account)
	}
	if len(rule.Methods) > 0 {
		out = append(out, "with "+strings.Join(rule.Methods, " or "))
	}
	return out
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
