package diagnose

import (
	"fmt"
	"slices"
	"strings"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/rrcheck"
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
type CAARule = rrcheck.CAARule

// CAARequest is a certificate that someone wants. Each field may be empty.
type CAARequest struct {
	Authority string // domain of the authority, such as letsencrypt.org
	Account   string // URI of the account there
	Method    string // how the control of the name is proved, such as dns-01
}

// refuses is why the rule does not authorize the request, or "". left are the conditions
// that the request says nothing about.
func refuses(rule CAARule, req CAARequest, wildcard bool) (why string, left []string) {
	switch {
	case rule.Problem != "":
		return rule.Problem, nil
	case rule.Account != "" && req.Account != "" && rule.Account != req.Account:
		return "it is for another account, " + rule.Account, nil
	case len(rule.Methods) > 0 && !slices.ContainsFunc(rule.Methods, func(m string) bool { return rrcheck.Proves(m, wildcard) }):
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
	return "", rule.Conditions()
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
				out.Rules = append(out.Rules, rrcheck.ParseCAA(tag, value))
			case "issuewild":
				out.Wildcard = append(out.Wildcard, value)
				out.Rules = append(out.Rules, rrcheck.ParseCAA(tag, value))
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
		case rule.Malformed:
			malformed = append(malformed, rule.Tag+": "+rule.Problem)
			continue
		case rule.Problem != "":
			broken = append(broken, who+rule.Problem)
			continue
		}
		for _, w := range rule.Warnings {
			warned = append(warned, who+w)
		}
		left := rule.Conditions()
		if len(left) == 0 || rule.Authority == "" {
			continue
		}
		limits = append(limits, who+strings.Join(left, " and "))
		if slices.ContainsFunc(c.Rules, func(o CAARule) bool {
			return o.Tag == rule.Tag && o.Authority == rule.Authority && o.Problem == "" && len(o.Conditions()) == 0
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
	if wildcard && req.Method != "" && !rrcheck.Proves(req.Method, true) && rrcheck.Proves(req.Method, false) {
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
		why, left := refuses(rule, req, wildcard)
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
