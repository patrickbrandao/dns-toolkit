package validate

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

const (
	groupChain    = "Chain of trust"
	groupAnswer   = "Answer"
	groupResolver = "Resolver"
	groupDane     = "DANE"
)

type check struct {
	ID, Group, Title string
	Ref              report.Ref
}

// citing is ck for a result that another section, or another level, is about.
func (ck check) citing(ref report.Ref) check { ck.Ref = ref; return ck }

// None of the checks is required: DNSSEC never affects the default exit code.
var (
	chkZone       = check{"chain.zone", groupChain, "Keys of the zone are proved", report.Must("RFC 4035 §5, §5.2")}
	chkAlgorithms = check{"chain.algorithms", groupChain, "Algorithms and key sizes are up to date", report.Must("RFC 9904 §3, RFC 9905 §2")}
	chkAnswer     = check{"answer.secure", groupAnswer, "Answer is proved", report.Must("RFC 4035 §5.3, §5.4")}
	chkNSEC3      = check{"answer.nsec3", groupAnswer, "NSEC3 without extra iterations or salt", report.Must("RFC 9276 §3.1")}
	chkExpires    = check{"answer.expires", groupAnswer, "Signatures stay valid", report.None("RFC 6781 §4.4.2")}
	chkResolver   = check{"resolver.verdict", groupResolver, "Resolver validates and agrees", report.Must("RFC 4035 §3.2.3")}
	chkTLSA       = check{"dane.tlsa", groupDane, "TLSA records exist and are secure", report.Must("RFC 6698 §4.1")}
	chkCert       = check{"dane.certificate", groupDane, "Certificate matches a TLSA record", report.Must("RFC 6698 §2.1.1, §4.1")}

	checks = []check{chkZone, chkAlgorithms, chkAnswer, chkNSEC3, chkExpires, chkResolver, chkTLSA, chkCert}
)

// Config is a run of the program.
type Config struct {
	Questions []answer.Question
	Dane      []Dane
	Validator *Validator
	Resolver  *answer.Server // asked for its own verdict too; nil for none
	Expires   time.Duration  // warn when signatures end before this
}

// Outcome is one judged question.
type Outcome struct {
	Name string `json:"name"`
	Type string `json:"type"`
	*Answer
}

// Run judges every question. The report has the same information as checks.
func Run(cfg Config) (*report.Report, []Outcome) {
	start := time.Now()
	r := &report.Report{StartedAt: start, ToolVersion: version.Version, Mode: "from the root",
		Labels: report.Labels{Title: "DNSSEC VALIDATION REPORT", Refs: "RFC 4035 · 5155 · 6840 · 6698", Pass: "OK", Core: "NOT VALID", Fail: "NOT VALID"}}
	if cfg.Resolver != nil {
		r.Server, r.Mode = cfg.Resolver.String(), "through a resolver"
	}
	add := func(c check, name string, st report.Status, format string, a ...any) {
		r.Add(report.Result{ID: c.ID, Group: c.Group, Check: c.Title, Name: name, Status: st, Detail: fmt.Sprintf(format, a...), RFC: c.Ref.RFC, Level: c.Ref.Level})
	}
	seen := map[*Zone]bool{}
	var outcomes []Outcome
	settled := false // something that was asked has a conclusion
	judge := func(name string, typ uint16) *Answer {
		a := cfg.Validator.Validate(name, typ)
		what := dnsmsg.LowerName(name) + " " + dnsmsg.TypeName(typ)
		outcomes = append(outcomes, Outcome{dnsmsg.LowerName(name), dnsmsg.TypeName(typ), a})
		for _, z := range a.Zones {
			if seen[z] {
				continue
			}
			seen[z] = true
			add(chkZone, dnsmsg.Dotted(z.Name), status(z.Status), "%s: %s", z.Status, z.Reason)
			if z.Status == Secure {
				if weak := Weak(z); len(weak) > 0 {
					ck := chkAlgorithms
					if !slices.ContainsFunc(z.Keys, WeakAlgorithm) && WeakDS(z.DS) == "" {
						ck = ck.citing(KeySizeRef)
					}
					add(ck, dnsmsg.Dotted(z.Name), report.StatusWarn, "%s", strings.Join(weak, "; "))
				} else {
					add(chkAlgorithms, dnsmsg.Dotted(z.Name), report.StatusPass, "%s", KeyList(z.Keys))
				}
			}
		}
		for _, h := range a.Hops {
			label := what
			if h.Name != dnsmsg.LowerName(name) {
				label = h.Name + " " + dnsmsg.TypeName(typ)
			}
			add(chkAnswer, label, status(h.Status), "%s: %s", h.Status, h.Reason)
			for _, d := range h.Denial {
				if d.Hash != nil {
					if d.Iterations > 0 || len(d.Salt) > 0 {
						add(chkNSEC3.citing(NSEC3Ref(d.Iterations)), label, report.StatusWarn, "%d iterations, %d bytes of salt; resolvers may treat the zone as unsigned", d.Iterations, len(d.Salt))
					} else {
						add(chkNSEC3, label, report.StatusPass, "no extra iterations, no salt")
					}
					break
				}
			}
		}
		if a.Status == Secure && !a.Expires.IsZero() {
			left := a.Expires.Sub(cfg.Validator.now())
			st := report.StatusInfo
			if cfg.Expires > 0 {
				st = report.StatusPass
				if left < cfg.Expires {
					st = report.StatusWarn
				}
			}
			add(chkExpires, what, st, "the first signature ends on %s, in %s", a.Expires.Format(time.RFC3339), Span(left))
		}
		return a
	}
	for _, q := range cfg.Questions {
		r.Names = append(r.Names, q.String())
		typ, _ := dnsmsg.TypeByName(q.Type)
		a := judge(q.Name, typ)
		settled = settled || a.Status != Indeterminate
		if cfg.Resolver != nil {
			st, ref, detail := report.StatusSkip, chkResolver.Ref, iterate.ErrDeadline.Error()
			if !cfg.Validator.late() {
				st, ref, detail = verdict(*cfg.Resolver, q.Name, typ, a)
			}
			add(chkResolver.citing(ref), dnsmsg.LowerName(q.Name)+" "+q.Type, st, "%s", detail)
		}
	}
	var open []string // services without a conclusion
	for _, d := range cfg.Dane {
		service := fmt.Sprintf("%s:%d", d.Host, d.Port)
		r.Names = append(r.Names, service)
		a := judge(d.Owner(), dnsmsg.TypeTLSA)
		var records [][]byte
		for _, h := range a.Hops {
			for _, s := range h.Sets {
				if s.Type == dnsmsg.TypeTLSA {
					records = append(records, s.Data...)
				}
			}
		}
		switch {
		case len(records) == 0 && (a.Status == Bogus || a.Status == Indeterminate):
			add(chkTLSA, d.Owner(), report.StatusSkip, "not known: the answer is %s: %s", a.Status, a.Reason)
			if a.Status == Indeterminate {
				open = append(open, service)
			} else {
				settled = true
			}
			continue
		case len(records) == 0:
			settled = true
			add(chkTLSA.citing(report.None("RFC 6698 §4.1")), d.Owner(), report.StatusFail, "there is no TLSA record")
			continue
		case a.Status != Secure:
			add(chkTLSA, d.Owner(), report.StatusFail, "%d record(s), but the answer is %s and must be ignored", len(records), a.Status)
		default:
			add(chkTLSA, d.Owner(), report.StatusPass, "%d record(s)", len(records))
		}
		// Records that must be ignored are a conclusion. Good ones are only half of what
		// was asked: the other half is the certificate.
		concluded := a.Status != Secure
		d.report(records, a.Status == Secure, cfg.Validator, func(ck check, name string, st report.Status, detail string) {
			add(ck, name, st, "%s", detail)
			concluded = concluded || st != report.StatusSkip
		})
		if concluded {
			settled = true
		} else {
			open = append(open, service)
		}
	}
	answered := slices.ContainsFunc(outcomes, func(o Outcome) bool { return o.Status != Indeterminate })
	switch {
	case !answered:
		r.Inconclusive = "no answer could be judged"
		if len(outcomes) > 0 {
			r.Inconclusive += ": " + outcomes[0].Reason
		}
	case len(open) > 0 && !slices.ContainsFunc(r.Results, func(x report.Result) bool { return x.Status == report.StatusFail }):
		r.Inconclusive = "no certificate was compared with the TLSA records of " + strings.Join(open, ", ")
		r.Partial = settled
	}
	r.Arrange(groupChain, groupAnswer, groupResolver, groupDane)
	r.Duration = time.Since(start)
	r.Compute()
	return r, outcomes
}

func status(s Status) report.Status {
	return map[Status]report.Status{Secure: report.StatusPass, Insecure: report.StatusInfo, Bogus: report.StatusFail, Indeterminate: report.StatusSkip}[s]
}

// Span writes a duration in days or hours.
func Span(d time.Duration) string {
	if d >= 48*time.Hour || d <= -48*time.Hour {
		return fmt.Sprintf("%.0f days", d.Hours()/24)
	}
	return d.Round(time.Minute).String()
}

// KeyList describes the keys of a zone.
func KeyList(keys []dnssec.Key) string {
	var out []string
	for _, k := range keys {
		out = append(out, KeyText(k))
	}
	return strings.Join(out, ", ")
}

// KeyText describes a key: its role, algorithm, tag and size.
func KeyText(k dnssec.Key) string {
	role := "ZSK"
	if k.SEP() {
		role = "KSK"
	}
	return fmt.Sprintf("%s %s, %d bits", role, k, k.Bits())
}

// Citations of results that go against advice, and not against the section of the
// check: RFC 9904 says nothing of key sizes, and RFC 6781 does not use MUST.
var KeySizeRef = report.None("RFC 6781 §3.4.2")

// NSEC3Ref is what RFC 9276 says of NSEC3 parameters that are not the best: extra
// iterations MUST NOT be used, and a salt SHOULD NOT.
func NSEC3Ref(iterations uint16) report.Ref {
	if iterations == 0 {
		return report.Should("RFC 9276 §3.1")
	}
	return report.Must("RFC 9276 §3.1")
}

// WeakAlgorithm reports whether zones must not be signed with the algorithm of k
// anymore (RFC 9904 section 3, and RFC 9905 and RFC 9906 section 2).
func WeakAlgorithm(k dnssec.Key) bool {
	switch k.Algorithm {
	case 1, 3, 5, 6, 7, 12:
		return true
	}
	return false
}

// WeakKey explains why the algorithm or size of a key should be replaced; empty
// when it should not.
func WeakKey(k dnssec.Key) string {
	if WeakAlgorithm(k) {
		return fmt.Sprintf("key %s uses an algorithm that must not sign anymore", k)
	}
	switch k.Algorithm {
	case 8, 10:
		if b := k.Bits(); b < 2048 && (k.SEP() || b < 1024) {
			return fmt.Sprintf("key %s has only %d bits", k, b)
		}
	}
	return ""
}

// WeakDS is WeakKey for a DS set: SHA-1 alone is not enough.
func WeakDS(ds [][]byte) string {
	for _, d := range ds {
		if len(d) > 4 && d[3] != 1 && d[3] != 3 {
			return ""
		}
	}
	if len(ds) == 0 {
		return ""
	}
	return "every DS has a digest that must not be used anymore (SHA-1 or GOST)"
}

// Weak lists what is outdated in a zone.
func Weak(z *Zone) []string {
	var out []string
	for _, k := range z.Keys {
		if w := WeakKey(k); w != "" {
			out = append(out, w)
		}
	}
	if w := WeakDS(z.DS); w != "" {
		out = append(out, w)
	}
	return out
}

// verdict compares what the resolver says when it validates with ours.
func verdict(srv answer.Server, name string, typ uint16, ours *Answer) (report.Status, report.Ref, string) {
	q := query.Query{Name: name, Type: typ, Flags: dnsmsg.FlagRD | dnsmsg.FlagAD}
	q.OPT.DO = true
	res, err := query.Do(srv, q, query.Options{})
	if err != nil {
		return report.StatusSkip, chkResolver.Ref, client.DescribeErr(err)
	}
	ad, rc := res.Msg.AD(), res.Msg.Rcode()
	said := res.Msg.ExtendedRcodeName()
	if ad {
		said += " with AD"
	} else {
		said += " without AD"
	}
	switch ours.Status {
	case Secure:
		if ad {
			return report.StatusPass, chkResolver.Ref, said
		}
		if rc == dnsmsg.RcodeServFail {
			return report.StatusWarn, report.None("RFC 4035 §3.2.3"), "it refuses an answer that is good: " + said
		}
		return report.StatusWarn, report.Should("RFC 4035 §3.2.3"), "it does not validate: " + said
	case Bogus:
		if rc == dnsmsg.RcodeServFail {
			return report.StatusPass, report.Must("RFC 4035 §5.5"), "it refuses the bogus answer: " + said
		}
		return report.StatusFail, report.Must("RFC 4035 §5.5"), "it delivers a bogus answer: " + said
	case Insecure:
		if ad {
			return report.StatusWarn, chkResolver.Ref, "it claims to have validated an unsigned answer: " + said
		}
		return report.StatusPass, chkResolver.Ref, said
	}
	return report.StatusSkip, chkResolver.Ref, said
}

// report compares each address of the service with the records, which are secure or not.
func (d Dane) report(records [][]byte, secure bool, v *Validator, add func(ck check, name string, st report.Status, detail string)) {
	var addrs []netip.Addr
	for _, typ := range []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA} {
		for _, h := range v.Validate(d.Host, typ).Hops {
			for _, s := range h.Sets {
				if s.Type != typ {
					continue
				}
				for _, b := range s.Data {
					if a, ok := netip.AddrFromSlice(b); ok {
						addrs = append(addrs, a)
					}
				}
			}
		}
	}
	if len(addrs) == 0 && v.late() {
		add(chkCert, d.Host, report.StatusSkip, iterate.ErrDeadline.Error())
		return
	}
	if len(addrs) == 0 {
		add(chkCert, d.Host, report.StatusSkip, "the host has no address")
		return
	}
	for _, addr := range addrs {
		name := netip.AddrPortFrom(addr, uint16(d.Port)).String()
		if v.late() {
			add(chkCert, name, report.StatusSkip, iterate.ErrDeadline.Error())
			continue
		}
		certs, err := d.certificates(addr)
		if secure && errors.Is(err, errNoSTARTTLS) {
			add(chkCert.citing(report.Must("RFC 7672 §2.2")), name, report.StatusFail, "the server does not offer STARTTLS, so who checks the TLSA records does not deliver to it")
			continue
		}
		if err != nil {
			add(chkCert, name, report.StatusSkip, client.DescribeErr(err))
			continue
		}
		var why []string
		matched := ""
		for _, rr := range records {
			text := dnsmsg.RDATAText(dnsmsg.TypeTLSA, rr)
			if len(text) > 24 {
				text = text[:24] + "…"
			}
			if err := d.check(rr, certs); err != nil {
				why = append(why, text+": "+client.Clean(err.Error())) // it may quote the certificate
			} else {
				matched = text
				break
			}
		}
		if matched != "" {
			add(chkCert, name, report.StatusPass, "matches "+matched)
		} else {
			add(chkCert, name, report.StatusFail, strings.Join(why, "; "))
		}
	}
}
