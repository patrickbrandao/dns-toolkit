package maildns

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

// Groups of checks.
const (
	groupMX        = "MX"
	groupSPF       = "SPF"
	groupDKIM      = "DKIM"
	groupDMARC     = "DMARC"
	groupTransport = "Transport"
	groupBrand     = "Brand"
)

// Selectors are the names that mail services commonly give to their DKIM keys. The
// DNS has no way to list the selectors of a domain.
var Selectors = []string{"default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "dkim", "mail", "smtp", "email",
	"mandrill", "mxvault", "zoho", "zmail", "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3", "sig1", "pm", "20230601", "20210112",
	"amazonses", "sendgrid", "mailjet", "sib", "brevo", "hs1", "hs2", "cm", "key1", "key2", "dkim1", "dkim2", "locaweb", "titan1", "hostingermail1", "everlytickey1", "ctct1", "turbo-smtp", "mta", "x"}

// Config is a run of Check.
type Config struct {
	Domain    string
	Selectors []string // to look for, besides the common ones
	Resolver  *lookup.Resolver
	// Fetch gets a policy over HTTPS. Nil skips what needs it.
	Fetch func(ctx context.Context, url string) (body string, err error)
	Only  []string // groups to run; empty is all
}

// Found is what the domain publishes.
type Found struct {
	MX        []Exchange `json:"mx"`
	SPF       string     `json:"spf,omitempty"`
	Senders   []string   `json:"spf_networks,omitempty"`
	Includes  []string   `json:"spf_includes,omitempty"`
	DKIM      []DKIMKey  `json:"dkim,omitempty"`
	DMARC     *Policy    `json:"dmarc,omitempty"`
	MTASTS    string     `json:"mta_sts_policy,omitempty"`
	TLSReport string     `json:"tls_report,omitempty"`
	BIMI      string     `json:"bimi,omitempty"`
}

// Exchange is a server of the mail.
type Exchange struct {
	Preference int      `json:"preference"`
	Host       string   `json:"host"`
	Addresses  []string `json:"addresses,omitempty"`
}

// DKIMKey is a key found.
type DKIMKey struct {
	Selector string `json:"selector"`
	Kind     string `json:"kind,omitempty"`
	Bits     int    `json:"bits,omitempty"`
	Testing  bool   `json:"testing,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
	Problem  string `json:"problem,omitempty"`
}

type run struct {
	Config
	ctx context.Context
	r   *lookup.Resolver
	rep *report.Report
	out Found
	// mail is false for a domain that says that it gets no mail.
	receives bool
}

// Check looks at everything about the mail of a domain.
func Check(ctx context.Context, cfg Config) (*report.Report, Found) {
	c := &run{Config: cfg, ctx: ctx, r: cfg.Resolver, receives: true}
	c.Domain = lookup.Host(dnsmsg.LowerName(cfg.Domain))
	c.rep = &report.Report{Names: []string{c.Domain}, StartedAt: time.Now().UTC(), Mode: "mail", ToolVersion: version.Version}
	c.r.Warm([]uint16{dnsmsg.TypeTXT}, c.Domain, "_dmarc."+c.Domain, "_mta-sts."+c.Domain, "_smtp._tls."+c.Domain, "default._bimi."+c.Domain)
	for _, g := range []struct {
		name string
		f    func()
	}{{groupMX, c.mx}, {groupSPF, c.spf}, {groupDKIM, c.dkim}, {groupDMARC, c.dmarc}, {groupTransport, c.transport}, {groupBrand, c.bimi}} {
		if len(cfg.Only) == 0 || slices.Contains(cfg.Only, g.name) || g.name == groupMX && slices.Contains(cfg.Only, groupTransport) {
			g.f()
		}
	}
	c.rep.Duration = time.Since(c.rep.StartedAt)
	c.rep.Compute()
	return c.rep, c.out
}

func (c *run) add(id, group, check string, status report.Status, required bool, ref report.Ref, format string, a ...any) {
	c.rep.Add(report.Result{ID: id, Group: group, Check: check, Name: c.Domain, Status: status, Required: required,
		Detail: fmt.Sprintf(format, a...), RFC: ref.RFC, Level: ref.Level})
}

const (
	pass = report.StatusPass
	fail = report.StatusFail
	warn = report.StatusWarn
	info = report.StatusInfo
	skip = report.StatusSkip
)

func (c *run) mx() {
	const title = "Servers that receive the mail"
	ref := report.None("RFC 5321 §5.1")
	c.out.MX = []Exchange{}
	res := c.r.Get(c.Domain, dnsmsg.TypeMX)
	switch {
	case res.Failed():
		c.add("mail.mx", groupMX, title, skip, false, ref, "the MX records could not be read: %v", res.Err)
		return
	case res.NX:
		c.receives = false
		c.add("mail.mx", groupMX, title, fail, true, ref, "the domain does not exist (NXDOMAIN)")
		return
	case len(res.Records) == 0:
		addrs, failed, _ := c.r.Addresses(c.Domain)
		if failed == nil && len(addrs) == 0 {
			c.receives = false
			c.add("mail.mx", groupMX, title, info, false, ref, "no MX and no address: the domain cannot get mail. Say it with \"MX 0 .\" (RFC 7505)")
		} else {
			c.add("mail.mx", groupMX, title, warn, false, ref, "no MX: senders fall back to the address of the domain itself")
		}
		return
	}
	for _, rec := range res.Records {
		if len(rec.Data) > 2 {
			c.out.MX = append(c.out.MX, Exchange{Preference: int(binary.BigEndian.Uint16(rec.Data)), Host: lookup.Host(lookup.Name(rec.Data, 2))})
		}
	}
	sort.Slice(c.out.MX, func(i, j int) bool {
		a, b := c.out.MX[i], c.out.MX[j]
		return a.Preference < b.Preference || a.Preference == b.Preference && a.Host < b.Host
	})
	if len(c.out.MX) == 1 && c.out.MX[0].Host == "." {
		c.receives = false
		c.add("mail.mx", groupMX, title, pass, false, report.None("RFC 7505 §3"), "null MX: the domain declares that it gets no mail")
		return
	}
	c.add("mail.mx", groupMX, title, pass, false, ref, "%d MX records, TTL %s", len(c.out.MX), lookup.Age(res.TTL()))
	bad, unknown, alias, odd := []string{}, []string{}, []string{}, []string{}
	for i := range c.out.MX {
		m := &c.out.MX[i]
		if m.Host == "." {
			odd = append(odd, "\".\" together with other MX records")
			continue
		}
		addrs, failed, _ := c.r.Addresses(m.Host)
		for _, a := range addrs {
			m.Addresses = append(m.Addresses, a.String())
			if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
				odd = append(odd, fmt.Sprintf("%s has the address %s, which the Internet cannot reach", m.Host, a))
			}
		}
		if len(addrs) == 0 && failed != nil {
			unknown = append(unknown, m.Host)
		} else if len(addrs) == 0 {
			bad = append(bad, m.Host)
		}
		if len(c.r.Get(m.Host, dnsmsg.TypeA).CNAMEs) > 0 {
			alias = append(alias, m.Host)
		}
	}
	const addrTitle = "Every MX has an address"
	switch {
	case len(bad) > 0:
		c.add("mail.mx-address", groupMX, addrTitle, fail, len(bad) == len(c.out.MX), ref, "without an address: %s", strings.Join(bad, ", "))
	case len(odd) > 0:
		c.add("mail.mx-address", groupMX, addrTitle, fail, false, ref, "%s", strings.Join(odd, "; "))
	case len(unknown) > 0:
		c.add("mail.mx-address", groupMX, addrTitle, warn, false, ref, "not known, because the question failed: %s", strings.Join(unknown, ", "))
	default:
		c.add("mail.mx-address", groupMX, addrTitle, pass, false, ref, "all have")
	}
	if len(alias) > 0 {
		c.add("mail.mx-cname", groupMX, "No MX is an alias", fail, false, report.None("RFC 2181 §10.3"), "CNAME: %s", strings.Join(alias, ", "))
	}
}

func (c *run) spf() {
	const title = "One valid SPF record"
	texts, res := c.r.TXT(c.Domain)
	if res.Failed() {
		c.add("spf.record", groupSPF, title, skip, false, report.Must("RFC 7208 §3.2"), "the TXT records could not be read: %v", res.Err)
		return
	}
	records := SPFRecords(texts)
	switch {
	case len(records) == 0:
		detail := "no SPF record: anyone may send as the domain, as far as SPF says"
		for _, t := range texts {
			if strings.Contains(strings.ToLower(t), "v=spf1") {
				detail = fmt.Sprintf("a TXT looks like SPF but does not start with \"v=spf1 \": %q", t)
			}
		}
		c.add("spf.record", groupSPF, title, fail, false, report.Must("RFC 7208 §3.2, §4.5"), "%s", detail)
		return
	case len(records) > 1:
		c.add("spf.record", groupSPF, title, fail, true, report.Must("RFC 7208 §3.2"), "%d SPF records: receivers answer permerror; join them in one", len(records))
		return
	}
	c.out.SPF = records[0]
	terms, err := ParseSPF(records[0])
	if err != nil {
		c.add("spf.record", groupSPF, title, fail, true, report.None("RFC 7208 §4.6"), "syntax: %v", err)
		return
	}
	c.add("spf.record", groupSPF, title, pass, false, report.Must("RFC 7208 §3.2"), "%s", records[0])

	t := &tree{nets: map[string]bool{}}
	walkSPF(c.r, c.Domain, terms, t, nil, time.Now().Add(40*time.Second))
	for n := range t.nets {
		c.out.Senders = append(c.out.Senders, n)
	}
	sort.Strings(c.out.Senders)
	c.out.Includes = t.includes
	ref := report.Must("RFC 7208 §4.6.4")
	const limit = "At most 10 DNS lookups"
	switch {
	case t.lookups > maxSPFLookups:
		c.add("spf.lookups", groupSPF, limit, fail, true, ref, "%d lookups in all: receivers answer permerror, and the mail fails SPF. Remove includes that are not used any more, or change includes for the networks", t.lookups)
	case t.lookups >= 9:
		c.add("spf.lookups", groupSPF, limit, warn, false, ref, "%d lookups in all: a provider that adds one more will break it", t.lookups)
	default:
		c.add("spf.lookups", groupSPF, limit, pass, false, ref, "%d lookups in all", t.lookups)
	}
	if t.void > maxSPFVoid {
		c.add("spf.void", groupSPF, "At most 2 lookups that find nothing", fail, false, report.Should("RFC 7208 §4.6.4"), "%d lookups find nothing", t.void)
	}
	if len(t.problems) > 0 {
		c.add("spf.includes", groupSPF, "Everything that it points to works", fail, true, report.None("RFC 7208 §5.2"), "%s", strings.Join(t.problems, "; "))
	} else {
		c.add("spf.includes", groupSPF, "Everything that it points to works", pass, false, report.None("RFC 7208 §5.2"), "%d includes, %d networks", len(t.includes), len(t.nets))
	}
	if t.ptr {
		c.add("spf.ptr", groupSPF, "Without the mechanism ptr", warn, false, report.Should("RFC 7208 §5.5"), "ptr is slow and unreliable, and should not be used")
	}
	c.spfEnd(terms)
	if len(c.out.SPF) > 450 {
		c.add("spf.size", groupSPF, "Small enough for UDP", warn, false, report.Should("RFC 7208 §3.4"), "%d bytes: with the other TXT records the answer may not fit in 512", len(c.out.SPF))
	}
}

// spfEnd judges what the record says about everyone else.
func (c *run) spfEnd(terms []Term) {
	const title = "Says what to do with everyone else"
	ref := report.None("RFC 7208 §5.1, §8")
	for i, t := range terms {
		switch {
		case t.Name != "all":
			continue
		case t.Qualifier == '+':
			c.add("spf.all", groupSPF, title, fail, true, ref, "%s lets anyone send as the domain", t.Text)
		case t.Qualifier == '?':
			c.add("spf.all", groupSPF, title, warn, false, ref, "?all says nothing about the others; use ~all or -all")
		default:
			c.add("spf.all", groupSPF, title, pass, false, ref, "%s", t.Text)
		}
		for _, after := range terms[i+1:] {
			if !after.Modifier {
				c.add("spf.order", groupSPF, "Nothing after all", warn, false, report.Must("RFC 7208 §5.1"), "%s comes after all, and is ignored", after.Text)
				break
			}
		}
		return
	}
	for _, t := range terms {
		if t.Name == "redirect" {
			c.add("spf.all", groupSPF, title, pass, false, ref, "left to redirect=%s", t.Value)
			return
		}
	}
	c.add("spf.all", groupSPF, title, warn, false, ref, "the record has no all and no redirect: the others are neutral")
}

// ParseDKIM reads the record of a key.
func ParseDKIM(selector, text string) (DKIMKey, error) {
	k := DKIMKey{Selector: selector, Kind: "rsa"}
	tags, err := ParseTags(text)
	if err != nil {
		return k, err
	}
	has := false
	for _, t := range tags {
		has = has || t.Name == "p"
	}
	if v := GetTag(tags, "v"); v != "" && v != "DKIM1" {
		return k, fmt.Errorf("the version is %q", v)
	}
	if !has {
		return k, errors.New("there is no tag p, with the key")
	}
	if v := GetTag(tags, "k"); v != "" {
		k.Kind = strings.ToLower(v)
	}
	for _, f := range strings.Split(GetTag(tags, "t"), ":") {
		k.Testing = k.Testing || strings.TrimSpace(f) == "y"
	}
	p := strings.Join(strings.Fields(GetTag(tags, "p")), "")
	if p == "" {
		k.Revoked = true
		return k, nil
	}
	raw, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return k, errors.New("the key is not valid base64; the record may have been cut")
	}
	switch k.Kind {
	case "rsa":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			if pub, err = x509.ParsePKCS1PublicKey(raw); err != nil {
				return k, errors.New("the RSA key cannot be read; the record may have been cut")
			}
		}
		r, ok := pub.(*rsa.PublicKey)
		if !ok {
			return k, errors.New("the key is not RSA")
		}
		k.Bits = r.N.BitLen()
	case "ed25519":
		if len(raw) != 32 {
			return k, errors.New("an Ed25519 key has 32 bytes")
		}
		k.Bits = 256
	default:
		return k, fmt.Errorf("the kind of key %q is not known", k.Kind)
	}
	return k, nil
}

func (c *run) dkim() {
	const title = "DKIM keys"
	names := append(slices.Clone(c.Selectors), Selectors...)
	// A wildcard would give an answer to every selector.
	odd, _ := c.r.TXT("dns-toolkit-none._domainkey." + c.Domain)
	found := make([]*DKIMKey, len(names))
	failed := make([]bool, len(names))
	pool.Run(len(names), 16, func(i int) {
		if slices.Index(names, names[i]) != i {
			return
		}
		texts, res := c.r.TXT(names[i] + "._domainkey." + c.Domain)
		failed[i] = res.Failed()
		for _, t := range texts {
			if slices.Contains(odd, t) && i >= len(c.Selectors) {
				continue
			}
			k, err := ParseDKIM(names[i], t)
			if err != nil {
				if !strings.Contains(t, "p=") {
					continue
				}
				k.Problem = err.Error()
			}
			found[i] = &k
		}
	})
	broken, weak, testing, missing, good := []string{}, []string{}, []string{}, []string{}, 0
	unknown := 0
	for i, k := range found {
		if failed[i] {
			unknown++
		}
		if k == nil {
			if i < len(c.Selectors) && !failed[i] {
				missing = append(missing, names[i])
			}
			continue
		}
		c.out.DKIM = append(c.out.DKIM, *k)
		switch {
		case k.Problem != "":
			broken = append(broken, k.Selector+": "+k.Problem)
		case k.Revoked:
		case k.Kind == "rsa" && k.Bits < 1024:
			broken = append(broken, fmt.Sprintf("%s: %d bits, which receivers refuse", k.Selector, k.Bits))
		default:
			good++
			if k.Kind == "rsa" && k.Bits < 2048 {
				weak = append(weak, fmt.Sprintf("%s (%d bits)", k.Selector, k.Bits))
			}
			if k.Testing {
				testing = append(testing, k.Selector)
			}
		}
	}
	ref := report.Must("RFC 6376 §3.6.1")
	switch {
	case len(missing) > 0:
		c.add("dkim.key", groupDKIM, title, fail, true, ref, "no key for the selector %s", strings.Join(missing, ", "))
	case len(broken) > 0:
		c.add("dkim.key", groupDKIM, title, fail, false, ref, "%s", strings.Join(broken, "; "))
	case good > 0:
		c.add("dkim.key", groupDKIM, title, pass, false, ref, "%d keys found", good)
	case unknown > 0:
		c.add("dkim.key", groupDKIM, title, skip, false, ref, "%d questions failed, and no key was found", unknown)
	default:
		c.add("dkim.key", groupDKIM, title, info, false, ref, "no key under the %d usual selectors. This does not prove that there is none: take the selector from the s= of a DKIM-Signature and ask again", len(names))
	}
	if len(weak) > 0 {
		c.add("dkim.size", groupDKIM, "Keys of at least 2048 bits", warn, false, report.Should("RFC 8301 §3.2"), "%s", strings.Join(weak, ", "))
	}
	if len(testing) > 0 {
		c.add("dkim.testing", groupDKIM, "Keys not marked as a test", warn, false, report.Must("RFC 6376 §3.6.1"), "t=y: %s; receivers may treat the mail as not signed", strings.Join(testing, ", "))
	}
}

func (c *run) dmarc() {
	const title = "DMARC policy"
	ref := report.None("RFC 9989 §4.7, §4.10")
	p := Discover(c.r, c.Domain)
	_, _, many, _ := dmarcAt(c.r, c.Domain)
	if many {
		c.add("dmarc.record", groupDMARC, title, fail, true, report.None("RFC 9989 §4.10"), "several DMARC records at _dmarc.%s: receivers ignore all", c.Domain)
		return
	}
	if p.Record == "" {
		if p.Failed != nil {
			c.add("dmarc.record", groupDMARC, title, skip, false, ref, "not known: %v", p.Failed)
			return
		}
		detail := "no DMARC record: nobody is told what to do with forged mail, and there are no reports"
		texts, _ := c.r.TXT("_dmarc." + c.Domain)
		for _, t := range texts {
			detail = fmt.Sprintf("the TXT at _dmarc is not a DMARC record, because it must start with v=DMARC1: %q", t)
		}
		c.add("dmarc.record", groupDMARC, title, fail, false, ref, "%s", detail)
		return
	}
	c.out.DMARC = &p
	if _, err := ParseTags(p.Record); err != nil {
		c.add("dmarc.record", groupDMARC, title, fail, false, ref, "%v: %s", err, p.Record)
	} else {
		c.add("dmarc.record", groupDMARC, title, pass, false, ref, "found at _dmarc.%s: %s", p.At, p.Record)
	}
	const policy = "The policy protects the domain"
	raw := strings.ToLower(GetTag(p.Tags, "p"))
	switch {
	case raw == "":
		c.add("dmarc.policy", groupDMARC, policy, warn, false, report.Should("RFC 9989 §4.7"), "there is no p, and it counts as none: forged mail is delivered")
	case raw != "none" && raw != "quarantine" && raw != "reject":
		c.add("dmarc.policy", groupDMARC, policy, fail, false, report.Must("RFC 9989 §4.10.1"), "p=%s is not valid: it counts as p=none, or as no record without rua", raw)
	case strings.EqualFold(GetTag(p.Tags, "t"), "y"):
		c.add("dmarc.policy", groupDMARC, policy, warn, false, report.None("RFC 9989 §4.7"), "%s with t=y: a test, which receivers are asked not to apply", p.Apply)
	case p.Apply == "none":
		c.add("dmarc.policy", groupDMARC, policy, warn, false, report.None("RFC 9989 §4.7"), "none only watches: forged mail is delivered. Go to quarantine and reject when the reports show that the true mail passes")
	default:
		c.add("dmarc.policy", groupDMARC, policy, pass, false, report.None("RFC 9989 §4.7"), "%s", p.Apply)
	}
	if sp := strings.ToLower(GetTag(p.Tags, "sp")); sp == "none" && raw != "none" {
		c.add("dmarc.subdomains", groupDMARC, "Subdomains are protected too", warn, false, report.None("RFC 9989 §4.7"), "sp=none: forged mail from any subdomain is delivered")
	}
	known := []string{"v", "p", "sp", "np", "psd", "t", "adkim", "aspf", "fo", "rua", "ruf"}
	old, strange := []string{}, []string{}
	for _, t := range p.Tags {
		if slices.Contains([]string{"pct", "ri", "rf"}, t.Name) {
			old = append(old, t.Name)
		} else if !slices.Contains(known, t.Name) {
			strange = append(strange, t.Name)
		}
	}
	if len(old) > 0 {
		c.add("dmarc.obsolete", groupDMARC, "Without tags that were removed", info, false, report.None("RFC 9989 §C.5.2"), "%s: RFC 9989 removed them, and receivers ignore them", strings.Join(old, ", "))
	}
	if len(strange) > 0 {
		c.add("dmarc.unknown", groupDMARC, "Every tag is known", warn, false, report.Must("RFC 9989 §4.7"), "%s: not tags of DMARC, so they are ignored", strings.Join(strange, ", "))
	}
	c.reports(p)
}

// reports checks where the reports go: another domain must accept them.
func (c *run) reports(p Policy) {
	const title = "Reports have where to go"
	ref := report.Must("RFC 9990 §4")
	hosts, problems := Destinations(GetTag(p.Tags, "rua"))
	if len(hosts) == 0 && len(problems) == 0 {
		c.add("dmarc.reports", groupDMARC, title, warn, false, report.None("RFC 9989 §4.7"), "no rua: you will not see who sends as the domain")
		return
	}
	more, problems2 := Destinations(GetTag(p.Tags, "ruf"))
	problems = append(problems, problems2...)
	for _, h := range append(hosts, more...) {
		if dnsmsg.EqualName(h, p.Org) || dnsmsg.SubdomainOf(h, p.Org) {
			continue
		}
		texts, res := c.r.TXT(p.At + "._report._dmarc." + h)
		ok := false
		for _, t := range texts {
			ok = ok || strings.HasPrefix(strings.ReplaceAll(t, " ", ""), "v=DMARC1")
		}
		text := h + " does not accept reports of this domain: it needs a TXT \"v=DMARC1\" at " + p.At + "._report._dmarc." + h
		if !ok && !res.Failed() && !slices.Contains(problems, text) {
			problems = append(problems, text)
		}
	}
	if len(problems) > 0 {
		c.add("dmarc.reports", groupDMARC, title, fail, false, ref, "%s", strings.Join(problems, "; "))
		return
	}
	c.add("dmarc.reports", groupDMARC, title, pass, false, ref, "%s", GetTag(p.Tags, "rua"))
}

func (c *run) transport() {
	if !c.receives {
		return
	}
	const title = "MTA-STS policy"
	ref := report.Must("RFC 8461 §3.1, §3.2")
	texts, res := c.r.TXT("_mta-sts." + c.Domain)
	id := ""
	for _, t := range texts {
		if tags, err := ParseTags(t); err == nil && GetTag(tags, "v") == "STSv1" {
			id = GetTag(tags, "id")
		}
	}
	switch {
	case res.Failed():
		c.add("mta-sts.policy", groupTransport, title, skip, false, ref, "not known: %v", res.Err)
	case id == "":
		c.add("mta-sts.policy", groupTransport, title, info, false, ref, "not used: without it or DANE, someone in the middle can turn off the encryption of mail to this domain")
	case c.Fetch == nil:
		c.add("mta-sts.policy", groupTransport, title, skip, false, ref, "announced (id %s); the policy was not fetched, because HTTP is off", id)
	default:
		c.mtaSTS(title, ref)
	}
	texts, _ = c.r.TXT("_smtp._tls." + c.Domain)
	for _, t := range texts {
		if tags, err := ParseTags(t); err == nil && GetTag(tags, "v") == "TLSRPTv1" {
			c.out.TLSReport = t
		}
	}
	if c.out.TLSReport != "" {
		c.add("tls-rpt.record", groupTransport, "Reports of TLS failures", pass, false, report.None("RFC 8460 §3"), "%s", c.out.TLSReport)
	} else {
		c.add("tls-rpt.record", groupTransport, "Reports of TLS failures", info, false, report.None("RFC 8460 §3"), "not used")
	}
}

func (c *run) mtaSTS(title string, ref report.Ref) {
	body, err := c.Fetch(c.ctx, "https://mta-sts."+c.Domain+"/.well-known/mta-sts.txt")
	if err != nil {
		c.add("mta-sts.policy", groupTransport, title, fail, false, ref, "announced, but the policy cannot be fetched: %v", err)
		return
	}
	mode, age, hosts := "", 0, []string{}
	for _, line := range strings.Split(body, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "mode":
			mode = v
		case "max_age":
			age, _ = strconv.Atoi(v)
		case "mx":
			hosts = append(hosts, strings.ToLower(v))
		}
	}
	c.out.MTASTS = fmt.Sprintf("mode %s, max_age %d, mx %s", mode, age, strings.Join(hosts, " "))
	out := []string{}
	for _, m := range c.out.MX {
		ok := false
		for _, h := range hosts {
			first, rest, _ := strings.Cut(strings.ToLower(m.Host), ".")
			ok = ok || h == strings.ToLower(m.Host) || first != "" && h == "*."+rest
		}
		if !ok && m.Host != "." {
			out = append(out, m.Host)
		}
	}
	switch {
	case mode != "enforce" && mode != "testing" && mode != "none":
		c.add("mta-sts.policy", groupTransport, title, fail, false, ref, "the policy has no valid mode")
	case len(out) > 0 && mode != "none":
		c.add("mta-sts.policy", groupTransport, title, fail, mode == "enforce", ref, "mode %s, but the policy does not have the MX %s: senders will refuse to deliver there", mode, strings.Join(out, ", "))
	case mode != "enforce":
		c.add("mta-sts.policy", groupTransport, title, warn, false, ref, "mode %s: nothing is enforced", mode)
	case age < 86400:
		c.add("mta-sts.policy", groupTransport, title, warn, false, report.Should("RFC 8461 §3.2"), "max_age of %d seconds is short: weeks are expected", age)
	default:
		c.add("mta-sts.policy", groupTransport, title, pass, false, ref, "%s", c.out.MTASTS)
	}
}

func (c *run) bimi() {
	const title = "Brand logo (BIMI)"
	ref := report.None("draft-brand-indicators-for-message-identification")
	texts, _ := c.r.TXT("default._bimi." + c.Domain)
	for _, t := range texts {
		tags, err := ParseTags(t)
		if err != nil || GetTag(tags, "v") != "BIMI1" {
			continue
		}
		c.out.BIMI = t
		logo := GetTag(tags, "l")
		switch {
		case logo == "":
			c.add("bimi.record", groupBrand, title, info, false, ref, "the domain declines to have a logo")
		case !strings.HasPrefix(logo, "https://"):
			c.add("bimi.record", groupBrand, title, warn, false, ref, "the logo must be at an https:// address")
		case c.out.DMARC == nil || c.out.DMARC.Apply == "none":
			c.add("bimi.record", groupBrand, title, warn, false, ref, "a logo is published, but no one shows it without a DMARC policy of quarantine or reject")
		case GetTag(tags, "a") == "":
			c.add("bimi.record", groupBrand, title, info, false, ref, "without a certificate (a=), Gmail and Apple do not show the logo")
		default:
			c.add("bimi.record", groupBrand, title, pass, false, ref, "%s", t)
		}
	}
}
