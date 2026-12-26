package rrcheck

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/maildns"
	"dnstoolkit/internal/report"
)

// text joins the strings of a TXT record, as those who read them do.
func text(d []byte) string {
	var b strings.Builder
	for _, s := range dnsmsg.CharStrings(d) {
		b.Write(s)
	}
	return b.String()
}

// txt judges the texts whose format is known, by what they say or by their name.
func txt(s *set, d []byte) {
	t := text(d)
	low := strings.ToLower(strings.TrimSpace(t))
	switch {
	case len(maildns.SPFRecords([]string{t})) > 0:
		spf(s, t)
		return
	case strings.HasPrefix(low, "v=spf1") || strings.HasPrefix(low, "v=spf2.0/") && strings.Contains(low, " v=spf1"):
		s.add(fail, report.None("RFC 7208 §4.5"), "%q looks like SPF, but is not read: it must begin with \"v=spf1 \"", clip(t))
		return
	}
	labels := dnsmsg.Labels(s.name)
	at := func(i int) string {
		if i < len(labels) {
			return labels[i]
		}
		return ""
	}
	switch {
	case at(0) == "_dmarc":
		dmarc(s, t)
	case at(0) == "_mta-sts":
		mtaSTS(s, t)
	case at(0) == "_smtp" && at(1) == "_tls":
		tlsRPT(s, t)
	case at(1) == "_bimi":
		bimi(s, t)
	case slices.Index(labels, "_domainkey") > 0 && at(0) != "_adsp" && at(0) != "*" && at(1) != "_report":
		dkim(s, t)
	}
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

func spf(s *set, t string) {
	terms, err := maildns.ParseSPF(t)
	if err != nil {
		s.add(fail, report.None("RFC 7208 §4.6"), "SPF: %v: the whole record is refused", err)
		return
	}
	lookups, end, redirect := 0, -1, false
	for i, x := range terms {
		switch x.Name {
		case "include", "a", "mx", "ptr", "exists":
			if !x.Modifier {
				lookups++
			}
		case "redirect":
			lookups++
			redirect = true
		case "all":
			if end < 0 {
				end = i
			}
		}
		if x.Name == "ptr" && !x.Modifier {
			s.add(warn, report.Should("RFC 7208 §5.5"), "SPF: ptr should not be used")
		}
	}
	if lookups > 10 {
		s.add(fail, report.Must("RFC 7208 §4.6.4"), "SPF: this record alone asks for %d lookups, and the limit is 10 in all", lookups)
	}
	if end < 0 {
		if !redirect {
			s.add(warn, report.None("RFC 7208 §4.7"), "SPF: without all or redirect, it says nothing about everyone else")
		}
		return
	}
	switch terms[end].Qualifier {
	case '+':
		s.add(fail, report.None("RFC 7208 §5.1"), "SPF: %s lets anyone send as the domain", terms[end].Text)
	case '?':
		s.add(warn, report.None("RFC 7208 §8.2"), "SPF: ?all says nothing about everyone else")
	}
	for _, x := range terms[end+1:] {
		if !x.Modifier {
			s.add(warn, report.Must("RFC 7208 §5.1"), "SPF: %s comes after all, and is ignored", x.Text)
			break
		}
	}
	if redirect {
		s.add(warn, report.Must("RFC 7208 §5.1"), "SPF: redirect is ignored, because there is all")
	}
}

func dmarc(s *set, t string) {
	if !isDMARC(t) {
		s.add(warn, report.None("RFC 9989 §4.10"), "%q is not DMARC, which must begin with v=DMARC1", clip(t))
		return
	}
	tags, err := maildns.ParseTags(t)
	if err != nil {
		s.add(fail, report.None("RFC 9989 §4.7"), "DMARC: %v", err)
	}
	valid := []string{"none", "quarantine", "reject"}
	for _, x := range tags {
		v, bad := strings.ToLower(x.Value), false
		switch x.Name {
		case "v", "psd", "fo", "rua", "ruf":
		case "p":
			if !slices.Contains(valid, v) {
				s.add(fail, report.Must("RFC 9989 §4.10.1"), "DMARC: p=%s is not valid, and counts as none", x.Value)
			}
		case "sp", "np":
			bad = !slices.Contains(valid, v)
		case "adkim", "aspf":
			bad = v != "r" && v != "s"
		case "t":
			bad = v != "y" && v != "n"
		case "pct", "ri", "rf":
			s.add(info, report.None("RFC 9989 §C.5.2"), "DMARC: %s was removed, and is ignored", x.Name)
		default:
			s.add(warn, report.Must("RFC 9989 §4.7"), "DMARC: %s is not a tag, so it is ignored", x.Name)
		}
		if bad {
			s.add(fail, report.None("RFC 9989 §4.7"), "DMARC: %s=%s is not valid", x.Name, x.Value)
		}
	}
	if !slices.ContainsFunc(tags, func(x maildns.Tag) bool { return x.Name == "p" }) {
		s.add(warn, report.Should("RFC 9989 §4.7"), "DMARC: there is no p, and it counts as none")
	}
	for _, name := range []string{"rua", "ruf"} {
		_, problems := maildns.Destinations(maildns.GetTag(tags, name))
		for _, p := range problems {
			s.add(fail, report.None("RFC 9989 §4.7"), "DMARC: %s: %s", name, p)
		}
	}
}

func isDMARC(t string) bool {
	first, _, _ := strings.Cut(t, ";")
	name, value, _ := strings.Cut(first, "=")
	return strings.EqualFold(strings.TrimSpace(name), "v") && strings.TrimSpace(value) == "DMARC1"
}

func dkim(s *set, t string) {
	k, err := maildns.ParseDKIM("", t)
	switch {
	case err != nil:
		s.add(fail, report.Must("RFC 6376 §3.6.1"), "DKIM: %v", err)
	case k.Revoked:
		s.add(info, report.None("RFC 6376 §3.6.1"), "DKIM: the key was revoked, since p is empty")
	case k.Kind == "rsa" && k.Bits < 1024:
		s.add(fail, report.Must("RFC 8301 §3.2"), "DKIM: a key of %d bits, which receivers refuse", k.Bits)
	case k.Kind == "rsa" && k.Bits < 2048:
		s.add(warn, report.Should("RFC 8301 §3.2"), "DKIM: a key of %d bits, and it should have at least 2048", k.Bits)
	}
	if k.Testing {
		s.add(warn, report.Must("RFC 6376 §3.6.1"), "DKIM: t=y marks a test")
	}
}

var stsID = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

func mtaSTS(s *set, t string) {
	ref := report.None("RFC 8461 §3.1")
	tags, err := maildns.ParseTags(t)
	switch {
	case !strings.HasPrefix(t, "v=STSv1"):
		s.add(warn, ref, "%q is not MTA-STS, which must begin with v=STSv1", clip(t))
	case err != nil:
		s.add(fail, ref, "MTA-STS: %v", err)
	case !stsID.MatchString(maildns.GetTag(tags, "id")):
		s.add(fail, ref, "MTA-STS: id must have from 1 to 32 letters and digits, and is %q", maildns.GetTag(tags, "id"))
	}
}

func tlsRPT(s *set, t string) {
	ref := report.None("RFC 8460 §3")
	tags, err := maildns.ParseTags(t)
	switch {
	case !strings.HasPrefix(t, "v=TLSRPTv1"):
		s.add(warn, ref, "%q is not of TLS reports, which must begin with v=TLSRPTv1", clip(t))
		return
	case err != nil:
		s.add(fail, ref, "TLS reports: %v", err)
		return
	case maildns.GetTag(tags, "rua") == "":
		s.add(fail, ref, "TLS reports: there is no rua, so they have nowhere to go")
		return
	}
	for _, x := range strings.Split(maildns.GetTag(tags, "rua"), ",") {
		x = strings.TrimSpace(x)
		u, err := url.Parse(x)
		if err != nil || !(strings.EqualFold(u.Scheme, "https") && u.Host != "" || strings.EqualFold(u.Scheme, "mailto") && strings.Contains(u.Opaque, "@")) {
			s.add(fail, ref, "TLS reports: %q is not a mailto: or https: address", x)
		}
	}
}

func bimi(s *set, t string) {
	ref := report.None("draft-brand-indicators-for-message-identification")
	tags, err := maildns.ParseTags(t)
	switch {
	case !strings.HasPrefix(t, "v=BIMI1"):
		s.add(warn, ref, "%q is not BIMI, which must begin with v=BIMI1", clip(t))
		return
	case err != nil:
		s.add(fail, ref, "BIMI: %v", err)
		return
	}
	for _, name := range []string{"l", "a"} {
		if v := maildns.GetTag(tags, name); v != "" && !strings.HasPrefix(strings.ToLower(v), "https://") && v != "self" {
			s.add(fail, ref, "BIMI: %s=%s is not a URL of https", name, v)
		}
	}
}

func txtSet(s *set) {
	policies := 0
	var texts []string
	for _, d := range s.data {
		t := text(d)
		texts = append(texts, t)
		if isDMARC(t) {
			policies++
		}
	}
	if n := len(maildns.SPFRecords(texts)); n > 1 {
		s.add(fail, report.Must("RFC 7208 §3.2"), "there are %d SPF records, and then none counts", n)
	}
	if policies > 1 && strings.HasPrefix(s.name, "_dmarc.") {
		s.add(fail, report.None("RFC 9989 §4.10"), "there are %d DMARC records, so all are ignored", policies)
	}
}

func caaParts(d []byte) (tag, value string) {
	n := 2 + int(d[1])
	return strings.ToLower(string(d[2:n])), string(d[n:])
}

func caa(s *set, d []byte) {
	tag, value := caaParts(d)
	if d[0]&0x7F != 0 {
		s.add(warn, report.None("RFC 8659 §4.1"), "the flags are %d, and only 0 and 128 have a meaning", d[0])
	}
	switch tag {
	case "issue", "issuewild":
		rule := ParseCAA(tag, value)
		if rule.Malformed {
			s.add(fail, report.Must("RFC 8659 §4.2"), "%s: %s; nobody is authorized by it", tag, rule.Problem)
			return
		}
		if rule.Problem != "" {
			s.add(fail, report.Must("RFC 8657 §3, §4"), "%s %s: %s", tag, rule.Authority, rule.Problem)
		}
		for _, w := range rule.Warnings {
			s.add(warn, report.Must("RFC 8657 §3, §4"), "%s %s: %s", tag, rule.Authority, w)
		}
	case "issuemail", "issuevmc":
		if rule := ParseCAA("issue", value); rule.Malformed {
			s.add(fail, report.None("RFC 9495 §3"), "%s: %s; nobody is authorized by it", tag, rule.Problem)
		}
	case "iodef":
		u, err := url.Parse(value)
		if err != nil || !(strings.EqualFold(u.Scheme, "mailto") && strings.Contains(u.Opaque, "@") || (strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http")) && u.Host != "") {
			s.add(fail, report.None("RFC 8659 §4.4"), "iodef: %q is not a mailto:, https: or http: address", value)
		}
	case "contactemail", "contactphone": // of the rules of the CA/Browser Forum
	default:
		if d[0]&0x80 != 0 {
			s.add(fail, report.Must("RFC 8659 §4.1"), "the tag %q is critical and not known: nobody may issue", tag)
		} else {
			s.add(warn, report.None("RFC 8659 §4.1"), "the tag %q is not known, so it limits nothing", tag)
		}
	}
}

// caaSet looks for a record that takes the effect out of another.
func caaSet(s *set) {
	for _, tag := range []string{"issue", "issuewild"} {
		nobody, somebody := false, false
		for _, d := range s.data {
			if len(d) < 2 || 2+int(d[1]) > len(d) {
				continue
			}
			if t, value := caaParts(d); t == tag {
				rule := ParseCAA(tag, value)
				nobody = nobody || rule.Authority == "" && !rule.Malformed
				somebody = somebody || rule.Authority != ""
			}
		}
		if nobody && somebody {
			s.add(warn, report.None("RFC 8659 §4.2"), "%s \";\" forbids everybody, but another record allows somebody, and that one counts", tag)
		}
	}
}
