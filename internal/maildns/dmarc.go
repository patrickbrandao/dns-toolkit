package maildns

import (
	"fmt"
	"net/url"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/lookup"
)

// Tag is a tag of a record such as "v=DMARC1; p=none".
type Tag struct{ Name, Value string }

// ParseTags reads a list of tags. Names are in lowercase.
func ParseTags(text string) (tags []Tag, err error) {
	seen := map[string]bool{}
	for _, part := range strings.Split(text, ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if !ok || name == "" {
			return tags, fmt.Errorf("%q is not a tag with a value", part)
		}
		if seen[name] {
			return tags, fmt.Errorf("the tag %s appears twice", name)
		}
		seen[name] = true
		tags = append(tags, Tag{name, strings.TrimSpace(value)})
	}
	return tags, nil
}

// GetTag is the value of a tag, empty without it.
func GetTag(tags []Tag, name string) string {
	for _, t := range tags {
		if t.Name == name {
			return t.Value
		}
	}
	return ""
}

// Policy is the DMARC policy that applies to a domain, and where it was found.
type Policy struct {
	Record string   `json:"record"`
	At     string   `json:"found_at"`       // the domain that has it
	Org    string   `json:"organizational"` // the organizational domain
	Apply  string   `json:"applies"`        // the policy for the domain asked: none, quarantine or reject
	Walk   []string `json:"tree_walk"`      // the names that were asked
	Tags   []Tag    `json:"-"`
	Failed error    `json:"-"`
}

// dmarcAt returns the valid record of a domain. RFC 9989 section 4.10: records that
// do not start with v=DMARC1 are discarded, and so are all when there are several.
func dmarcAt(r *lookup.Resolver, domain string) (record string, tags []Tag, many bool, res lookup.Result) {
	texts, res := r.TXT("_dmarc." + domain)
	found := []string{}
	for _, t := range texts {
		first, _, _ := strings.Cut(t, ";")
		name, value, _ := strings.Cut(first, "=")
		if strings.EqualFold(strings.TrimSpace(name), "v") && strings.TrimSpace(value) == "DMARC1" {
			found = append(found, t)
		}
	}
	if len(found) != 1 {
		return "", nil, len(found) > 1, res
	}
	tags, _ = ParseTags(found[0])
	return found[0], tags, false, res
}

// Discover finds the policy of a domain with the tree walk of RFC 9989 section 4.10,
// which replaced the list of public suffixes.
func Discover(r *lookup.Resolver, domain string) Policy {
	domain = lookup.Host(dnsmsg.LowerName(domain))
	p := Policy{Org: domain}
	type found struct {
		domain, record string
		tags           []Tag
	}
	all := []found{}
	labels := dnsmsg.Labels(domain)
	for at := 0; at < len(labels); {
		name := strings.Join(labels[at:], ".")
		record, tags, _, res := dmarcAt(r, name)
		p.Walk = append(p.Walk, "_dmarc."+name)
		if res.Failed() {
			p.Failed = res.Err
		}
		if record != "" {
			all = append(all, found{name, record, tags})
			if psd := GetTag(tags, "psd"); psd == "n" || psd == "y" {
				break
			}
		}
		// Names of eight labels or more jump to seven, so there are at most 8 questions.
		if at++; len(labels)-at > 7 {
			at = len(labels) - 7
		}
	}
	// The organizational domain: that with psd=n, or the one below that with psd=y, or
	// the shortest with a record.
	for i, f := range all {
		p.Org = f.domain
		if psd := GetTag(f.tags, "psd"); psd == "n" {
			break
		} else if psd == "y" && (i > 0 || f.domain != domain) {
			n := len(dnsmsg.Labels(f.domain))
			p.Org = strings.Join(labels[len(labels)-n-1:], ".")
			break
		}
	}
	use := func(f found) {
		p.Record, p.At, p.Tags = f.record, f.domain, f.tags
	}
	for _, f := range all {
		if f.domain == domain || f.domain == p.Org {
			use(f)
			break
		}
	}
	if p.Record == "" && len(all) > 0 { // that of the public suffix
		use(all[len(all)-1])
	}
	if p.Record == "" {
		return p
	}
	p.Apply = strings.ToLower(GetTag(p.Tags, "p"))
	if p.At != domain {
		sub := []string{"sp"}
		if r.Get(domain, dnsmsg.TypeTXT).NX { // np is for names that do not exist
			sub = []string{"np", "sp"}
		}
		for _, tag := range sub {
			if v := strings.ToLower(GetTag(p.Tags, tag)); v != "" {
				p.Apply = v
				break
			}
		}
	}
	if p.Apply != "none" && p.Apply != "quarantine" && p.Apply != "reject" {
		// RFC 9989 section 4.10.1: without a valid policy, but with where to send
		// reports, it is as p=none. Without that, DMARC does not apply at all.
		p.Apply = "none"
	}
	return p
}

// Destinations are the domains of the addresses for reports.
func Destinations(list string) (hosts []string, problems []string) {
	for _, u := range strings.Split(list, ",") {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		p, err := url.Parse(u)
		if err != nil || !strings.EqualFold(p.Scheme, "mailto") {
			problems = append(problems, fmt.Sprintf("%q is not a mailto: address, the only kind that every receiver supports", u))
			continue
		}
		addr, _, _ := strings.Cut(p.Opaque, "!") // the old size limit
		i := strings.LastIndexByte(addr, '@')
		if i < 1 || i == len(addr)-1 {
			problems = append(problems, fmt.Sprintf("%q has no valid address", u))
			continue
		}
		hosts = append(hosts, strings.ToLower(addr[i+1:]))
	}
	return hosts, problems
}
