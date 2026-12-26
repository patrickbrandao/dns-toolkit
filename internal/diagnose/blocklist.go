package diagnose

import (
	"net/netip"
	"slices"
	"strings"

	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"

	"dnstoolkit/internal/dnsmsg"
)

// blocklist is a list of bad addresses or domains that is asked over the DNS.
type blocklist struct {
	zone, name string
	test       string // an entry that is always there
	domains    bool
}

// blocklists are those that are still working and that many use. Private lists of
// large providers cannot be asked.
var blocklists = []blocklist{
	{"zen.spamhaus.org", "Spamhaus ZEN", "2.0.0.127", false},
	{"bl.spamcop.net", "SpamCop", "2.0.0.127", false},
	{"b.barracudacentral.org", "Barracuda", "2.0.0.127", false},
	{"psbl.surriel.com", "PSBL", "2.0.0.127", false},
	{"bl.mailspike.net", "Mailspike", "2.0.0.127", false},
	{"dnsbl-1.uceprotect.net", "UCEPROTECT 1", "2.0.0.127", false},
	{"dnsbl.dronebl.org", "DroneBL", "2.0.0.127", false},
	{"all.s5h.net", "S5H", "2.0.0.127", false},
	{"dbl.spamhaus.org", "Spamhaus DBL", "dbltest.com", true},
	{"multi.surbl.org", "SURBL", "surbl-org-permanent-test-point.com", true},
	{"multi.uribl.com", "URIBL", "test.uribl.com", true},
}

// Listing is what a list says about one thing.
type Listing struct {
	List   string   `json:"list"`
	Zone   string   `json:"zone"`
	State  string   `json:"state"` // listed, clean, refused, broken or failed
	Codes  []string `json:"codes,omitempty"`
	Reason []string `json:"reason,omitempty"`
}

// Blocked asks the lists about an address or a domain (RFC 5782). A list that does
// not answer for its own test entry is not believed when it says that all is well.
func Blocked(r *lookup.Resolver, what string) (*report.Report, []Listing) {
	b := begin("blocklists", "Blocklists", what)
	name, domain := lookup.Host(dnsmsg.LowerName(what)), true
	if a, err := netip.ParseAddr(what); err == nil {
		domain = false
		name = lookup.Host(query.ReverseName(a.Unmap()))
		name = strings.TrimSuffix(strings.TrimSuffix(name, ".in-addr.arpa"), ".ip6.arpa")
	}
	lists := []blocklist{}
	for _, l := range blocklists {
		if l.domains == domain {
			lists = append(lists, l)
		}
	}
	out := make([]Listing, len(lists))
	pool.Run(len(lists), 8, func(i int) {
		l := lists[i]
		o := &out[i]
		o.List, o.Zone = l.name, l.zone
		test := r.Get(l.test+"."+l.zone, dnsmsg.TypeA)
		got := r.Get(name+"."+l.zone, dnsmsg.TypeA)
		o.Codes = got.Texts()
		switch {
		case refused(test.Texts()) || refused(o.Codes):
			o.State, o.Codes = "refused", append(o.Codes, test.Texts()...)
			slices.Sort(o.Codes)
			o.Codes = slices.Compact(o.Codes)
		case got.Failed():
			o.State = "failed"
		case len(o.Codes) > 0 && !loopback(o.Codes):
			o.State = "broken" // a dead list whose domain answers for every name
		case len(o.Codes) > 0:
			o.State = "listed"
			o.Reason, _ = r.TXT(name + "." + l.zone)
		case len(test.Records) == 0:
			o.State = "failed"
		default:
			o.State = "clean"
		}
	})
	ref := report.None("RFC 5782 §2")
	bad, deaf := []string{}, []string{}
	for _, o := range out {
		switch o.State {
		case "listed":
			bad = append(bad, o.List)
		case "refused", "broken", "failed":
			deaf = append(deaf, o.List)
		}
	}
	const title = "Not in the public blocklists"
	switch {
	case len(bad) > 0:
		b.add("blocklist.listed", title, what, fail, true, ref, "it is in %s; the reason has the page where to ask for removal. First stop what caused it", strings.Join(bad, ", "))
	case len(deaf) == len(out):
		b.add("blocklist.listed", title, what, skip, false, ref, "no list could be asked")
	default:
		b.add("blocklist.listed", title, what, pass, true, ref, "%d lists have nothing", len(out)-len(deaf))
	}
	if len(deaf) > 0 {
		b.add("blocklist.usable", "The lists answer this resolver", what, info, false, ref, "%s did not say anything of use. Lists refuse questions that come through public resolvers: use a resolver of your own", strings.Join(deaf, ", "))
	}
	return b.end(), out
}

// refused tells the codes with which a list says that it will not answer who asks.
func refused(codes []string) bool {
	for _, c := range codes {
		if strings.HasPrefix(c, "127.255.255.") || c == "127.0.0.1" {
			return true
		}
	}
	return false
}

func loopback(codes []string) bool {
	for _, c := range codes {
		if !strings.HasPrefix(c, "127.") {
			return false
		}
	}
	return true
}
