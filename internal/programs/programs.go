// Package programs lists the programs of the toolkit by name, for dns-mcp, which
// carries all of them in one binary. Each program is also a command of its own in
// cmd/, which imports only its package here.
package programs

import (
	"sort"

	"dnstoolkit/internal/programs/dnsampscan"
	"dnstoolkit/internal/programs/dnsbench"
	"dnstoolkit/internal/programs/dnscapture"
	"dnstoolkit/internal/programs/dnscompare"
	"dnstoolkit/internal/programs/dnscompliance"
	"dnstoolkit/internal/programs/dnsdelegation"
	"dnstoolkit/internal/programs/dnskeys"
	"dnstoolkit/internal/programs/dnsmdns"
	"dnstoolkit/internal/programs/dnsmock"
	"dnstoolkit/internal/programs/dnsmonitor"
	"dnstoolkit/internal/programs/dnspropagation"
	"dnstoolkit/internal/programs/dnsquery"
	"dnstoolkit/internal/programs/dnsresolverburn"
	"dnstoolkit/internal/programs/dnstrace"
	"dnstoolkit/internal/programs/dnsupdate"
	"dnstoolkit/internal/programs/dnsvalidate"
	"dnstoolkit/internal/programs/dnszonecheck"
)

var all = map[string]func([]string) int{
	"dns-amp-scan":      dnsampscan.Main,
	"dns-bench":         dnsbench.Main,
	"dns-capture":       dnscapture.Main,
	"dns-compare":       dnscompare.Main,
	"dns-compliance":    dnscompliance.Main,
	"dns-delegation":    dnsdelegation.Main,
	"dns-keys":          dnskeys.Main,
	"dns-mdns":          dnsmdns.Main,
	"dns-mock":          dnsmock.Main,
	"dns-monitor":       dnsmonitor.Main,
	"dns-propagation":   dnspropagation.Main,
	"dns-query":         dnsquery.Main,
	"dns-resolver-burn": dnsresolverburn.Main,
	"dns-trace":         dnstrace.Main,
	"dns-update":        dnsupdate.Main,
	"dns-validate":      dnsvalidate.Main,
	"dns-zonecheck":     dnszonecheck.Main,
}

// Names lists the programs in alphabetical order.
func Names() []string {
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Run runs a program in this process, on the standard streams, and returns its
// exit code. ok is false when there is no program with the name.
func Run(name string, args []string) (code int, ok bool) {
	main, ok := all[name]
	if !ok {
		return 2, false
	}
	return main(args), true
}
