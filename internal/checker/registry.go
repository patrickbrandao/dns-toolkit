package checker

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
)

const (
	groupTransports = "Transports"
	groupProtocol   = "Protocol"
	groupEDNS       = "EDNS0"
	groupTypes      = "Record Types"
	groupNegative   = "Negative Responses"
	groupDNSSEC     = "DNSSEC"
	groupSecurity   = "Security"
)

// suite lists the check groups in execution and report order.
var suite = []struct {
	group string
	run   func(*report.Report, *client.Client, Config)
}{
	{groupTransports, runTransports},
	{groupProtocol, runProtocol},
	{groupEDNS, runEDNS},
	{groupTypes, runRecordTypes},
	{groupNegative, runNegative},
	{groupDNSSEC, runDNSSEC},
	{groupSecurity, runSecurity},
}

// check identifies one compliance check. ID is a stable public identifier
// that appears in the JSON report: never rename or reuse one. Title is
// display text and may change freely.
type check struct {
	ID       string
	Group    string
	Title    string
	Required bool // contributes to the default exit code
}

// registry maps every check ID to its definition.
var registry = map[string]check{}

func define(id, group, title string, required bool) check {
	if _, dup := registry[id]; dup {
		panic(fmt.Sprintf("checker: duplicate check ID %q", id))
	}
	ck := check{ID: id, Group: group, Title: title, Required: required}
	registry[id] = ck
	return ck
}

var (
	chkUDP          = define("transport.udp", groupTransports, "UDP query (A)", true)
	chkHeader       = define("transport.header", groupTransports, "Response header (QR/opcode/question/RCODE)", true)
	chkRcode        = define("transport.rcode", groupTransports, "Response code consistency", false)
	chkTCP          = define("transport.tcp", groupTransports, "TCP query (A)", true)
	chkTCPReuse     = define("transport.tcp-reuse", groupTransports, "TCP connection reuse (2 queries, 1 conn)", false)
	chkDoT          = define("transport.dot", groupTransports, "DNS-over-TLS (853)", false)
	chkDoTALPN      = define("transport.dot-alpn", groupTransports, "DoT ALPN \"dot\"", false)
	chkDoTCert      = define("transport.dot-cert", groupTransports, "DoT certificate verification", false)
	chkDoHPost      = define("transport.doh-post", groupTransports, "DoH POST (RFC 8484)", false)
	chkDoHPostValid = define("transport.doh-post-response", groupTransports, "DoH POST response validation", false)
	chkDoHGet       = define("transport.doh-get", groupTransports, "DoH GET (RFC 8484)", false)
	chkDoHGetValid  = define("transport.doh-get-response", groupTransports, "DoH GET response validation", false)
	chkRecursion    = define("transport.recursion", groupTransports, "Recursion behaviour (RD=0 vs RA)", false)

	chkTruncation    = define("protocol.truncation", groupProtocol, "UDP truncation (TC at 512B)", false)
	chkTruncationTCP = define("protocol.truncation-tcp", groupProtocol, "Truncated answer retried over TCP", false)
	chkANY           = define("protocol.any", groupProtocol, "ANY query (RFC 8482)", false)
	chkCaseEcho      = define("protocol.case-echo", groupProtocol, "0x20 case echo", false)

	chkEDNS          = define("edns.support", groupEDNS, "EDNS0 support (OPT record)", false)
	chkEDNSSize      = define("edns.udp-size", groupEDNS, "EDNS0 advertised UDP size", false)
	chkBadVers       = define("edns.badvers", groupEDNS, "EDNS version negotiation (BADVERS)", false)
	chkUnknownOption = define("edns.unknown-option", groupEDNS, "Unknown EDNS option ignored", false)
	chkUnknownFlag   = define("edns.unknown-flag", groupEDNS, "Unknown EDNS flag ignored", false)
	chkNoOPT         = define("edns.no-opt", groupEDNS, "Query without EDNS gets a plain answer", false)
	chkNSID          = define("edns.nsid", groupEDNS, "NSID (server identifier)", false)
	chkCookies       = define("edns.cookies", groupEDNS, "DNS Cookies (RFC 7873)", false)

	chkNXDomain    = define("negative.nxdomain", groupNegative, "NXDOMAIN for nonexistent name", false)
	chkNXDomainSOA = define("negative.nxdomain-soa", groupNegative, "NXDOMAIN carries SOA/NSEC", false)
	chkNoData      = define("negative.nodata", groupNegative, "NODATA response (NAPTR)", false)
	chkCNAME       = define("negative.cname", groupNegative, "CNAME chain handling", false)

	chkDNSKEYQuery = define("dnssec.dnskey-query", groupDNSSEC, "DNSKEY query with DO=1", false)
	chkDOBit       = define("dnssec.do-bit", groupDNSSEC, "DO bit in response OPT", false)
	chkDNSKEY      = define("dnssec.dnskey", groupDNSSEC, "DNSKEY + RRSIG", false)
	chkADFlag      = define("dnssec.ad-flag", groupDNSSEC, "DNSSEC AD flag (validating resolver)", false)

	chkAXFR          = define("security.axfr", groupSecurity, "Zone transfer refused (AXFR/TCP)", false)
	chkVersionBind   = define("security.version-bind", groupSecurity, "version.bind disclosure", false)
	chkOpenResolver  = define("security.open-resolver", groupSecurity, "Open resolver exposure", false)
	chkAmplification = define("security.amplification-response", groupSecurity, "UDP amplification (measured)", false)
)

// typeCheck returns the check for one record type. Types come from the
// command line, so these are derived ("types.aaaa") instead of registered.
func typeCheck(t uint16) check {
	name := dnsmsg.TypeName(t)
	return check{ID: "types." + strings.ToLower(name), Group: groupTypes, Title: name}
}

// add records the outcome of ck with the severity from its definition. ref is the
// section that the result is about, with the level read in its text. A warning or
// failure only has MUST or SHOULD when it goes against that section: optional
// protocols, such as DNS over TLS, that the server does not offer have none.
func add(r *report.Report, ck check, name string, status report.Status, detail string, ref report.Ref, lat time.Duration) {
	r.Add(report.Result{
		ID:        ck.ID,
		Group:     ck.Group,
		Check:     ck.Title,
		Name:      name,
		Status:    status,
		Required:  ck.Required,
		Detail:    detail,
		RFC:       ref.RFC,
		Level:     ref.Level,
		Latency:   lat,
		LatencyMS: report.Millis(lat),
		HasTime:   lat > 0,
	})
}

// untested marks the last result: what the server does was not seen.
func untested(r *report.Report) { r.Results[len(r.Results)-1].Untested = true }

// variant names the kind of problem of the last result, for the profiles.
func variant(r *report.Report, kind string) { r.Results[len(r.Results)-1].Variant = kind }

// IDs lists the registered checks and the one of the type that profiles use.
func IDs() []string {
	ids := []string{typeCheck(dnsmsg.TypeAAAA).ID}
	for id := range registry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// inProfile reports whether the profile has a check of the group.
func inProfile(p *profile.Profile, group string) bool {
	if group == groupTypes {
		return p.Has(typeCheck(dnsmsg.TypeAAAA).ID)
	}
	for id, ck := range registry {
		if ck.Group == group && p.Has(id) {
			return true
		}
	}
	return false
}
