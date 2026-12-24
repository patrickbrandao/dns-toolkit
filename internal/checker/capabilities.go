package checker

import "dnscompliance/internal/report"

// capabilityDefs is the feature matrix shown at the end of the report.
var capabilityDefs = []report.CapabilityDef{
	{Name: "UDP", Group: groupTransports, Check: "UDP query (A)"},
	{Name: "TCP", Group: groupTransports, Check: "TCP query (A)"},
	{Name: "TCP reuse", Group: groupTransports, Check: "TCP connection reuse (2 queries, 1 conn)"},
	{Name: "DNS-over-TLS", Group: groupTransports, Check: "DNS-over-TLS (853)"},
	{Name: "DoH POST", Group: groupTransports, Check: "DoH POST (RFC 8484)"},
	{Name: "DoH GET", Group: groupTransports, Check: "DoH GET (RFC 8484)"},
	{Name: "EDNS0", Group: groupEDNS, Check: "EDNS0 support (OPT record)"},
	{Name: "EDNS BADVERS", Group: groupEDNS, Check: "EDNS version negotiation (BADVERS)"},
	{Name: "NSID", Group: groupEDNS, Check: "NSID (server identifier)"},
	{Name: "DNS Cookies", Group: groupEDNS, Check: "DNS Cookies (RFC 7873)"},
	{Name: "DNSSEC signed", Group: groupDNSSEC, Check: "DNSKEY + RRSIG"},
	{Name: "TC + TCP fallback", Group: groupProtocol, Check: "UDP truncation (TC at 512B)"},
	{Name: "AXFR blocked", Group: groupSecurity, Check: "Zone transfer refused (AXFR/TCP)"},
}
