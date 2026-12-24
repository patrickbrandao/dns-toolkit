package checker

import "dnscompliance/internal/report"

// capabilityDefs is the feature matrix shown at the end of the report.
var capabilityDefs = []report.CapabilityDef{
	{Name: "UDP", CheckID: chkUDP.ID},
	{Name: "TCP", CheckID: chkTCP.ID},
	{Name: "TCP reuse", CheckID: chkTCPReuse.ID},
	{Name: "DNS-over-TLS", CheckID: chkDoT.ID},
	{Name: "DoH POST", CheckID: chkDoHPost.ID},
	{Name: "DoH GET", CheckID: chkDoHGet.ID},
	{Name: "EDNS0", CheckID: chkEDNS.ID},
	{Name: "EDNS BADVERS", CheckID: chkBadVers.ID},
	{Name: "NSID", CheckID: chkNSID.ID},
	{Name: "DNS Cookies", CheckID: chkCookies.ID},
	{Name: "DNSSEC signed", CheckID: chkDNSKEY.ID},
	{Name: "TC + TCP fallback", CheckID: chkTruncation.ID},
	{Name: "AXFR blocked", CheckID: chkAXFR.ID},
}
