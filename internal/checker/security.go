package checker

import (
	"fmt"

	"dnscompliance/internal/dnsmsg"
)

const groupSecurity = "Security"

// runSecurity covers behaviours with a security impact rather than a pure
// interoperability requirement: zone-transfer exposure and version disclosure.
func runSecurity(r *Report, c *Client, name string) {
	checkAXFR(r, c, name)
	checkVersionBind(r, c)
}

// checkAXFR verifies that the server refuses zone transfers for the target
// name. A public resolver or authoritative server should not allow anonymous
// AXFR (RFC 5936 defines the transfer; access control is deployment policy).
func checkAXFR(r *Report, c *Client, name string) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeAXFR, rd: false}
	m, raw, lat, err := c.exchangeTCP(spec)
	if err != nil {
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, StatusWarn, false,
			describeErr(err), "RFC 5936", lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		if len(m.Answers) > 0 {
			add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, StatusFail, false,
				fmt.Sprintf("AXFR accepted: %d record(s) returned in first message (%dB) — zone data exposed",
					len(m.Answers), len(raw)), "RFC 5936", lat)
			return
		}
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, StatusWarn, false,
			"AXFR answered NOERROR without records", "RFC 5936", lat)
	case dnsmsg.RcodeRefused, dnsmsg.RcodeNotAuth, dnsmsg.RcodeNotImp, dnsmsg.RcodeFormErr:
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, StatusPass, false,
			"zone transfer refused with "+m.ExtendedRcodeName(), "RFC 5936", lat)
	default:
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, StatusWarn, false,
			"AXFR answered with "+m.ExtendedRcodeName(), "RFC 5936", lat)
	}
}

// checkVersionBind looks for the conventional CHAOS TXT version.bind record.
// Disclosing the software version is legal but leaks information.
func checkVersionBind(r *Report, c *Client) {
	const classCH = 3
	spec := querySpec{name: "version.bind", qtype: dnsmsg.TypeTXT, qclass: classCH, rd: false}
	m, _, lat, err := c.exchangeUDP(spec)
	if err != nil {
		add(r, groupSecurity, "version.bind disclosure", "", StatusInfo, false,
			describeErr(err), "RFC 1035 §3.2.3", lat)
		return
	}
	if m.ExtRcode() == dnsmsg.RcodeNoError && len(m.Answers) > 0 {
		add(r, groupSecurity, "version.bind disclosure", "", StatusInfo, false,
			"server discloses version: "+answerSummary(m, 2), "RFC 1035 §3.2.3", lat)
		return
	}
	add(r, groupSecurity, "version.bind disclosure", "", StatusInfo, false,
		"no version.bind TXT disclosed ("+m.ExtendedRcodeName()+")", "RFC 1035 §3.2.3", lat)
}
