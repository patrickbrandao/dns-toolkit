package checker

import (
	"fmt"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

const groupSecurity = "Security"

// runSecurity covers behaviours with a security impact rather than a pure
// interoperability requirement: zone-transfer exposure and version disclosure.
func runSecurity(r *report.Report, c *client.Client, name string) {
	checkAXFR(r, c, name)
	checkVersionBind(r, c)
}

// checkAXFR verifies that the server refuses zone transfers for the target
// name. A public resolver or authoritative server should not allow anonymous
// AXFR (RFC 5936 defines the transfer; access control is deployment policy).
func checkAXFR(r *report.Report, c *client.Client, name string) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeAXFR, RD: false}
	m, raw, lat, err := c.ExchangeTCP(spec)
	if err != nil {
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, report.StatusWarn, false,
			client.DescribeErr(err), "RFC 5936", lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		if len(m.Answers) > 0 {
			add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, report.StatusFail, false,
				fmt.Sprintf("AXFR accepted: %d record(s) returned in first message (%dB) — zone data exposed",
					len(m.Answers), len(raw)), "RFC 5936", lat)
			return
		}
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, report.StatusWarn, false,
			"AXFR answered NOERROR without records", "RFC 5936", lat)
	case dnsmsg.RcodeRefused, dnsmsg.RcodeNotAuth, dnsmsg.RcodeNotImp, dnsmsg.RcodeFormErr:
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, report.StatusPass, false,
			"zone transfer refused with "+m.ExtendedRcodeName(), "RFC 5936", lat)
	default:
		add(r, groupSecurity, "Zone transfer refused (AXFR/TCP)", name, report.StatusWarn, false,
			"AXFR answered with "+m.ExtendedRcodeName(), "RFC 5936", lat)
	}
}

// checkVersionBind looks for the conventional CHAOS TXT version.bind record.
// Disclosing the software version is legal but leaks information.
func checkVersionBind(r *report.Report, c *client.Client) {
	const classCH = 3
	spec := client.QuerySpec{Name: "version.bind", Type: dnsmsg.TypeTXT, Class: classCH, RD: false}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, groupSecurity, "version.bind disclosure", "", report.StatusInfo, false,
			client.DescribeErr(err), "RFC 1035 §3.2.3", lat)
		return
	}
	if m.ExtRcode() == dnsmsg.RcodeNoError && len(m.Answers) > 0 {
		add(r, groupSecurity, "version.bind disclosure", "", report.StatusInfo, false,
			"server discloses version: "+answerSummary(m, 2), "RFC 1035 §3.2.3", lat)
		return
	}
	add(r, groupSecurity, "version.bind disclosure", "", report.StatusInfo, false,
		"no version.bind TXT disclosed ("+m.ExtendedRcodeName()+")", "RFC 1035 §3.2.3", lat)
}
