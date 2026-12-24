package checker

import (
	"fmt"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

const groupProtocol = "Protocol"

// runProtocol checks behaviours that are RFC-mandatory independent of the
// transport: truncation (TC), ANY handling and DNS 0x20 case echo.
func runProtocol(r *report.Report, c *client.Client, name string) {
	checkTruncation(r, c, name)
	checkANY(r, c, name)
	checkCaseEcho(r, c, name)
}

// checkTruncation requests answers likely larger than 512 bytes with a 512
// byte EDNS buffer. The server must set TC instead of silently truncating,
// and must serve the full answer over TCP (RFC 1035 §4.2.1, RFC 2181 §9).
func checkTruncation(r *report.Report, c *client.Client, name string) {
	exercised := false
	for _, t := range []uint16{dnsmsg.TypeTXT, dnsmsg.TypeDNSKEY, dnsmsg.TypeANY} {
		spec := client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true, UDPSize: 512}
		m, raw, lat, err := c.ExchangeUDP(spec)
		if err != nil {
			add(r, groupProtocol, "UDP truncation (TC at 512B)", name, report.StatusWarn, false,
				fmt.Sprintf("%s: %s", dnsmsg.TypeName(t), client.DescribeErr(err)),
				"RFC 1035 §4.2.1", lat)
			continue
		}
		if m.TC() {
			exercised = true
			tm, traw, tlat, terr := c.ExchangeTCP(client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true})
			if terr != nil {
				add(r, groupProtocol, "Truncated answer retried over TCP", name, report.StatusFail, false,
					fmt.Sprintf("TC=1 for %s but TCP retry failed: %s", dnsmsg.TypeName(t), client.DescribeErr(terr)),
					"RFC 1035 §4.2.1", tlat)
				return
			}
			if tm.TC() {
				add(r, groupProtocol, "Truncated answer retried over TCP", name, report.StatusFail, false,
					fmt.Sprintf("TC=1 for %s persists over TCP", dnsmsg.TypeName(t)),
					"RFC 7766 §6", tlat)
				return
			}
			add(r, groupProtocol, "UDP truncation (TC at 512B)", name, report.StatusPass, false,
				fmt.Sprintf("TC=1 for %s (%dB); TCP delivered %d answer(s) (%dB)",
					dnsmsg.TypeName(t), len(raw), len(tm.Answers), len(traw)),
				"RFC 1035 §4.2.1, RFC 7766", lat)
			add(r, groupProtocol, "Truncated answer retried over TCP", name, report.StatusPass, false,
				"full response obtained over TCP", "RFC 1035 §4.2.1", tlat)
			return
		}
		if len(raw) > 512 {
			add(r, groupProtocol, "UDP truncation (TC at 512B)", name, report.StatusFail, true,
				fmt.Sprintf("%s response is %dB with EDNS buffer 512 and TC=0: silent truncation",
					dnsmsg.TypeName(t), len(raw)), "RFC 1035 §4.2.1", lat)
			return
		}
	}
	if !exercised {
		add(r, groupProtocol, "UDP truncation (TC at 512B)", name, report.StatusInfo, false,
			"no answer exceeded 512 bytes; TC behaviour not exercised by this name",
			"RFC 1035 §4.2.1", 0)
	}
}

// checkANY verifies that ANY does not dump the whole zone (RFC 8482).
func checkANY(r *report.Report, c *client.Client, name string) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeANY, RD: true, EDNS: true}
	m, raw, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, groupProtocol, "ANY query (RFC 8482)", name, report.StatusWarn, false,
			client.DescribeErr(err), "RFC 8482", lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		types := map[uint16]bool{}
		for _, rr := range m.Answers {
			types[rr.Type] = true
		}
		if len(m.Answers) > 10 {
			add(r, groupProtocol, "ANY query (RFC 8482)", name, report.StatusWarn, false,
				fmt.Sprintf("returned %d records (%d types) — amplification risk; RFC 8482 recommends minimal answers",
					len(m.Answers), len(types)), "RFC 8482 §4.1", lat)
			return
		}
		add(r, groupProtocol, "ANY query (RFC 8482)", name, report.StatusPass, false,
			fmt.Sprintf("minimal ANY response: %d answer(s), %dB, rcode=NOERROR", len(m.Answers), len(raw)),
			"RFC 8482", lat)
	case dnsmsg.RcodeNotImp, dnsmsg.RcodeRefused:
		add(r, groupProtocol, "ANY query (RFC 8482)", name, report.StatusInfo, false,
			fmt.Sprintf("ANY answered with %s (allowed for authoritative servers, RFC 8482 §4.3)", m.ExtendedRcodeName()),
			"RFC 8482 §4.3", lat)
	default:
		add(r, groupProtocol, "ANY query (RFC 8482)", name, report.StatusWarn, false,
			"ANY answered with "+m.ExtendedRcodeName(), "RFC 8482", lat)
	}
}

// checkCaseEcho sends a mixed-case QNAME (DNS 0x20) and reports whether the
// server echoes the exact case. Case preservation is a security feature, not
// a hard requirement, so the result is informational.
func checkCaseEcho(r *report.Report, c *client.Client, name string) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true, CaseMix: true}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, groupProtocol, "0x20 case echo", name, report.StatusInfo, false,
			client.DescribeErr(err), "draft-vixie-dnsext-dns0x20", lat)
		return
	}
	expected := dnsmsg.ToggleCase(name)
	if q, ok := m.FirstQuestion(); ok && q.Name == expected {
		add(r, groupProtocol, "0x20 case echo", name, report.StatusInfo, false,
			"server preserves the exact QNAME case (0x20 compatible)",
			"draft-vixie-dnsext-dns0x20", lat)
	} else {
		add(r, groupProtocol, "0x20 case echo", name, report.StatusInfo, false,
			"server normalises QNAME case (legal, 0x20 not supported)",
			"RFC 1035 §2.3.3", lat)
	}
}
