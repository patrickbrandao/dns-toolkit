package checker

import (
	"fmt"

	"dnscompliance/internal/dnsmsg"
)

const groupProtocol = "Protocol"

// runProtocol checks behaviours that are RFC-mandatory independent of the
// transport: truncation (TC), ANY handling and DNS 0x20 case echo.
func runProtocol(r *Report, c *Client, name string) {
	checkTruncation(r, c, name)
	checkANY(r, c, name)
	checkCaseEcho(r, c, name)
}

// checkTruncation requests answers likely larger than 512 bytes with a 512
// byte EDNS buffer. The server must set TC instead of silently truncating,
// and must serve the full answer over TCP (RFC 1035 §4.2.1, RFC 2181 §9).
func checkTruncation(r *Report, c *Client, name string) {
	exercised := false
	for _, t := range []uint16{dnsmsg.TypeTXT, dnsmsg.TypeDNSKEY, dnsmsg.TypeANY} {
		spec := querySpec{name: name, qtype: t, rd: true, edns: true, udpSize: 512}
		m, raw, lat, err := c.exchangeUDP(spec)
		if err != nil {
			add(r, groupProtocol, "UDP truncation (TC at 512B)", name, StatusWarn, false,
				fmt.Sprintf("%s: %s", dnsmsg.TypeName(t), describeErr(err)),
				"RFC 1035 §4.2.1", lat)
			continue
		}
		if m.TC() {
			exercised = true
			tm, traw, tlat, terr := c.exchangeTCP(querySpec{name: name, qtype: t, rd: true, edns: true})
			if terr != nil {
				add(r, groupProtocol, "Truncated answer retried over TCP", name, StatusFail, false,
					fmt.Sprintf("TC=1 for %s but TCP retry failed: %s", dnsmsg.TypeName(t), describeErr(terr)),
					"RFC 1035 §4.2.1", tlat)
				return
			}
			if tm.TC() {
				add(r, groupProtocol, "Truncated answer retried over TCP", name, StatusFail, false,
					fmt.Sprintf("TC=1 for %s persists over TCP", dnsmsg.TypeName(t)),
					"RFC 7766 §6", tlat)
				return
			}
			add(r, groupProtocol, "UDP truncation (TC at 512B)", name, StatusPass, false,
				fmt.Sprintf("TC=1 for %s (%dB); TCP delivered %d answer(s) (%dB)",
					dnsmsg.TypeName(t), len(raw), len(tm.Answers), len(traw)),
				"RFC 1035 §4.2.1, RFC 7766", lat)
			add(r, groupProtocol, "Truncated answer retried over TCP", name, StatusPass, false,
				"full response obtained over TCP", "RFC 1035 §4.2.1", tlat)
			return
		}
		if len(raw) > 512 {
			add(r, groupProtocol, "UDP truncation (TC at 512B)", name, StatusFail, true,
				fmt.Sprintf("%s response is %dB with EDNS buffer 512 and TC=0: silent truncation",
					dnsmsg.TypeName(t), len(raw)), "RFC 1035 §4.2.1", lat)
			return
		}
	}
	if !exercised {
		add(r, groupProtocol, "UDP truncation (TC at 512B)", name, StatusInfo, false,
			"no answer exceeded 512 bytes; TC behaviour not exercised by this name",
			"RFC 1035 §4.2.1", 0)
	}
}

// checkANY verifies that ANY does not dump the whole zone (RFC 8482).
func checkANY(r *Report, c *Client, name string) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeANY, rd: true, edns: true}
	m, raw, lat, err := c.exchangeUDP(spec)
	if err != nil {
		add(r, groupProtocol, "ANY query (RFC 8482)", name, StatusWarn, false,
			describeErr(err), "RFC 8482", lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		types := map[uint16]bool{}
		for _, rr := range m.Answers {
			types[rr.Type] = true
		}
		if len(m.Answers) > 10 {
			add(r, groupProtocol, "ANY query (RFC 8482)", name, StatusWarn, false,
				fmt.Sprintf("returned %d records (%d types) — amplification risk; RFC 8482 recommends minimal answers",
					len(m.Answers), len(types)), "RFC 8482 §4.1", lat)
			return
		}
		add(r, groupProtocol, "ANY query (RFC 8482)", name, StatusPass, false,
			fmt.Sprintf("minimal ANY response: %d answer(s), %dB, rcode=NOERROR", len(m.Answers), len(raw)),
			"RFC 8482", lat)
	case dnsmsg.RcodeNotImp, dnsmsg.RcodeRefused:
		add(r, groupProtocol, "ANY query (RFC 8482)", name, StatusInfo, false,
			fmt.Sprintf("ANY answered with %s (allowed for authoritative servers, RFC 8482 §4.3)", m.ExtendedRcodeName()),
			"RFC 8482 §4.3", lat)
	default:
		add(r, groupProtocol, "ANY query (RFC 8482)", name, StatusWarn, false,
			"ANY answered with "+m.ExtendedRcodeName(), "RFC 8482", lat)
	}
}

// checkCaseEcho sends a mixed-case QNAME (DNS 0x20) and reports whether the
// server echoes the exact case. Case preservation is a security feature, not
// a hard requirement, so the result is informational.
func checkCaseEcho(r *Report, c *Client, name string) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeA, rd: true, edns: true, caseMix: true}
	m, _, lat, err := c.exchangeUDP(spec)
	if err != nil {
		add(r, groupProtocol, "0x20 case echo", name, StatusInfo, false,
			describeErr(err), "draft-vixie-dnsext-dns0x20", lat)
		return
	}
	expected := dnsmsg.ToggleCase(name)
	if q, ok := m.FirstQuestion(); ok && q.Name == expected {
		add(r, groupProtocol, "0x20 case echo", name, StatusInfo, false,
			"server preserves the exact QNAME case (0x20 compatible)",
			"draft-vixie-dnsext-dns0x20", lat)
	} else {
		add(r, groupProtocol, "0x20 case echo", name, StatusInfo, false,
			"server normalises QNAME case (legal, 0x20 not supported)",
			"RFC 1035 §2.3.3", lat)
	}
}
