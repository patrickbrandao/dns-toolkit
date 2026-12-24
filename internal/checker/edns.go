package checker

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

const groupEDNS = "EDNS0"

// runEDNS checks EDNS0 (RFC 6891) behaviour: OPT echo, version negotiation,
// unknown-option tolerance, NSID and COOKIE (RFC 5001, RFC 7873).
func runEDNS(r *report.Report, c *client.Client, name string) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, groupEDNS, "EDNS0 support (OPT record)", name, report.StatusWarn, false,
			"could not evaluate EDNS0: "+client.DescribeErr(err), "RFC 6891", lat)
	} else if info, ok := optInfo(m); ok {
		detail := fmt.Sprintf("OPT present: udp-size=%d, version=%d, DO=%v", info.UDPSize, info.Version, info.DO)
		if info.Version != 0 {
			detail += fmt.Sprintf(" (unexpected version %d)", info.Version)
		}
		add(r, groupEDNS, "EDNS0 support (OPT record)", name, report.StatusPass, false,
			detail, "RFC 6891 §6.1.1", lat)
		if info.UDPSize < 512 {
			add(r, groupEDNS, "EDNS0 advertised UDP size", name, report.StatusWarn, false,
				fmt.Sprintf("server advertises %d bytes (< 512)", info.UDPSize), "RFC 6891 §6.2.5", 0)
		} else {
			add(r, groupEDNS, "EDNS0 advertised UDP size", name, report.StatusPass, false,
				fmt.Sprintf("%d bytes", info.UDPSize), "RFC 6891 §6.2.5", 0)
		}
	} else {
		add(r, groupEDNS, "EDNS0 support (OPT record)", name, report.StatusWarn, false,
			"response has no OPT record; server ignores EDNS0", "RFC 6891 §6.1.1", lat)
	}

	// Unsupported EDNS version must yield BADVERS (extended RCODE 16).
	v1 := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true, Version: 1}
	m, _, lat, err = c.ExchangeUDP(v1)
	if err != nil {
		add(r, groupEDNS, "EDNS version negotiation (BADVERS)", name, report.StatusWarn, false,
			client.DescribeErr(err), "RFC 6891 §6.1.3", lat)
	} else {
		rc := m.ExtRcode()
		got := dnsmsg.RcodeName(rc)
		switch rc {
		case dnsmsg.RcodeBadVers:
			add(r, groupEDNS, "EDNS version negotiation (BADVERS)", name, report.StatusPass, false,
				"EDNS version 1 rejected with BADVERS", "RFC 6891 §6.1.3", lat)
		case dnsmsg.RcodeFormErr:
			add(r, groupEDNS, "EDNS version negotiation (BADVERS)", name, report.StatusWarn, false,
				"EDNS version 1 answered with FORMERR instead of BADVERS", "RFC 6891 §6.1.3", lat)
		default:
			add(r, groupEDNS, "EDNS version negotiation (BADVERS)", name, report.StatusWarn, false,
				fmt.Sprintf("EDNS version 1 answered with %s instead of BADVERS", got),
				"RFC 6891 §6.1.3", lat)
		}
	}

	// Unknown options must be ignored (RFC 6891 §6.1.2).
	unknown := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true,
		Options: []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionPrivate, Data: []byte{0xde, 0xad, 0xbe, 0xef}}}}
	m, _, lat, err = c.ExchangeUDP(unknown)
	if err != nil {
		add(r, groupEDNS, "Unknown EDNS option ignored", name, report.StatusWarn, false,
			client.DescribeErr(err), "RFC 6891 §6.1.2", lat)
	} else {
		rc := m.ExtRcode()
		if rc == dnsmsg.RcodeFormErr || rc == dnsmsg.RcodeNotImp {
			add(r, groupEDNS, "Unknown EDNS option ignored", name, report.StatusFail, false,
				"unknown option 65001 rejected with "+dnsmsg.RcodeName(rc), "RFC 6891 §6.1.2", lat)
		} else {
			detail := "option 65001 tolerated (rcode=" + dnsmsg.RcodeName(rc) + ")"
			if info, ok := optInfo(m); ok {
				if _, found := info.Option(dnsmsg.EDNSOptionPrivate); found {
					detail += "; option echoed"
				}
			}
			add(r, groupEDNS, "Unknown EDNS option ignored", name, report.StatusPass, false,
				detail, "RFC 6891 §6.1.2", lat)
		}
	}

	checkNSID(r, c, name)
	checkCookie(r, c, name)
}

func checkNSID(r *report.Report, c *client.Client, name string) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true,
		Options: []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionNSID}}}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, groupEDNS, "NSID (server identifier)", name, report.StatusInfo, false,
			client.DescribeErr(err), "RFC 5001", lat)
		return
	}
	info, ok := optInfo(m)
	if !ok {
		add(r, groupEDNS, "NSID (server identifier)", name, report.StatusInfo, false,
			"no OPT record; NSID not available", "RFC 5001", lat)
		return
	}
	data, found := info.Option(dnsmsg.EDNSOptionNSID)
	if !found {
		add(r, groupEDNS, "NSID (server identifier)", name, report.StatusInfo, false,
			"server did not return NSID", "RFC 5001", lat)
		return
	}
	add(r, groupEDNS, "NSID (server identifier)", name, report.StatusPass, false,
		"NSID="+printableOrHex(data), "RFC 5001", lat)
}

func checkCookie(r *report.Report, c *client.Client, name string) {
	var clientCookie [8]byte
	if _, err := rand.Read(clientCookie[:]); err != nil {
		return
	}
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true,
		Options: []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionCookie, Data: clientCookie[:]}}}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, groupEDNS, "DNS Cookies (RFC 7873)", name, report.StatusInfo, false,
			client.DescribeErr(err), "RFC 7873", lat)
		return
	}
	info, ok := optInfo(m)
	if !ok {
		add(r, groupEDNS, "DNS Cookies (RFC 7873)", name, report.StatusInfo, false,
			"no OPT record; cookies not supported", "RFC 7873", lat)
		return
	}
	data, found := info.Option(dnsmsg.EDNSOptionCookie)
	if !found {
		add(r, groupEDNS, "DNS Cookies (RFC 7873)", name, report.StatusInfo, false,
			"server did not return a cookie", "RFC 7873", lat)
		return
	}
	if len(data) < 16 || len(data) > 40 {
		add(r, groupEDNS, "DNS Cookies (RFC 7873)", name, report.StatusWarn, false,
			fmt.Sprintf("cookie has %d bytes (expected 16-40)", len(data)), "RFC 7873 §4", lat)
		return
	}
	detail := fmt.Sprintf("server cookie returned (%d bytes)", len(data))
	if len(data) >= 8 && !bytesEqual(data[:8], clientCookie[:]) {
		detail += "; client cookie was not echoed"
	}
	if rc := m.ExtRcode(); rc == dnsmsg.RcodeBadCookie {
		detail += "; response was BADCOOKIE (valid server cookie requested)"
	}
	add(r, groupEDNS, "DNS Cookies (RFC 7873)", name, report.StatusPass, false,
		detail, "RFC 7873 §4", lat)
}

func printableOrHex(b []byte) string {
	if len(b) == 0 {
		return "\"\""
	}
	printable := true
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			printable = false
			break
		}
	}
	if printable {
		s := string(b)
		if len(s) > 64 {
			s = s[:61] + "..."
		}
		return fmt.Sprintf("%q", s)
	}
	return "0x" + strings.ToUpper(hex.EncodeToString(b))
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
