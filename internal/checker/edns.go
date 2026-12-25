package checker

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// runEDNS checks EDNS0 (RFC 6891) behaviour: OPT echo, version negotiation,
// tolerance to unknown options and flags, plain queries, NSID and COOKIE
// (RFC 5001, RFC 7873).
func runEDNS(r *report.Report, c *client.Client, cfg Config) {
	name := cfg.Names[0]
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true}
	m, _, lat, err := c.ExchangeUDP(spec)
	plain := -1 // the RCODE with nothing unusual in the query
	if err == nil {
		plain = m.ExtRcode()
	}
	if err != nil {
		add(r, chkEDNS, name, report.StatusWarn,
			"could not evaluate EDNS0: "+client.DescribeErr(err), report.None("RFC 6891"), lat)
		untested(r)
	} else if rejected(plain) {
		level := report.Must("RFC 6891 §6.1.1, §7")
		if _, opt := m.OPT(); !opt && plain == dnsmsg.RcodeFormErr {
			level = report.None("RFC 6891 §7") // what a server without EDNS must answer
		}
		add(r, chkEDNS, name, report.StatusWarn,
			"EDNS0 query rejected with "+dnsmsg.RcodeName(plain), level, lat)
	} else if info, ok := optInfo(m); ok {
		detail := fmt.Sprintf("OPT present: udp-size=%d, version=%d, DO=%v", info.UDPSize, info.Version, info.DO)
		if info.Version != 0 {
			detail += fmt.Sprintf(" (unexpected version %d)", info.Version)
		}
		add(r, chkEDNS, name, report.StatusPass,
			detail, report.Must("RFC 6891 §6.1.1"), lat)
		if info.UDPSize < 512 {
			add(r, chkEDNSSize, name, report.StatusWarn,
				fmt.Sprintf("server advertises %d bytes (< 512)", info.UDPSize), report.None("RFC 6891 §6.2.5"), 0)
		} else {
			add(r, chkEDNSSize, name, report.StatusPass,
				fmt.Sprintf("%d bytes", info.UDPSize), report.None("RFC 6891 §6.2.5"), 0)
		}
	} else {
		add(r, chkEDNS, name, report.StatusWarn,
			"response has no OPT record; server ignores EDNS0", report.Must("RFC 6891 §6.1.1"), lat)
	}

	// Unsupported EDNS version must yield BADVERS (extended RCODE 16).
	v1 := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true, Version: 1}
	m, _, lat, err = c.ExchangeUDP(v1)
	if err != nil {
		add(r, chkBadVers, name, report.StatusWarn,
			client.DescribeErr(err), report.Must("RFC 6891 §6.1.3"), lat)
		silent(r, plain)
	} else {
		rc := m.ExtRcode()
		got := dnsmsg.RcodeName(rc)
		switch rc {
		case dnsmsg.RcodeBadVers:
			add(r, chkBadVers, name, report.StatusPass,
				"EDNS version 1 rejected with BADVERS", report.Must("RFC 6891 §6.1.3"), lat)
		case dnsmsg.RcodeFormErr:
			add(r, chkBadVers, name, report.StatusWarn,
				"EDNS version 1 answered with FORMERR instead of BADVERS", report.Must("RFC 6891 §6.1.3"), lat)
		default:
			add(r, chkBadVers, name, report.StatusWarn,
				fmt.Sprintf("EDNS version 1 answered with %s instead of BADVERS", got),
				report.Must("RFC 6891 §6.1.3"), lat)
		}
	}

	// Unknown options must be ignored (RFC 6891 §6.1.2).
	unknown := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true,
		Options: []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionPrivate, Data: []byte{0xde, 0xad, 0xbe, 0xef}}}}
	m, _, lat, err = c.ExchangeUDP(unknown)
	if err != nil {
		add(r, chkUnknownOption, name, report.StatusWarn,
			client.DescribeErr(err), report.Must("RFC 6891 §6.1.2"), lat)
		silent(r, plain)
	} else {
		rc := m.ExtRcode()
		if rc == dnsmsg.RcodeFormErr || rc == dnsmsg.RcodeNotImp {
			add(r, chkUnknownOption, name, report.StatusFail,
				"unknown option 65001 rejected with "+dnsmsg.RcodeName(rc), report.Must("RFC 6891 §6.1.2"), lat)
		} else {
			status, detail := ignored("option 65001", rc, plain)
			if info, ok := optInfo(m); ok {
				if _, found := info.Option(dnsmsg.EDNSOptionPrivate); found {
					detail += "; option echoed"
				}
			}
			add(r, chkUnknownOption, name, status,
				detail, report.Must("RFC 6891 §6.1.2"), lat)
		}
	}

	checkUnknownFlag(r, c, name, plain)
	checkNoOPT(r, c, name, plain)
	checkNSID(r, c, name)
	checkCookie(r, c, name)
}

// silent marks the last result when the server did not answer the ordinary query
// either, so its silence is not about what was unusual in this one.
func silent(r *report.Report, plain int) {
	if plain < 0 {
		untested(r)
	}
}

// rejected reports whether the RCODE says that the server did not understand the
// query.
func rejected(rcode int) bool {
	return rcode == dnsmsg.RcodeFormErr || rcode == dnsmsg.RcodeNotImp || rcode == dnsmsg.RcodeBadVers
}

// ignored judges the answer to a query with something that the server must
// ignore: only an ordinary answer proves that it does. plain is the RCODE
// without that, or -1 when it is not known.
func ignored(what string, rcode, plain int) (report.Status, string) {
	name := dnsmsg.RcodeName(rcode)
	switch {
	case rcode == dnsmsg.RcodeNoError || rcode == dnsmsg.RcodeNXDomain:
		return report.StatusPass, what + " ignored (rcode=" + name + ")"
	case rcode == plain:
		return report.StatusInfo, what + " not exercised: the server answers " + name + " without it too"
	case plain < 0:
		return report.StatusWarn, "answered " + name + " with " + what
	}
	return report.StatusWarn, "answered " + name + " with " + what + " and " + dnsmsg.RcodeName(plain) + " without it"
}

// unknownFlag is an EDNS flag still reserved in the IANA registry. The ones
// next to DO are not: 0x4000 is CO (RFC 9824) and 0x2000 is DE.
const unknownFlag = 0x0040

// checkUnknownFlag verifies that a flag the server does not know is ignored,
// and not copied to the answer (RFC 6891 §6.1.4).
func checkUnknownFlag(r *report.Report, c *client.Client, name string, plain int) {
	rfc := report.None("RFC 6891 §6.1.4")
	m, _, lat, err := c.ExchangeUDP(client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true, Z: unknownFlag})
	if err != nil {
		add(r, chkUnknownFlag, name, report.StatusWarn, client.DescribeErr(err), rfc, lat)
		silent(r, plain)
		return
	}
	rcode := m.ExtendedRcodeName()
	switch m.ExtRcode() {
	case dnsmsg.RcodeFormErr, dnsmsg.RcodeNotImp, dnsmsg.RcodeBadVers:
		add(r, chkUnknownFlag, name, report.StatusFail,
			fmt.Sprintf("reserved flag 0x%04x rejected with %s", unknownFlag, rcode), rfc, lat)
		return
	}
	info, ok := optInfo(m)
	switch {
	case !ok:
		add(r, chkUnknownFlag, name, report.StatusInfo,
			"no OPT record in the answer; EDNS flags not exercised", rfc, lat)
	case info.Z&unknownFlag != 0:
		add(r, chkUnknownFlag, name, report.StatusWarn,
			fmt.Sprintf("reserved flag 0x%04x copied to the answer; it must be sent as zero", unknownFlag), rfc, lat)
	default:
		status, detail := ignored(fmt.Sprintf("reserved flag 0x%04x", unknownFlag), m.ExtRcode(), plain)
		add(r, chkUnknownFlag, name, status, detail, rfc, lat)
	}
}

// checkNoOPT verifies that clients without EDNS are still served, and get no
// OPT record, which they would not understand (RFC 6891 §7).
func checkNoOPT(r *report.Report, c *client.Client, name string, plain int) {
	rfc := report.Must("RFC 6891 §7")
	m, _, lat, err := c.ExchangeUDP(client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true})
	if err != nil {
		add(r, chkNoOPT, name, report.StatusWarn, client.DescribeErr(err), report.None("RFC 6891 §7"), lat)
		return
	}
	rcode := m.ExtendedRcodeName()
	if _, ok := m.OPT(); ok {
		add(r, chkNoOPT, name, report.StatusFail,
			"OPT record sent to a client that did not use EDNS", rfc, lat)
		return
	}
	switch rc := m.ExtRcode(); {
	case rejected(rc):
		add(r, chkNoOPT, name, report.StatusFail, "query without EDNS rejected with "+rcode, rfc, lat)
	case rc != dnsmsg.RcodeNoError && rc != dnsmsg.RcodeNXDomain && rc == plain:
		add(r, chkNoOPT, name, report.StatusInfo, "no OPT record, but the server answers "+rcode+" with EDNS too; not exercised", rfc, lat)
	case rc != dnsmsg.RcodeNoError && rc != dnsmsg.RcodeNXDomain:
		add(r, chkNoOPT, name, report.StatusWarn, "query without EDNS answered with "+rcode, rfc, lat)
	default:
		add(r, chkNoOPT, name, report.StatusPass, "answered without an OPT record (rcode="+rcode+")", rfc, lat)
	}
}

func checkNSID(r *report.Report, c *client.Client, name string) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true,
		Options: []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionNSID}}}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, chkNSID, name, report.StatusInfo,
			client.DescribeErr(err), report.None("RFC 5001"), lat)
		return
	}
	info, ok := optInfo(m)
	if !ok {
		add(r, chkNSID, name, report.StatusInfo,
			"no OPT record; NSID not available", report.None("RFC 5001"), lat)
		return
	}
	data, found := info.Option(dnsmsg.EDNSOptionNSID)
	if !found {
		add(r, chkNSID, name, report.StatusInfo,
			"server did not return NSID", report.None("RFC 5001"), lat)
		return
	}
	add(r, chkNSID, name, report.StatusPass,
		"NSID="+printableOrHex(data), report.None("RFC 5001"), lat)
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
		add(r, chkCookies, name, report.StatusInfo,
			client.DescribeErr(err), report.None("RFC 7873"), lat)
		return
	}
	info, ok := optInfo(m)
	if !ok {
		add(r, chkCookies, name, report.StatusInfo,
			"no OPT record; cookies not supported", report.None("RFC 7873"), lat)
		return
	}
	data, found := info.Option(dnsmsg.EDNSOptionCookie)
	if !found {
		add(r, chkCookies, name, report.StatusInfo,
			"server did not return a cookie", report.None("RFC 7873"), lat)
		return
	}
	if len(data) < 16 || len(data) > 40 {
		add(r, chkCookies, name, report.StatusWarn,
			fmt.Sprintf("cookie has %d bytes (expected 16-40)", len(data)), report.Must("RFC 7873 §4, §5.3"), lat)
		return
	}
	detail := fmt.Sprintf("server cookie returned (%d bytes)", len(data))
	status := report.StatusPass
	switch rc := m.ExtRcode(); {
	case !bytes.Equal(data[:8], clientCookie[:]):
		// The client must discard such an answer (RFC 7873 section 5.3).
		status = report.StatusWarn
		detail += ", but the client cookie in it is not the one that was sent"
	case rc == dnsmsg.RcodeBadCookie:
		detail += "; response was BADCOOKIE (valid server cookie requested)"
	case rejected(rc):
		status = report.StatusWarn
		detail += ", but the query was rejected with " + m.ExtendedRcodeName()
	}
	add(r, chkCookies, name, status,
		detail, report.Must("RFC 7873 §5.2.3, §5.3"), lat)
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
