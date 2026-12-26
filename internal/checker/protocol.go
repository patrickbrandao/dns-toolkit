package checker

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// runProtocol checks behaviours that are RFC-mandatory independent of the
// transport: truncation (TC), ANY handling and DNS 0x20 case echo.
func runProtocol(r *report.Report, c *client.Client, cfg Config) {
	name := cfg.Names[0]
	if cfg.Profile.Has(chkTruncation.ID) {
		checkTruncation(r, c, name)
	}
	if cfg.Profile.Has(chkANY.ID) {
		checkANY(r, c, name, !cfg.noEDNS)
	}
	checkCaseEcho(r, c, name, !cfg.noEDNS)
}

// checkTruncation requests answers likely larger than 512 bytes with a 512
// byte EDNS buffer. The server must set TC instead of exceeding the buffer,
// and must serve the full answer over TCP (RFC 1035 §4.2.1, RFC 2181 §9).
func checkTruncation(r *report.Report, c *client.Client, name string) {
	exercised := false
	for _, t := range []uint16{dnsmsg.TypeTXT, dnsmsg.TypeDNSKEY, dnsmsg.TypeANY} {
		spec := client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true, UDPSize: 512}
		m, raw, lat, err := c.ExchangeUDP(spec)
		if err != nil {
			add(r, chkTruncation, name, report.StatusWarn,
				fmt.Sprintf("%s: %s", dnsmsg.TypeName(t), client.DescribeErr(err)),
				report.None("RFC 1035 §4.2.1"), lat)
			untested(r)
			continue
		}
		if m.TC() {
			exercised = true
			var traw []byte
			tm, tlat, _, terr := client.AskOrdinary(client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true},
				func(q client.QuerySpec) (m *dnsmsg.Message, lat time.Duration, err error) {
					m, traw, lat, err = c.ExchangeTCP(q)
					return m, lat, err
				})
			if terr != nil {
				add(r, chkTruncationTCP, name, report.StatusFail,
					fmt.Sprintf("TC=1 for %s but TCP retry failed: %s", dnsmsg.TypeName(t), client.DescribeErr(terr)),
					report.Must("RFC 1035 §4.2.1, RFC 7766 §5"), tlat)
				return
			}
			if issues := tm.ResponseIssues(name, t); len(issues) > 0 {
				add(r, chkTruncationTCP, name, report.StatusFail,
					fmt.Sprintf("TC=1 for %s but the response over TCP is invalid: %s", dnsmsg.TypeName(t), strings.Join(issues, "; ")),
					report.None("RFC 1035 §4.1.1"), tlat)
				return
			}
			if tm.TC() {
				add(r, chkTruncationTCP, name, report.StatusFail,
					fmt.Sprintf("TC=1 for %s persists over TCP", dnsmsg.TypeName(t)),
					report.Must("RFC 1035 §4.2.1, RFC 7766 §5"), tlat)
				return
			}
			if onlyError(tm, m) {
				add(r, chkTruncationTCP, name, report.StatusWarn,
					fmt.Sprintf("TC=1 for %s but TCP answered %s: the full response was not obtained", dnsmsg.TypeName(t), tm.ExtendedRcodeName()),
					report.None("RFC 1035 §4.1.1"), tlat)
				return
			}
			add(r, chkTruncation, name, report.StatusPass,
				fmt.Sprintf("TC=1 for %s (%dB); TCP delivered %d answer(s) (%dB)",
					dnsmsg.TypeName(t), len(raw), len(tm.Answers), len(traw)),
				report.None("RFC 1035 §4.2.1, RFC 2181 §9"), lat)
			add(r, chkTruncationTCP, name, report.StatusPass,
				"full response obtained over TCP", report.Must("RFC 1035 §4.2.1, RFC 7766 §5"), tlat)
			return
		}
		if len(raw) > 512 {
			add(r, chkTruncation, name, report.StatusFail,
				fmt.Sprintf("%s response is %dB with TC=0: exceeds the advertised 512-byte buffer",
					dnsmsg.TypeName(t), len(raw)), report.None("RFC 1035 §4.2.1"), lat)
			return
		}
	}
	if !exercised {
		add(r, chkTruncation, name, report.StatusInfo,
			"no answer exceeded 512 bytes; TC behaviour not exercised by this name",
			report.None("RFC 1035 §4.2.1"), 0)
	}
}

// checkANY verifies that ANY does not dump the whole zone (RFC 8482).
func checkANY(r *report.Report, c *client.Client, name string, edns bool) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeANY, RD: true, EDNS: edns}
	m, raw, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, chkANY, name, report.StatusWarn,
			client.DescribeErr(err), report.None("RFC 8482"), lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		types := map[uint16]bool{}
		for _, rr := range m.Answers {
			types[rr.Type] = true
		}
		if len(m.Answers) > 10 {
			add(r, chkANY, name, report.StatusWarn,
				fmt.Sprintf("returned %d records (%d types) — amplification risk; RFC 8482 recommends minimal answers",
					len(m.Answers), len(types)), report.May("RFC 8482 §4.1"), lat)
			return
		}
		if len(m.Answers) == 0 && !m.TC() {
			add(r, chkANY, name, report.StatusInfo,
				"ANY answered without records; the size of the answer was not exercised", report.None("RFC 8482 §3"), lat)
			return
		}
		add(r, chkANY, name, report.StatusPass,
			fmt.Sprintf("minimal ANY response: %d answer(s), %dB, rcode=NOERROR", len(m.Answers), len(raw)),
			report.May("RFC 8482 §4.1"), lat)
	case dnsmsg.RcodeNotImp, dnsmsg.RcodeRefused:
		add(r, chkANY, name, report.StatusInfo,
			fmt.Sprintf("ANY answered with %s; a small answer is better, because resolvers can cache it", m.ExtendedRcodeName()),
			report.None("RFC 8482 §3"), lat)
	default:
		add(r, chkANY, name, report.StatusWarn,
			"ANY answered with "+m.ExtendedRcodeName(), report.None("RFC 8482"), lat)
	}
}

// checkCaseEcho sends a mixed-case QNAME (DNS 0x20) and reports whether the
// server echoes the exact case. Case preservation is a security feature, not
// a hard requirement, so the result is informational.
func checkCaseEcho(r *report.Report, c *client.Client, name string, edns bool) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: edns, CaseMix: true}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, chkCaseEcho, name, report.StatusInfo,
			client.DescribeErr(err), report.None("draft-vixie-dnsext-dns0x20"), lat)
		return
	}
	expected := dnsmsg.ToggleCase(name)
	if q, ok := m.FirstQuestion(); ok && sameBytes(q.Name, expected) {
		add(r, chkCaseEcho, name, report.StatusInfo,
			"server preserves the exact QNAME case (0x20 compatible)",
			report.None("draft-vixie-dnsext-dns0x20"), lat)
	} else {
		add(r, chkCaseEcho, name, report.StatusInfo,
			"server normalises QNAME case (legal, 0x20 not supported)",
			report.None("RFC 1035 §2.3.3"), lat)
		variant(r, "changed")
	}
}

// sameBytes reports whether two names are equal, letter case included.
func sameBytes(a, b string) bool {
	x, err := dnsmsg.PackName(a)
	if err != nil {
		return false
	}
	y, err := dnsmsg.PackName(b)
	return err == nil && bytes.Equal(x, y)
}
