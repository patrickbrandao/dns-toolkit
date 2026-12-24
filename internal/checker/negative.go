package checker

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

const groupNegative = "Negative Responses"

// runNegative checks NXDOMAIN and NODATA responses, including the SOA record
// required for negative caching (RFC 2308).
func runNegative(r *report.Report, c *client.Client, names []string) {
	for _, name := range names {
		checkNXDomain(r, c, name)
		checkNoData(r, c, name)
		checkCNAME(r, c, name)
	}
}

func checkNXDomain(r *report.Report, c *client.Client, name string) {
	var b [6]byte
	_, _ = rand.Read(b[:])
	probe := fmt.Sprintf("nx-%s.%s", hex.EncodeToString(b[:]), dnsmsg.Fqdn(name))
	m, _, lat, err := c.ExchangeUDP(client.QuerySpec{Name: probe, Type: dnsmsg.TypeA, RD: true, EDNS: true})
	if err != nil {
		add(r, groupNegative, "NXDOMAIN for nonexistent name", name, report.StatusFail, false,
			client.DescribeErr(err), "RFC 2308 §2", lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNXDomain:
		add(r, groupNegative, "NXDOMAIN for nonexistent name", name, report.StatusPass, false,
			fmt.Sprintf("%s -> NXDOMAIN", probe), "RFC 2308 §2", lat)
		if hasSOA(m.Authorities) || hasNSEC(m.Authorities) {
			add(r, groupNegative, "NXDOMAIN carries SOA/NSEC", name, report.StatusPass, false,
				"authority section allows negative caching", "RFC 2308 §3, RFC 4035 §3.1.3", 0)
		} else {
			add(r, groupNegative, "NXDOMAIN carries SOA/NSEC", name, report.StatusWarn, false,
				"NXDOMAIN without SOA (or NSEC/NSEC3) in authority: negative caching impossible",
				"RFC 2308 §3", 0)
		}
	case dnsmsg.RcodeNoError:
		detail := fmt.Sprintf("%s -> NOERROR with %d answer(s) (wildcard or catch-all)", probe, len(m.Answers))
		add(r, groupNegative, "NXDOMAIN for nonexistent name", name, report.StatusFail, false,
			detail, "RFC 2308 §2", lat)
	default:
		add(r, groupNegative, "NXDOMAIN for nonexistent name", name, report.StatusWarn, false,
			fmt.Sprintf("%s -> %s", probe, m.ExtendedRcodeName()), "RFC 2308 §2", lat)
	}
}

func checkNoData(r *report.Report, c *client.Client, name string) {
	m, _, lat, err := c.ExchangeUDP(client.QuerySpec{Name: name, Type: dnsmsg.TypeNAPTR, RD: true, EDNS: true})
	if err != nil {
		add(r, groupNegative, "NODATA response (NAPTR)", name, report.StatusWarn, false,
			client.DescribeErr(err), "RFC 2308 §2.2", lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		if len(m.Answers) == 0 {
			detail := "NOERROR with empty answer section (NODATA)"
			if hasSOA(m.Authorities) || hasNSEC(m.Authorities) {
				detail += ", SOA/NSEC present"
			}
			add(r, groupNegative, "NODATA response (NAPTR)", name, report.StatusPass, false,
				detail, "RFC 2308 §2.2", lat)
			return
		}
		add(r, groupNegative, "NODATA response (NAPTR)", name, report.StatusInfo, false,
			fmt.Sprintf("NAPTR has %d answer(s); NODATA not exercised", len(m.Answers)),
			"RFC 2308 §2.2", lat)
	case dnsmsg.RcodeNXDomain:
		add(r, groupNegative, "NODATA response (NAPTR)", name, report.StatusInfo, false,
			"NXDOMAIN instead of NODATA (name does not exist)", "RFC 2308 §2.2", lat)
	default:
		add(r, groupNegative, "NODATA response (NAPTR)", name, report.StatusWarn, false,
			"NAPTR query answered with "+m.ExtendedRcodeName(), "RFC 2308 §2.2", lat)
	}
}

// checkCNAME reports how CNAME chains are answered.
func checkCNAME(r *report.Report, c *client.Client, name string) {
	m, _, lat, err := c.ExchangeUDP(client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true})
	if err != nil {
		return
	}
	var cnames []string
	hasAddr := false
	for _, rr := range m.Answers {
		switch rr.Type {
		case dnsmsg.TypeCNAME:
			cnames = append(cnames, m.RRText(rr))
		case dnsmsg.TypeA, dnsmsg.TypeAAAA:
			hasAddr = true
		}
	}
	if len(cnames) == 0 {
		add(r, groupNegative, "CNAME chain handling", name, report.StatusInfo, false,
			"no CNAME in answer (not exercised)", "RFC 1034 §4.3.2", lat)
		return
	}
	detail := "CNAME(s): " + fmt.Sprint(cnames)
	if hasAddr {
		detail += "; address records included"
	} else if m.RA() {
		detail += "; no address records returned"
	}
	status := report.StatusPass
	if !hasAddr && m.RA() && m.ExtRcode() == dnsmsg.RcodeNoError {
		status = report.StatusWarn
	}
	add(r, groupNegative, "CNAME chain handling", name, status, false,
		detail, "RFC 1034 §4.3.2", lat)
}

func hasNSEC(rrs []dnsmsg.RR) bool {
	for _, rr := range rrs {
		switch rr.Type {
		case dnsmsg.TypeNSEC, 50: // 50 = NSEC3
			return true
		}
	}
	return false
}
