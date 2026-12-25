package checker

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// runNegative checks NXDOMAIN and NODATA responses, including the SOA record
// required for negative caching (RFC 2308).
func runNegative(r *report.Report, c *client.Client, cfg Config) {
	for _, name := range cfg.Names {
		checkNXDomain(r, c, name, !cfg.noEDNS)
		checkNoData(r, c, name, !cfg.noEDNS)
		checkCNAME(r, c, name, !cfg.noEDNS)
	}
}

func checkNXDomain(r *report.Report, c *client.Client, name string, edns bool) {
	var b [6]byte
	_, _ = rand.Read(b[:])
	probe := "nx-" + hex.EncodeToString(b[:])
	if parent := dnsmsg.Fqdn(name); parent != "." {
		probe += "." + parent
	}
	m, lat, err := whole(c, client.QuerySpec{Name: probe, Type: dnsmsg.TypeA, RD: true, EDNS: edns})
	if err != nil {
		add(r, chkNXDomain, name, report.StatusFail,
			client.DescribeErr(err), report.None("RFC 2308 §2"), lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNXDomain:
		add(r, chkNXDomain, name, report.StatusPass,
			fmt.Sprintf("%s -> NXDOMAIN", probe), report.None("RFC 2308 §2"), lat)
		if hasSOA(m.Authorities) || hasNSEC(m.Authorities) {
			add(r, chkNXDomainSOA, name, report.StatusPass,
				"authority section allows negative caching", report.Must("RFC 2308 §3, RFC 4035 §3.1.3"), 0)
		} else if m.TC() {
			add(r, chkNXDomainSOA, name, report.StatusInfo,
				"truncated answer, and none over TCP: the authority section was not seen", report.Must("RFC 2308 §3"), 0)
		} else {
			add(r, chkNXDomainSOA, name, report.StatusWarn,
				"NXDOMAIN without SOA (or NSEC/NSEC3) in authority: negative caching impossible",
				report.Must("RFC 2308 §3"), 0)
		}
	case dnsmsg.RcodeNoError:
		// Correct when the zone has a wildcard or name is delegated, which
		// cannot be told apart from a server that invents answers.
		detail := fmt.Sprintf("%s -> NOERROR with %d answer(s) (wildcard, catch-all or delegation); NXDOMAIN not exercised",
			probe, len(m.Answers))
		add(r, chkNXDomain, name, report.StatusInfo,
			detail, report.None("RFC 2308 §2, RFC 4592"), lat)
	default:
		add(r, chkNXDomain, name, report.StatusWarn,
			fmt.Sprintf("%s -> %s", probe, m.ExtendedRcodeName()), report.None("RFC 2308 §2"), lat)
	}
}

func checkNoData(r *report.Report, c *client.Client, name string, edns bool) {
	m, lat, err := whole(c, client.QuerySpec{Name: name, Type: dnsmsg.TypeNAPTR, RD: true, EDNS: edns})
	if err != nil {
		add(r, chkNoData, name, report.StatusWarn,
			client.DescribeErr(err), report.None("RFC 2308 §2.2"), lat)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		if isReferral(m) {
			add(r, chkNoData, name, report.StatusInfo,
				"referral to other servers; NODATA not exercised", report.None("RFC 2308 §2.2"), lat)
			return
		}
		if m.TC() {
			add(r, chkNoData, name, report.StatusInfo,
				"truncated answer, and none over TCP; NODATA not exercised", report.None("RFC 2308 §2.2"), lat)
			return
		}
		if len(m.Answers) == 0 {
			detail := "NOERROR with empty answer section (NODATA)"
			if hasSOA(m.Authorities) || hasNSEC(m.Authorities) {
				detail += ", SOA/NSEC present"
			}
			add(r, chkNoData, name, report.StatusPass,
				detail, report.None("RFC 2308 §2.2"), lat)
			return
		}
		add(r, chkNoData, name, report.StatusInfo,
			fmt.Sprintf("NAPTR has %d answer(s); NODATA not exercised", len(m.Answers)),
			report.None("RFC 2308 §2.2"), lat)
	case dnsmsg.RcodeNXDomain:
		add(r, chkNoData, name, report.StatusInfo,
			"NXDOMAIN instead of NODATA (name does not exist)", report.None("RFC 2308 §2.2"), lat)
	default:
		add(r, chkNoData, name, report.StatusWarn,
			"NAPTR query answered with "+m.ExtendedRcodeName(), report.None("RFC 2308 §2.2"), lat)
	}
}

// checkCNAME reports how CNAME chains are answered.
func checkCNAME(r *report.Report, c *client.Client, name string, edns bool) {
	m, _, lat, err := c.ExchangeUDP(client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: edns})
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
		add(r, chkCNAME, name, report.StatusInfo,
			"no CNAME in answer (not exercised)", report.None("RFC 1034 §4.3.2"), lat)
		return
	}
	detail := "CNAME(s): " + fmt.Sprint(cnames)
	if hasAddr {
		detail += "; address records included"
	} else if m.RA() {
		detail += "; no address records returned"
	}
	status := report.StatusPass
	if !hasAddr && m.RA() && !m.TC() && m.ExtRcode() == dnsmsg.RcodeNoError {
		status = report.StatusWarn
		// Many hosts have no IPv4 address, or none at all.
		m6, _, _, err := c.ExchangeUDP(client.QuerySpec{Name: name, Type: dnsmsg.TypeAAAA, RD: true, EDNS: edns})
		switch {
		case err == nil && slices.ContainsFunc(m6.Answers, func(rr dnsmsg.RR) bool { return rr.Type == dnsmsg.TypeAAAA }):
			status = report.StatusPass
			detail += " for A; the target only has IPv6"
		case err == nil && hasSOA(m.Authorities) && hasSOA(m6.Authorities):
			status = report.StatusInfo
			detail += ", and the SOA record says that the target has none"
		}
	}
	add(r, chkCNAME, name, status,
		detail, report.None("RFC 1034 §4.3.2"), lat)
}

// whole asks over UDP and, when the answer is truncated, again over TCP. If that
// fails, it returns the truncated answer, with TC=1.
func whole(c *client.Client, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	m, _, lat, err := c.ExchangeUDP(spec)
	if err == nil && m.TC() {
		if tm, _, tlat, terr := c.ExchangeTCP(spec); terr == nil {
			m, lat = tm, lat+tlat
		}
	}
	return m, lat, err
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
