package checker

import (
	"fmt"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

const groupDNSSEC = "DNSSEC"

// runDNSSEC probes DNSSEC awareness: DO bit handling, DNSKEY availability and
// RRSIG presence (RFC 4033-4035). DNSSEC deployment is optional for a server
// to be RFC 1035 compliant, so failures here are informational/warnings.
func runDNSSEC(r *report.Report, c *client.Client, names []string) {
	for _, name := range names {
		spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeDNSKEY, RD: true, EDNS: true, DO: true}
		m, _, lat, err := c.ExchangeUDP(spec)
		if err != nil {
			add(r, groupDNSSEC, "DNSKEY query with DO=1", name, report.StatusWarn, false,
				client.DescribeErr(err), "RFC 4035 §4.1", lat)
			continue
		}
		if info, ok := optInfo(m); ok && info.DO {
			add(r, groupDNSSEC, "DO bit in response OPT", name, report.StatusPass, false,
				"DO bit echoed", "RFC 3225, RFC 4035 §3.2.1", 0)
		}
		var keys, sigs int
		for _, rr := range m.Answers {
			switch rr.Type {
			case dnsmsg.TypeDNSKEY:
				keys++
			case dnsmsg.TypeRRSIG:
				sigs++
			}
		}
		switch m.ExtRcode() {
		case dnsmsg.RcodeNoError:
			switch {
			case keys > 0 && sigs > 0:
				add(r, groupDNSSEC, "DNSKEY + RRSIG", name, report.StatusPass, false,
					fmt.Sprintf("signed zone: %d DNSKEY, %d RRSIG, AD=%v", keys, sigs, m.AD()),
					"RFC 4034, RFC 4035", lat)
			case keys > 0:
				add(r, groupDNSSEC, "DNSKEY + RRSIG", name, report.StatusWarn, false,
					fmt.Sprintf("%d DNSKEY record(s) without RRSIG", keys), "RFC 4035 §2.2", lat)
			default:
				add(r, groupDNSSEC, "DNSKEY + RRSIG", name, report.StatusInfo, false,
					"no DNSKEY in answer (zone not signed or answer is non-authoritative)",
					"RFC 4035 §3.1.1", lat)
			}
			add(r, groupDNSSEC, "DNSSEC AD flag (validating resolver)", name, report.StatusInfo, false,
				fmt.Sprintf("AD=%v with DO=1", m.AD()), "RFC 4035 §3.2.2", 0)
		case dnsmsg.RcodeNXDomain:
			add(r, groupDNSSEC, "DNSKEY + RRSIG", name, report.StatusInfo, false,
				"NXDOMAIN for DNSKEY (name does not exist)", "RFC 4035", lat)
		case dnsmsg.RcodeServFail:
			add(r, groupDNSSEC, "DNSKEY + RRSIG", name, report.StatusWarn, false,
				"SERVFAIL for DNSKEY with DO=1 (possible DNSSEC validation failure)",
				"RFC 4035 §3.2", lat)
		default:
			add(r, groupDNSSEC, "DNSKEY + RRSIG", name, report.StatusWarn, false,
				"DNSKEY answered with "+m.ExtendedRcodeName(), "RFC 4035 §3.1.1", lat)
		}
	}
}
