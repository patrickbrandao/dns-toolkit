package checker

import (
	"fmt"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// runDNSSEC probes DNSSEC awareness: DO bit handling, DNSKEY availability and
// RRSIG presence (RFC 4033-4035). DNSSEC deployment is optional for a server
// to be RFC 1035 compliant, so failures here are informational/warnings.
func runDNSSEC(r *report.Report, c *client.Client, cfg Config) {
	for _, name := range cfg.Names {
		spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeDNSKEY, RD: true, EDNS: true, DO: true}
		m, _, lat, err := c.ExchangeUDP(spec)
		if err != nil {
			add(r, chkDNSKEYQuery, name, report.StatusWarn,
				client.DescribeErr(err), report.None("RFC 4035 §4.1"), lat)
			continue
		}
		// DNSKEY sets of signed zones often exceed the UDP buffer.
		if m.TC() {
			tm, _, tlat, terr := c.ExchangeTCP(spec)
			if terr != nil {
				add(r, chkDNSKEYQuery, name, report.StatusWarn,
					"TC=1 over UDP and TCP retry failed: "+client.DescribeErr(terr), report.Must("RFC 7766 §5"), tlat)
				continue
			}
			m, lat = tm, lat+tlat
		}
		switch info, ok := optInfo(m); {
		case !ok:
			add(r, chkDOBit, name, report.StatusInfo,
				"no OPT record in the "+m.ExtendedRcodeName()+" response, so it has no DO bit", report.None("RFC 3225 §3"), 0)
		case info.DO:
			add(r, chkDOBit, name, report.StatusPass,
				"DO bit echoed", report.Must("RFC 3225 §3"), 0)
		default:
			add(r, chkDOBit, name, report.StatusWarn,
				"DO=1 was sent but the response has DO=0", report.Must("RFC 3225 §3"), 0)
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
				add(r, chkDNSKEY, name, report.StatusPass,
					fmt.Sprintf("signed zone: %d DNSKEY, %d RRSIG, AD=%v", keys, sigs, m.AD()),
					report.Must("RFC 4035 §2.2"), lat)
			case keys > 0:
				add(r, chkDNSKEY, name, report.StatusWarn,
					fmt.Sprintf("%d DNSKEY record(s) without RRSIG", keys), report.Must("RFC 4035 §2.2"), lat)
			default:
				add(r, chkDNSKEY, name, report.StatusInfo,
					"no DNSKEY in answer (zone not signed or answer is non-authoritative)",
					report.None("RFC 4035 §3.1.1"), lat)
			}
			add(r, chkADFlag, name, report.StatusInfo,
				fmt.Sprintf("AD=%v with DO=1", m.AD()), report.None("RFC 4035 §3.2.3"), 0)
		case dnsmsg.RcodeNXDomain:
			add(r, chkDNSKEY, name, report.StatusInfo,
				"NXDOMAIN for DNSKEY (name does not exist)", report.None("RFC 4035"), lat)
		case dnsmsg.RcodeServFail:
			add(r, chkDNSKEY, name, report.StatusWarn,
				"SERVFAIL for DNSKEY with DO=1 (possible DNSSEC validation failure)",
				report.None("RFC 4035 §3.2"), lat)
		default:
			add(r, chkDNSKEY, name, report.StatusWarn,
				"DNSKEY answered with "+m.ExtendedRcodeName(), report.None("RFC 4035 §3.1.1"), lat)
		}
	}
}
