package checker

import (
	"fmt"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

const groupTypes = "Record Types"

// runRecordTypes sweeps the requested record types for every target name.
// A valid response (NOERROR, NODATA or NXDOMAIN) means the server understands
// the query; FORMERR/NOTIMP means the type is not supported. Failures here are
// reported as optional warnings: the mandatory A/UDP/TCP checks already gate
// overall compliance.
func runRecordTypes(r *report.Report, c *client.Client, names []string, types []uint16) {
	for _, name := range names {
		for _, t := range types {
			spec := client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true}
			m, raw, lat, err := c.ExchangeUDP(spec)
			if err != nil {
				add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusWarn, false,
					"no response: "+client.DescribeErr(err), "RFC 1035 §3.2.2", lat)
				continue
			}
			note := ""
			if m.TC() {
				tm, traw, tlat, terr := c.ExchangeTCP(client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true})
				if terr != nil {
					add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusWarn, false,
						"TC=1 over UDP and TCP retry failed: "+client.DescribeErr(terr), "RFC 7766", lat)
					continue
				}
				m, raw = tm, traw
				lat += tlat
				note = "TC=1, retried over TCP; "
			}
			rc := m.ExtRcode()
			switch rc {
			case dnsmsg.RcodeNoError:
				if len(m.Answers) == 0 {
					det := note + fmt.Sprintf("NODATA (NOERROR, 0 answers), %dB", len(raw))
					if hasSOA(m.Authorities) {
						det += ", SOA in authority"
					}
					add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusPass, false,
						det, "RFC 1035 §4.1, RFC 2308", lat)
					continue
				}
				det := note + fmt.Sprintf("%d answer(s), %dB: %s", len(m.Answers), len(raw), answerSummary(m, 2))
				add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusPass, false,
					det, "RFC 1035 §3.2.2", lat)
			case dnsmsg.RcodeNXDomain:
				det := "NXDOMAIN — the name does not exist"
				if hasSOA(m.Authorities) {
					det += "; SOA present for negative caching"
				}
				add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusWarn, false,
					det, "RFC 2308", lat)
			case dnsmsg.RcodeFormErr, dnsmsg.RcodeNotImp:
				add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusWarn, false,
					fmt.Sprintf("type not supported (RCODE=%s)", m.ExtendedRcodeName()), "RFC 1035 §3.2.2", lat)
			case dnsmsg.RcodeRefused:
				add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusWarn, false,
					"query refused by server", "RFC 1035 §4.1.1", lat)
			default:
				add(r, groupTypes, dnsmsg.TypeName(t), name, report.StatusWarn, false,
					fmt.Sprintf("unexpected RCODE=%s", m.ExtendedRcodeName()), "RFC 1035 §4.1.1", lat)
			}
		}
	}
}

func hasSOA(rrs []dnsmsg.RR) bool {
	for _, rr := range rrs {
		if rr.Type == dnsmsg.TypeSOA {
			return true
		}
	}
	return false
}
