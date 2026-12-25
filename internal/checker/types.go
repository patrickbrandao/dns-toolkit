package checker

import (
	"fmt"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// runRecordTypes sweeps the requested record types for every target name.
// A valid response (NOERROR, NODATA or NXDOMAIN) means the server understands
// the query; FORMERR/NOTIMP means the type is not supported. Failures here are
// reported as optional warnings: the mandatory A/UDP/TCP checks already gate
// overall compliance.
func runRecordTypes(r *report.Report, c *client.Client, cfg Config) {
	for _, name := range cfg.Names {
		for _, t := range cfg.Types {
			spec := client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true}
			m, raw, lat, err := c.ExchangeUDP(spec)
			if err != nil {
				add(r, typeCheck(t), name, report.StatusWarn,
					"no response: "+client.DescribeErr(err), report.None("RFC 1035 §3.2.2"), lat)
				if udp := r.Find(chkUDP.ID); udp != nil && udp.Status == report.StatusFail {
					untested(r) // it is silent for every type
				}
				continue
			}
			note := ""
			if m.TC() {
				tm, traw, tlat, terr := c.ExchangeTCP(client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true})
				if terr != nil {
					add(r, typeCheck(t), name, report.StatusWarn,
						"TC=1 over UDP and TCP retry failed: "+client.DescribeErr(terr), report.Must("RFC 7766 §5"), lat)
					continue
				}
				m, raw = tm, traw
				lat += tlat
				note = "TC=1, retried over TCP; "
			}
			rc := m.ExtRcode()
			switch rc {
			case dnsmsg.RcodeNoError:
				if isReferral(m) {
					add(r, typeCheck(t), name, report.StatusInfo,
						note+"referral to other servers; type not exercised", report.None("RFC 2308 §2.2"), lat)
					continue
				}
				if len(m.Answers) == 0 {
					det := note + fmt.Sprintf("NODATA (NOERROR, 0 answers), %dB", len(raw))
					if hasSOA(m.Authorities) {
						det += ", SOA in authority"
					}
					add(r, typeCheck(t), name, report.StatusPass,
						det, report.None("RFC 1035 §4.1, RFC 2308"), lat)
					continue
				}
				det := note + fmt.Sprintf("%d answer(s), %dB: %s", len(m.Answers), len(raw), answerSummary(m, 2))
				add(r, typeCheck(t), name, report.StatusPass,
					det, report.None("RFC 1035 §3.2.2"), lat)
			case dnsmsg.RcodeNXDomain:
				det := "NXDOMAIN — the name does not exist"
				if hasSOA(m.Authorities) {
					det += "; SOA present for negative caching"
				}
				add(r, typeCheck(t), name, report.StatusWarn,
					det, report.None("RFC 2308"), lat)
				variant(r, "nxdomain")
			case dnsmsg.RcodeFormErr, dnsmsg.RcodeNotImp:
				add(r, typeCheck(t), name, report.StatusWarn,
					fmt.Sprintf("type not supported (RCODE=%s)", m.ExtendedRcodeName()), report.None("RFC 1035 §3.2.2"), lat)
			case dnsmsg.RcodeRefused:
				add(r, typeCheck(t), name, report.StatusWarn,
					"query refused by server", report.None("RFC 1035 §4.1.1"), lat)
			default:
				add(r, typeCheck(t), name, report.StatusWarn,
					fmt.Sprintf("unexpected RCODE=%s", m.ExtendedRcodeName()), report.None("RFC 1035 §4.1.1"), lat)
			}
		}
	}
}

// isReferral reports whether m only points to the servers of a zone below: NS
// without SOA in the authority section (RFC 2308 §2.2). It is not an answer.
func isReferral(m *dnsmsg.Message) bool {
	if m.ExtRcode() != dnsmsg.RcodeNoError || m.AA() || len(m.Answers) > 0 || hasSOA(m.Authorities) {
		return false
	}
	for _, rr := range m.Authorities {
		if rr.Type == dnsmsg.TypeNS {
			return true
		}
	}
	return false
}

func hasSOA(rrs []dnsmsg.RR) bool {
	for _, rr := range rrs {
		if rr.Type == dnsmsg.TypeSOA {
			return true
		}
	}
	return false
}
