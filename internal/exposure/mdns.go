package exposure

import (
	"context"
	"fmt"
	"strings"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mdns"
	"dnstoolkit/internal/report"
)

// AskMDNS sends the question that lists the types of service (RFC 6763 section
// 9) directly to an address. A responder should only answer its own link (RFC
// 6762 section 5.5), so an answer from elsewhere is an exposure.
func (p *Prober) AskMDNS(ctx context.Context) Probe {
	out := Probe{Question: dnsmsg.Dotted(mdns.ServicesName) + " PTR", name: mdns.ServicesName, typ: dnsmsg.TypePTR}
	m, err := dnsmsg.NewQuery(0, mdns.ServicesName, dnsmsg.TypePTR)
	if err != nil {
		out.err, out.Error = err, err.Error()
		return out
	}
	m.Flags &^= dnsmsg.FlagRD
	raw, err := m.Pack()
	if err != nil {
		out.err, out.Error = err, err.Error()
		return out
	}
	out.RequestBytes = len(raw)
	resp, lat, err := p.exchange(ctx, raw)
	if err != nil {
		out.err, out.Error = err, client.DescribeErr(err)
		return out
	}
	out.received(resp)
	out.Latency, out.LatencyMS = lat, report.Millis(lat)
	if out.msg, err = parseMDNS(resp); out.msg != nil {
		m := out.msg
		out.Rcode, out.RA, out.AA, out.TC, out.Answers = m.ExtendedRcodeName(), m.RA(), m.AA(), m.TC(), len(m.Answers)
	}
	if err != nil {
		out.Error = err.Error()
	}
	return out
}

// parseMDNS accepts what counts as an answer of a multicast DNS responder. The
// ID is not compared: RFC 6762 section 18.1 says to ignore it.
func parseMDNS(raw []byte) (*dnsmsg.Message, error) {
	if len(raw) > 0 && (raw[0]>>4 == 4 || raw[0]>>4 == 6) {
		return nil, fmt.Errorf("it looks like a returned IP packet, not a DNS message")
	}
	m, err := dnsmsg.Unpack(raw)
	switch {
	case err != nil:
		return nil, fmt.Errorf("malformed: %w", err)
	case !m.QR():
		return m, fmt.Errorf("it is not marked as an answer (QR=0)")
	case m.Opcode() != dnsmsg.OpcodeQuery:
		return m, fmt.Errorf("the answer has the opcode %d", m.Opcode())
	case m.ExtRcode() != dnsmsg.RcodeNoError:
		return m, fmt.Errorf("it answered %s", m.ExtendedRcodeName())
	case len(m.Answers)+len(m.Authorities)+len(m.Additionals) == 0:
		return m, fmt.Errorf("the answer has no records")
	}
	return m, nil
}

// services lists some of the types of service in the answer.
func (p Probe) services() string {
	const most = 3
	var out []string
	n := 0
	for _, rr := range p.msg.Answers {
		if rr.Type != dnsmsg.TypePTR {
			continue
		}
		if n++; n <= most {
			out = append(out, strings.TrimSuffix(p.msg.RRText(rr), "."))
		}
	}
	if n > most {
		out = append(out, fmt.Sprintf("and %d more", n-most))
	}
	return strings.Join(out, ", ")
}
