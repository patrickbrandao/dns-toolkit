package dnsmsg

import "fmt"

// ResponseIssues lists what m gets wrong as a response to an IN query for
// name and qtype: header bits, echoed question and RCODE. Empty means valid.
func (m *Message) ResponseIssues(name string, qtype uint16) []string {
	var issues []string
	if !m.QR() {
		issues = append(issues, "QR bit not set")
	}
	if m.Opcode() != OpcodeQuery {
		issues = append(issues, fmt.Sprintf("opcode %d echoed instead of QUERY", m.Opcode()))
	}
	if len(m.Questions) != 1 {
		issues = append(issues, fmt.Sprintf("%d questions echoed instead of 1", len(m.Questions)))
	} else {
		q := m.Questions[0]
		if !EqualName(q.Name, name) {
			issues = append(issues, fmt.Sprintf("question name %q does not match query %q", q.Name, name))
		}
		if q.Type != qtype {
			issues = append(issues, fmt.Sprintf("question type %s does not match query %s",
				TypeName(q.Type), TypeName(qtype)))
		}
		if q.Class != ClassIN {
			issues = append(issues, fmt.Sprintf("question class %d is not IN", q.Class))
		}
	}
	switch rc := m.ExtRcode(); rc {
	case RcodeNoError, RcodeNXDomain, RcodeServFail,
		RcodeRefused, RcodeNotImp, RcodeFormErr,
		RcodeNotAuth, RcodeBadVers, RcodeBadCookie,
		RcodeYXDomain: // a DNAME made the name too long (RFC 6672 section 2.2)
	default:
		issues = append(issues, fmt.Sprintf("unexpected RCODE %s", RcodeName(rc)))
	}
	return issues
}
