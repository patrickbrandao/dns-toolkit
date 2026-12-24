package checker

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"dnscompliance/internal/dnsmsg"
)

const groupTransports = "Transports"

// validateResponse checks fields every DNS response must get right.
func validateResponse(m *dnsmsg.Message, name string, qtype uint16) []string {
	var issues []string
	if !m.QR() {
		issues = append(issues, "QR bit not set")
	}
	if m.Opcode() != dnsmsg.OpcodeQuery {
		issues = append(issues, fmt.Sprintf("opcode %d echoed instead of QUERY", m.Opcode()))
	}
	if len(m.Questions) != 1 {
		issues = append(issues, fmt.Sprintf("%d questions echoed instead of 1", len(m.Questions)))
	} else {
		q := m.Questions[0]
		if !dnsmsg.EqualName(q.Name, name) {
			issues = append(issues, fmt.Sprintf("question name %q does not match query %q", q.Name, name))
		}
		if q.Type != qtype {
			issues = append(issues, fmt.Sprintf("question type %s does not match query %s",
				dnsmsg.TypeName(q.Type), dnsmsg.TypeName(qtype)))
		}
		if q.Class != dnsmsg.ClassIN {
			issues = append(issues, fmt.Sprintf("question class %d is not IN", q.Class))
		}
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError, dnsmsg.RcodeNXDomain, dnsmsg.RcodeServFail,
		dnsmsg.RcodeRefused, dnsmsg.RcodeNotImp, dnsmsg.RcodeFormErr,
		dnsmsg.RcodeNotAuth, dnsmsg.RcodeBadVers, dnsmsg.RcodeBadCookie:
	default:
		issues = append(issues, fmt.Sprintf("unexpected RCODE %s", dnsmsg.RcodeName(rc)))
	}
	return issues
}

func responseDetail(m *dnsmsg.Message, raw []byte) string {
	rc := m.ExtendedRcodeName()
	opt := ""
	if info, ok := optInfo(m); ok {
		opt = fmt.Sprintf(", EDNS udp=%d ver=%d", info.UDPSize, info.Version)
	}
	return fmt.Sprintf("rcode=%s, answers=%d, authority=%d, additional=%d, %dB%s",
		rc, len(m.Answers), len(m.Authorities), len(m.Additionals), len(raw), opt)
}

func optInfo(m *dnsmsg.Message) (dnsmsg.OPTInfo, bool) {
	opt, ok := m.OPT()
	if !ok {
		return dnsmsg.OPTInfo{}, false
	}
	info, err := dnsmsg.ParseOPT(opt)
	if err != nil {
		return dnsmsg.OPTInfo{}, false
	}
	return info, true
}

// answerSummary describes the first few answer records.
func answerSummary(m *dnsmsg.Message, max int) string {
	if len(m.Answers) == 0 {
		return ""
	}
	var parts []string
	for i, rr := range m.Answers {
		if i >= max {
			parts = append(parts, fmt.Sprintf("... +%d", len(m.Answers)-max))
			break
		}
		txt := m.RRText(rr)
		if len(txt) > 60 {
			txt = txt[:57] + "..."
		}
		parts = append(parts, fmt.Sprintf("%s %s", dnsmsg.TypeName(rr.Type), txt))
	}
	return strings.Join(parts, "; ")
}

func runTransports(r *Report, c *Client, name string, samples int) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeA, rd: true, edns: true}

	// --- UDP (mandatory) ---------------------------------------------------
	m, raw, lat, err := c.exchangeUDP(spec)
	udpOK := err == nil
	if err != nil {
		add(r, groupTransports, "UDP query (A)", name, StatusFail, true,
			describeErr(err), "RFC 1035 §4.2.1", lat)
	} else {
		detail := responseDetail(m, raw)
		if ans := answerSummary(m, 3); ans != "" {
			detail += "; " + ans
		}
		add(r, groupTransports, "UDP query (A)", name, StatusPass, true,
			detail, "RFC 1035 §4.2.1", lat)
	}

	// Header sanity applies to the UDP response.
	if udpOK {
		if issues := validateResponse(m, name, dnsmsg.TypeA); len(issues) > 0 {
			add(r, groupTransports, "Response header (QR/opcode/question/RCODE)", name,
				StatusFail, true, strings.Join(issues, "; "), "RFC 1035 §4.1.1", 0)
		} else {
			flags := fmt.Sprintf("AA=%v TC=%v RD=%v RA=%v AD=%v CD=%v",
				m.AA(), m.TC(), m.RD(), m.RA(), m.AD(), m.CD())
			add(r, groupTransports, "Response header (QR/opcode/question/RCODE)", name,
				StatusPass, true, "valid response header; "+flags, "RFC 1035 §4.1.1", 0)
		}
		add(r, groupTransports, "Response code consistency", name, StatusPass, true,
			"RCODE="+m.ExtendedRcodeName(), "RFC 1035 §4.1.1", 0)
	}

	// --- TCP (mandatory, RFC 7766) ----------------------------------------
	tm, traw, tlat, terr := c.exchangeTCP(spec)
	tcpOK := terr == nil
	if terr != nil {
		add(r, groupTransports, "TCP query (A)", name, StatusFail, true,
			describeErr(terr), "RFC 1035 §4.2.2, RFC 7766", tlat)
	} else {
		detail := responseDetail(tm, traw)
		if ans := answerSummary(tm, 3); ans != "" {
			detail += "; " + ans
		}
		add(r, groupTransports, "TCP query (A)", name, StatusPass, true,
			detail, "RFC 1035 §4.2.2, RFC 7766", tlat)
	}

	// --- TCP connection reuse (recommended, RFC 7766 §6.2.1) --------------
	if tcpOK {
		checkTCPReuse(r, c, name)
	}

	// --- DNS-over-TLS ------------------------------------------------------
	checkDoT(r, c, name)

	// --- DNS-over-HTTPS ----------------------------------------------------
	checkDoH(r, c, name, true)
	checkDoH(r, c, name, false)

	// --- Recursion flag behaviour -----------------------------------------
	noRD := querySpec{name: name, qtype: dnsmsg.TypeA, rd: false, edns: true}
	if rm, _, rlat, err := c.exchangeUDP(noRD); err == nil {
		detail := fmt.Sprintf("RD=0 answered with RCODE=%s, answers=%d, AA=%v, RA=%v",
			rm.ExtendedRcodeName(), len(rm.Answers), rm.AA(), rm.RA())
		status := StatusInfo
		if rm.RA() {
			detail += "; server advertises recursion (RA=1)"
		}
		add(r, groupTransports, "Recursion behaviour (RD=0 vs RA)", name, status, false,
			detail, "RFC 1035 §4.1.1", rlat)
	}
}

func checkTCPReuse(r *Report, c *Client, name string) {
	tc, _, err := c.DialTCP()
	if err != nil {
		add(r, groupTransports, "TCP connection reuse", name, StatusWarn, false,
			describeErr(err), "RFC 7766 §6.2.1", 0)
		return
	}
	defer tc.Close()
	start := time.Now()
	ok := 0
	var idErrs []string
	for i := 0; i < 2; i++ {
		spec := querySpec{name: name, qtype: dnsmsg.TypeA, rd: true, edns: true}
		raw, id, err := buildQuery(spec)
		if err != nil {
			idErrs = append(idErrs, err.Error())
			continue
		}
		resp, err := tc.Exchange(raw)
		if err != nil {
			idErrs = append(idErrs, describeErr(err))
			continue
		}
		m, err := dnsmsg.Unpack(resp)
		if err != nil {
			idErrs = append(idErrs, err.Error())
			continue
		}
		if m.ID != id {
			idErrs = append(idErrs, "ID mismatch")
			continue
		}
		ok++
	}
	lat := time.Since(start)
	if ok == 2 {
		add(r, groupTransports, "TCP connection reuse (2 queries, 1 conn)", name,
			StatusPass, false, "two sequential queries answered on one connection",
			"RFC 7766 §6.2.1", lat)
		return
	}
	add(r, groupTransports, "TCP connection reuse (2 queries, 1 conn)", name,
		StatusWarn, false, "connection reuse failed: "+strings.Join(idErrs, "; "),
		"RFC 7766 §6.2.1", lat)
}

func checkDoT(r *Report, c *Client, name string) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeA, rd: true, edns: true}
	m, sess, err := c.exchangeTLS(spec)
	serverName := c.TLSServerName
	if serverName == "" {
		serverName = c.Server
	}
	if err != nil {
		detail := fmt.Sprintf("DoT at %s unavailable: %s", c.tlsAddr(), describeErr(err))
		if sess != nil && sess.VerifyErr != nil {
			detail = fmt.Sprintf("DoT certificate verification failed for %q: %s",
				serverName, describeErr(sess.VerifyErr))
		}
		add(r, groupTransports, "DNS-over-TLS (853)", name, StatusWarn, false,
			detail, "RFC 7858", 0)
		return
	}
	ver := tls.VersionName(sess.Version)
	detail := fmt.Sprintf("TLS %s, cipher %s, ALPN=%q, %s",
		ver, tls.CipherSuiteName(sess.CipherSuite), sess.NegotiatedALPN, responseDetail(m, sess.Response))
	add(r, groupTransports, "DNS-over-TLS (853)", name, StatusPass, false,
		detail, "RFC 7858", sess.Latency)

	if sess.NegotiatedALPN != "dot" {
		add(r, groupTransports, "DoT ALPN \"dot\"", name, StatusWarn, false,
			fmt.Sprintf("server negotiated ALPN %q instead of \"dot\"", sess.NegotiatedALPN),
			"RFC 7858 §3.1", 0)
	} else {
		add(r, groupTransports, "DoT ALPN \"dot\"", name, StatusPass, false,
			"ALPN \"dot\" negotiated", "RFC 7858 §3.1", 0)
	}
	if c.Insecure {
		add(r, groupTransports, "DoT certificate verification", name, StatusWarn, false,
			"certificate verification disabled by --insecure", "RFC 7858 §4.1", 0)
	} else if sess.Cert != nil {
		add(r, groupTransports, "DoT certificate verification", name, StatusPass, false,
			fmt.Sprintf("certificate valid for %q until %s", serverName,
				sess.Cert.NotAfter.UTC().Format("2006-01-02")), "RFC 7858 §4.1", 0)
	}
}

func checkDoH(r *Report, c *Client, name string, post bool) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeA, rd: true, edns: true}
	label := "DoH GET"
	if post {
		label = "DoH POST"
	}
	m, res, err := c.exchangeDoH(spec, post)
	if err != nil {
		detail := fmt.Sprintf("%s at %s unavailable: %s", label, c.DoHURL, describeErr(err))
		add(r, groupTransports, label+" (RFC 8484)", name, StatusWarn, false,
			detail, "RFC 8484", 0)
		return
	}
	ct := res.ContentType
	detail := fmt.Sprintf("HTTP %d, content-type %q, %s", res.Status, ct, responseDetail(m, res.Response))
	status := StatusPass
	if !strings.HasPrefix(strings.ToLower(ct), "application/dns-message") {
		status = StatusWarn
		detail += "; media type must be application/dns-message"
	}
	add(r, groupTransports, label+" (RFC 8484)", name, status, false,
		detail, "RFC 8484 §4.2", res.Latency)
	if issues := validateResponse(m, name, dnsmsg.TypeA); len(issues) > 0 {
		add(r, groupTransports, label+" response validation", name, StatusWarn, false,
			strings.Join(issues, "; "), "RFC 8484 §4.1", 0)
	}
}
