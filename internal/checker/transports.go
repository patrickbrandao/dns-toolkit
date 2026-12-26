package checker

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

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

func runTransports(r *report.Report, c *client.Client, cfg Config) {
	name := cfg.Names[0]
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: !cfg.noEDNS}

	// --- UDP (mandatory) ---------------------------------------------------
	m, raw, lat, err := c.ExchangeUDP(spec)
	udpOK := err == nil
	var udp *dnsmsg.Message // to compare the others with
	if udpOK {
		udp = m
	}
	if err != nil {
		add(r, chkUDP, name, report.StatusFail,
			client.DescribeErr(err), report.Must("RFC 1035 §4.2.1, RFC 7766 §5"), lat)
	} else {
		detail := responseDetail(m, raw)
		if ans := answerSummary(m, 3); ans != "" {
			detail += "; " + ans
		}
		if c.Resent > 0 {
			detail += "; the first query got no answer, this is the second"
		}
		if cfg.noEDNS {
			detail += "; asked without EDNS, which the server does not accept"
		}
		add(r, chkUDP, name, report.StatusPass,
			detail, report.Must("RFC 1035 §4.2.1, RFC 7766 §5"), lat)
	}

	// Header sanity applies to the UDP response.
	if udpOK {
		if issues := m.ResponseIssues(name, dnsmsg.TypeA); len(issues) > 0 {
			add(r, chkHeader, name, report.StatusFail, strings.Join(issues, "; "), report.None("RFC 1035 §4.1.1"), 0)
		} else {
			flags := fmt.Sprintf("AA=%v TC=%v RD=%v RA=%v AD=%v CD=%v",
				m.AA(), m.TC(), m.RD(), m.RA(), m.AD(), m.CD())
			add(r, chkHeader, name, report.StatusPass, "valid response header; "+flags, report.None("RFC 1035 §4.1.1"), 0)
		}
		checkRcode(r, m, name)
	}

	// --- TCP (mandatory, RFC 7766) ----------------------------------------
	var traw []byte
	tm, tlat, tcpNoEDNS, terr := client.AskOrdinary(spec, func(q client.QuerySpec) (m *dnsmsg.Message, lat time.Duration, err error) {
		m, traw, lat, err = c.ExchangeTCP(q)
		return m, lat, err
	})
	tcpOK := terr == nil
	if terr != nil {
		add(r, chkTCP, name, report.StatusFail,
			client.DescribeErr(terr), report.Must("RFC 1035 §4.2.2, RFC 7766 §5"), tlat)
	} else {
		detail := responseDetail(tm, traw)
		if ans := answerSummary(tm, 3); ans != "" {
			detail += "; " + ans
		}
		if tcpNoEDNS {
			detail += "; asked without EDNS, which the server does not accept over TCP"
		}
		status, ref := report.StatusPass, report.Must("RFC 1035 §4.2.2, RFC 7766 §5")
		if issues := tm.ResponseIssues(name, dnsmsg.TypeA); len(issues) > 0 {
			status, ref = report.StatusFail, report.None("RFC 1035 §4.1.1")
			detail += "; invalid response: " + strings.Join(issues, "; ")
		} else if onlyError(tm, udp) {
			status, ref = report.StatusWarn, report.None("RFC 1035 §4.1.1")
			detail += "; over UDP the server answers " + m.ExtendedRcodeName()
			if r.Inconclusive == "" {
				r.Inconclusive = fmt.Sprintf("server answered %s for %s over TCP, but %s over UDP", tm.ExtendedRcodeName(), name, m.ExtendedRcodeName())
			}
		}
		add(r, chkTCP, name, status, detail, ref, tlat)
	}

	// --- TCP connection reuse (recommended, RFC 7766 §6.2.1) --------------
	if tcpOK && cfg.Profile.Has(chkTCPReuse.ID) {
		checkTCPReuse(r, c, name, !cfg.noEDNS)
	}

	// --- DNS-over-TLS ------------------------------------------------------
	if cfg.Profile.Has(chkDoT.ID) {
		checkDoT(r, c, name, !cfg.noEDNS, udp)
	}

	// --- DNS-over-HTTPS ----------------------------------------------------
	if cfg.Profile.Has(chkDoHPost.ID) {
		checkDoH(r, c, name, !cfg.noEDNS, udp)
	}

	// --- Recursion flag behaviour -----------------------------------------
	noRD := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: false, EDNS: !cfg.noEDNS}
	if rm, _, rlat, err := c.ExchangeUDP(noRD); err == nil {
		detail := fmt.Sprintf("RD=0 answered with RCODE=%s, answers=%d, AA=%v, RA=%v",
			rm.ExtendedRcodeName(), len(rm.Answers), rm.AA(), rm.RA())
		status := report.StatusInfo
		if rm.RA() {
			detail += "; server advertises recursion (RA=1)"
		}
		add(r, chkRecursion, name, status,
			detail, report.None("RFC 1035 §4.1.1"), rlat)
	}
}

// checkRcode verifies that the server answers for the test name. REFUSED,
// SERVFAIL and the like are well-formed responses, so they do not fail the
// transport checks, but nothing about the server's data was exercised: the
// verdict becomes inconclusive instead of compliant.
func checkRcode(r *report.Report, m *dnsmsg.Message, name string) {
	rcode := m.ExtendedRcodeName()
	if isReferral(m) {
		r.Inconclusive = "the server only refers to other servers for " + name
		add(r, chkRcode, name, report.StatusWarn,
			"RCODE="+rcode+" with a referral: the server does not answer for this name, so most checks were not exercised",
			report.None("RFC 2308 §2.2"), 0)
		return
	}
	switch m.ExtRcode() {
	case dnsmsg.RcodeNoError, dnsmsg.RcodeNXDomain:
		add(r, chkRcode, name, report.StatusPass, "RCODE="+rcode, report.None("RFC 1035 §4.1.1"), 0)
	default:
		r.Inconclusive = fmt.Sprintf("server answered %s for %s", rcode, name)
		add(r, chkRcode, name, report.StatusWarn,
			"RCODE="+rcode+": the server does not answer for this name, so most checks were not exercised",
			report.None("RFC 1035 §4.1.1"), 0)
	}
}

// conclusive reports whether the RCODE is about the name, and not an error of the
// server.
func conclusive(m *dnsmsg.Message) bool {
	rc := m.ExtRcode()
	return rc == dnsmsg.RcodeNoError || rc == dnsmsg.RcodeNXDomain
}

// onlyError reports whether m is an error about a name that the server answers for over
// UDP: the transport is there, but does not serve what it should. Without an answer over
// UDP, which is nil, nothing can be said.
func onlyError(m, udp *dnsmsg.Message) bool {
	return udp != nil && conclusive(udp) && !conclusive(m)
}

func checkTCPReuse(r *report.Report, c *client.Client, name string, edns bool) {
	tc, _, err := c.DialTCP()
	if err != nil {
		add(r, chkTCPReuse, name, report.StatusWarn,
			client.DescribeErr(err), report.Should("RFC 7766 §6.2.1"), 0)
		return
	}
	defer tc.Close()
	start := time.Now()
	ok := 0
	var idErrs []string
	for i := 0; i < 2; i++ {
		spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: edns}
		raw, id, err := client.BuildQuery(spec)
		if err != nil {
			idErrs = append(idErrs, err.Error())
			continue
		}
		resp, err := tc.Exchange(raw)
		if err != nil {
			idErrs = append(idErrs, client.DescribeErr(err))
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
		if issues := m.ResponseIssues(name, dnsmsg.TypeA); len(issues) > 0 {
			idErrs = append(idErrs, issues...)
			continue
		}
		ok++
	}
	lat := time.Since(start)
	if ok == 2 {
		add(r, chkTCPReuse, name, report.StatusPass, "two sequential queries answered on one connection",
			report.Should("RFC 7766 §6.2.1"), lat)
		return
	}
	add(r, chkTCPReuse, name, report.StatusWarn, "connection reuse failed: "+strings.Join(idErrs, "; "),
		report.Should("RFC 7766 §6.2.1"), lat)
}

// alpnRFC is where "dot" comes from: RFC 7858 itself does not mention it.
var alpnRFC = report.None("RFC 7858 (IANA ALPN registry)")

func checkDoT(r *report.Report, c *client.Client, name string, edns bool, udp *dnsmsg.Message) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: edns}
	m, sess, err := c.ExchangeTLS(spec)
	serverName := c.TLSServerName
	if serverName == "" {
		serverName = c.Server
	}
	if err != nil {
		detail := fmt.Sprintf("DoT at %s unavailable: %s", c.TLSAddr(), client.DescribeErr(err))
		if sess != nil && sess.VerifyErr != nil {
			detail = fmt.Sprintf("DoT certificate verification failed for %q: %s",
				serverName, client.DescribeErr(sess.VerifyErr))
		}
		add(r, chkDoT, name, report.StatusWarn,
			detail, report.None("RFC 7858"), 0) // offering it is optional
		if sess != nil && sess.VerifyErr != nil {
			untested(r) // it speaks TLS, and nothing was asked
		}
		return
	}
	ver := tls.VersionName(sess.Version)
	detail := fmt.Sprintf("TLS %s, cipher %s, ALPN=%q, %s",
		ver, tls.CipherSuiteName(sess.CipherSuite), sess.NegotiatedALPN, responseDetail(m, sess.Response))
	status, ref := report.StatusPass, report.Must("RFC 7858 §3.1")
	if issues := m.ResponseIssues(name, dnsmsg.TypeA); len(issues) > 0 {
		status, ref = report.StatusWarn, report.None("RFC 1035 §4.1.1")
		detail += "; " + strings.Join(issues, "; ")
	} else if onlyError(m, udp) {
		status, ref = report.StatusWarn, report.None("RFC 1035 §4.1.1")
		detail += "; over UDP the server answers " + udp.ExtendedRcodeName()
	}
	add(r, chkDoT, name, status,
		detail, ref, sess.Latency)

	if sess.NegotiatedALPN != "dot" {
		add(r, chkDoTALPN, name, report.StatusWarn,
			fmt.Sprintf("server negotiated ALPN %q instead of \"dot\"", sess.NegotiatedALPN),
			alpnRFC, 0)
	} else {
		add(r, chkDoTALPN, name, report.StatusPass,
			"ALPN \"dot\" negotiated", alpnRFC, 0)
	}
	if c.Insecure {
		add(r, chkDoTCert, name, report.StatusWarn,
			"certificate verification disabled by --insecure", report.None("RFC 8310 §8.1"), 0)
	} else if sess.Cert != nil {
		add(r, chkDoTCert, name, report.StatusPass,
			fmt.Sprintf("certificate valid for %q until %s", serverName,
				sess.Cert.NotAfter.UTC().Format("2006-01-02")), report.Must("RFC 8310 §8.1"), 0)
	}
}

// dohExchange is what came of one method of DNS over HTTPS.
type dohExchange struct {
	m   *dnsmsg.Message
	res *client.DoHResult
	err error
}

// checkDoH tries both methods before it judges them: offering DNS over HTTPS is
// optional, but a server that does must accept POST and GET.
func checkDoH(r *report.Report, c *client.Client, name string, edns bool, udp *dnsmsg.Message) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: edns}
	ask := func(post bool) dohExchange {
		if u, err := url.Parse(c.DoHURL); err != nil || u.Scheme != "https" {
			return dohExchange{err: errNotHTTPS}
		}
		m, res, err := c.ExchangeDoH(spec, post)
		if err == nil && res.TLS == nil {
			err = errors.New("redirected to an address without TLS")
		}
		return dohExchange{m, res, err}
	}
	post, get := ask(true), ask(false)
	offered := post.err == nil || get.err == nil
	reportDoH(r, c, name, "DoH POST", chkDoHPost, chkDoHPostValid, post, offered, udp)
	reportDoH(r, c, name, "DoH GET", chkDoHGet, chkDoHGetValid, get, offered, udp)
}

var errNotHTTPS = errors.New("not an https URL")

func reportDoH(r *report.Report, c *client.Client, name, label string, query, validation check, x dohExchange, offered bool, udp *dnsmsg.Message) {
	if x.err == errNotHTTPS {
		add(r, query, name, report.StatusWarn,
			fmt.Sprintf("%s not made: %s is not an https URL", label, c.DoHURL), report.None("RFC 8484 §5"), 0)
		untested(r)
		return
	}
	m, res := x.m, x.res
	if x.err != nil {
		ref := report.None("RFC 8484")
		if offered {
			ref = report.Must("RFC 8484 §4.1")
		}
		detail := fmt.Sprintf("%s at %s unavailable: %s", label, c.DoHURL, client.DescribeErr(x.err))
		add(r, query, name, report.StatusWarn, detail, ref, 0)
		return
	}
	ct := res.ContentType
	detail := fmt.Sprintf("HTTP %d, content-type %q, %s", res.Status, ct, responseDetail(m, res.Response))
	status, ref := report.StatusPass, report.Must("RFC 8484 §4.1")
	if !strings.HasPrefix(strings.ToLower(ct), "application/dns-message") {
		status, ref = report.StatusWarn, report.None("RFC 8484 §4.2")
		detail += "; media type must be application/dns-message"
	}
	add(r, query, name, status,
		detail, ref, res.Latency)
	if issues := m.ResponseIssues(name, dnsmsg.TypeA); len(issues) > 0 {
		add(r, validation, name, report.StatusWarn,
			strings.Join(issues, "; "), report.None("RFC 1035 §4.1.1"), 0)
	} else if onlyError(m, udp) {
		add(r, validation, name, report.StatusWarn,
			fmt.Sprintf("answered %s, but over UDP %s", m.ExtendedRcodeName(), udp.ExtendedRcodeName()), report.None("RFC 1035 §4.1.1"), 0)
	}
}
