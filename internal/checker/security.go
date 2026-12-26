package checker

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/exposure"
	"dnstoolkit/internal/report"
)

// runSecurity covers behaviours with a security impact rather than a pure
// interoperability requirement: zone-transfer exposure, version disclosure and
// use in amplification attacks.
func runSecurity(r *report.Report, c *client.Client, cfg Config) {
	name := cfg.Names[0]
	if cfg.Profile.Has(chkAXFR.ID) {
		checkAXFR(r, c, name, !cfg.noEDNS)
	}
	if cfg.Profile.Has(chkVersionBind.ID) {
		checkVersionBind(r, c)
	}
	checkExposure(r, c, cfg)
}

// checkExposure looks for what makes a server useful in amplification attacks
// (RFC 5358). It only warns: whoever runs this may be one of the clients that the
// resolver is for, and the answer would be the same. On a private network that is
// the usual case, so there it is just information.
func checkExposure(r *report.Report, c *client.Client, cfg Config) {
	rfc := report.Should("RFC 5358 §4")
	ctx := context.Background()
	p := exposure.Prober{Client: *c, Retries: c.UDPRetries}
	exposed := report.StatusWarn
	if onPrivateNetwork(ctx, c) {
		exposed = report.StatusInfo
	}

	name := cfg.OpenResolverName
	if name == "" {
		name = cfg.Names[0]
	}
	probe := p.Ask(ctx, name, dnsmsg.TypeA, false)
	kind, detail := probe.Recursion()
	status := report.StatusInfo
	switch kind {
	case exposure.Open:
		status = exposed
		detail += "; expected if this computer is one of its clients, and an open resolver if anyone gets this"
	case exposure.Refused:
		status = report.StatusPass
	case exposure.Unclear:
		if probe.Rcode != dnsmsg.RcodeName(dnsmsg.RcodeServFail) {
			status = report.StatusWarn
		}
	case exposure.Authoritative:
		detail += " with -open-resolver-name"
	}
	add(r, chkOpenResolver, name, status, detail, rfc, probe.Latency)
	if kind == exposure.Open {
		variant(r, "open")
	}
	if !cfg.Profile.Has(chkAmplification.ID) {
		return
	}

	size := report.None("RFC 5358") // it sets no limit for the size of answers
	name = cfg.Names[0]
	var probes []exposure.Probe
	for _, typ := range []uint16{dnsmsg.TypeTXT, dnsmsg.TypeDNSKEY} {
		if cfg.noEDNS {
			probes = append(probes, p.Ask(ctx, name, typ, false))
		} else {
			probes = append(probes, p.AskLarge(ctx, name, typ)...)
		}
	}
	largest := exposure.Largest(probes)
	if largest == nil {
		add(r, chkAmplification, name, report.StatusInfo, "not measured: no answer over UDP", size, 0)
		return
	}
	status = report.StatusInfo
	detail = largest.Size()
	if kind == exposure.Open && largest.Factor >= exposure.DefaultFactor {
		status = exposed
		detail += ", from a server that resolves names"
	}
	add(r, chkAmplification, name, status, detail, size, largest.Latency)
}

// onPrivateNetwork reports whether every address of the server is private or of
// this computer, as with localhost and the names of containers.
func onPrivateNetwork(ctx context.Context, c *client.Client) bool {
	if addr, err := netip.ParseAddr(c.Server); err == nil {
		return bench.IsLocal(addr)
	}
	ctx, cancel := context.WithTimeout(ctx, max(c.Timeout, time.Second))
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip"+c.Family, c.Server)
	return err == nil && len(addrs) > 0 && !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !bench.IsLocal(a) })
}

// checkAXFR verifies that the server refuses zone transfers for the target
// name. A public resolver or authoritative server should not allow anonymous
// AXFR (RFC 5936 defines the transfer; access control is deployment policy).
// Only whole zones are transferred, so the zone that holds the name is asked for.
func checkAXFR(r *report.Report, c *client.Client, name string, edns bool) {
	zone, about := transferZone(c, name, edns), ""
	if !dnsmsg.EqualName(zone, name) {
		about = " (zone " + zone + ")"
	}
	spec := client.QuerySpec{Name: zone, Type: dnsmsg.TypeAXFR, RD: false}
	m, raw, lat, err := c.ExchangeTCP(spec)
	if err != nil {
		add(r, chkAXFR, name, report.StatusWarn,
			client.DescribeErr(err)+about, report.None("RFC 5936 §5"), lat)
		untested(r)
		return
	}
	switch rc := m.ExtRcode(); rc {
	case dnsmsg.RcodeNoError:
		if len(m.Answers) > 0 {
			add(r, chkAXFR, name, report.StatusFail,
				fmt.Sprintf("AXFR accepted: %d record(s) returned in first message (%dB) — zone data exposed%s",
					len(m.Answers), len(raw), about), report.Should("RFC 5936 §5"), lat)
			return
		}
		add(r, chkAXFR, name, report.StatusWarn,
			"AXFR answered NOERROR without records"+about, report.None("RFC 5936 §5"), lat)
		untested(r)
	case dnsmsg.RcodeRefused, dnsmsg.RcodeNotAuth, dnsmsg.RcodeNotImp, dnsmsg.RcodeFormErr:
		add(r, chkAXFR, name, report.StatusPass,
			"zone transfer refused with "+m.ExtendedRcodeName()+about, report.Should("RFC 5936 §5"), lat)
	default:
		add(r, chkAXFR, name, report.StatusWarn,
			"AXFR answered with "+m.ExtendedRcodeName()+about, report.None("RFC 5936 §5"), lat)
		untested(r)
	}
}

// transferZone returns the zone of the server that holds name, from the SOA
// records it gives, or name when the server is not authoritative for it.
func transferZone(c *client.Client, name string, edns bool) string {
	for labels := dnsmsg.Labels(name); len(labels) > 0; labels = labels[1:] {
		m, _, _, err := c.ExchangeUDP(client.QuerySpec{Name: strings.Join(labels, "."), Type: dnsmsg.TypeSOA, EDNS: edns})
		if err != nil || !m.AA() {
			break
		}
		for _, rr := range append(m.Answers, m.Authorities...) {
			if rr.Type == dnsmsg.TypeSOA && dnsmsg.SubdomainOf(name, rr.Name) {
				return rr.Name
			}
		}
	}
	return name
}

// checkVersionBind looks for the conventional CHAOS TXT version.bind record.
// Disclosing the software version is legal but leaks information.
func checkVersionBind(r *report.Report, c *client.Client) {
	const classCH = 3
	spec := client.QuerySpec{Name: "version.bind", Type: dnsmsg.TypeTXT, Class: classCH, RD: false}
	m, _, lat, err := c.ExchangeUDP(spec)
	if err != nil {
		add(r, chkVersionBind, "", report.StatusInfo,
			client.DescribeErr(err), report.None("RFC 4892 §2"), lat)
		return
	}
	if m.ExtRcode() == dnsmsg.RcodeNoError && len(m.Answers) > 0 {
		add(r, chkVersionBind, "", report.StatusInfo,
			"server discloses version: "+answerSummary(m, 2), report.None("RFC 4892 §2"), lat)
		return
	}
	add(r, chkVersionBind, "", report.StatusInfo,
		"no version.bind TXT disclosed ("+m.ExtendedRcodeName()+")", report.None("RFC 4892 §2"), lat)
}
