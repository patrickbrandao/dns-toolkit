// Package checker implements the DNS compliance checks. Every check maps to a
// requirement or recommendation from a DNS RFC; results carry the RFC
// reference so the report is self-explanatory.
package checker

import (
	"fmt"
	"net"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

// Config controls a compliance run.
type Config struct {
	Server        string
	Port          int
	TLSPort       int
	DoHURL        string
	TLSServerName string
	DoHServerName string
	Insecure      bool
	Timeout       time.Duration
	Names         []string
	Types         []uint16
	Samples       int

	// OpenResolverName is a name that the server does not serve, to test whether
	// it resolves names of others. Default: the first of Names.
	OpenResolverName string

	// Profile chooses the checks and their severity. Nil: every check, with its own.
	Profile *profile.Profile

	// noEDNS is set by Run when the server only answers without EDNS, which is
	// optional: ordinary queries then leave it out.
	noEDNS bool
}

// Run executes all checks and returns the report. It never panics on network
// errors: every failure becomes a result.
func Run(cfg Config) *report.Report {
	started := time.Now()
	if len(cfg.Names) == 0 {
		cfg.Names = []string{"example.com"}
	}
	if cfg.Samples <= 0 {
		cfg.Samples = 5
	}
	if len(cfg.Types) == 0 {
		cfg.Types = DefaultTypes()
	}
	if cfg.Profile != nil {
		cfg.Types = []uint16{dnsmsg.TypeAAAA}
	}
	c := &client.Client{
		Server:        cfg.Server,
		Port:          cfg.Port,
		TLSPort:       cfg.TLSPort,
		DoHURL:        cfg.DoHURL,
		TLSServerName: cfg.TLSServerName,
		DoHServerName: cfg.DoHServerName,
		Insecure:      cfg.Insecure,
		Timeout:       cfg.Timeout,
	}
	if c.DoHURL == "" {
		c.DoHURL = client.DoHURL(cfg.Server, 443)
	}
	r := &report.Report{
		Server:      net.JoinHostPort(cfg.Server, fmt.Sprint(portOrDefault(cfg.Port))),
		Port:        portOrDefault(cfg.Port),
		Names:       cfg.Names,
		StartedAt:   started,
		Mode:        "compliance",
		ToolVersion: version.Version,

		CapabilityDefs: capabilityDefs,
		Overview:       true,
	}

	suspect := collectLatency(r, c, cfg)
	c.UDPRetries = 1 // one lost packet must not condemn a server
	if suspect {
		cfg.noEDNS = lacksEDNS(c, cfg.Names[0])
	}
	for _, g := range suite {
		if inProfile(cfg.Profile, g.group) {
			g.run(r, c, cfg)
		}
	}
	cfg.Profile.Apply(r, "dns-compliance", IDs())

	r.Duration = time.Since(started)
	r.Compute()
	return r
}

func portOrDefault(p int) int {
	if p == 0 {
		return 53
	}
	return p
}

// DefaultTypes is the record-type sweep used unless --types overrides it.
func DefaultTypes() []uint16 {
	return []uint16{
		dnsmsg.TypeA, dnsmsg.TypeAAAA, dnsmsg.TypeCNAME, dnsmsg.TypeMX,
		dnsmsg.TypeNS, dnsmsg.TypeSOA, dnsmsg.TypeTXT, dnsmsg.TypeSRV,
		dnsmsg.TypeCAA, dnsmsg.TypeNAPTR, dnsmsg.TypeTLSA, dnsmsg.TypeDS,
		dnsmsg.TypeDNSKEY, dnsmsg.TypeSVCB, dnsmsg.TypeHTTPS,
	}
}

// collectLatency performs repeated queries over each transport so the report
// can show real latency distributions rather than a single sample. A transport
// that fails its first attempt is not retried: unreachable transports would
// otherwise cost one timeout per sample.
//
// suspect says that UDP gave no answer, or the one of a server without EDNS.
func collectLatency(r *report.Report, c *client.Client, cfg Config) (suspect bool) {
	suspect = true
	n := cfg.Samples
	spec := client.QuerySpec{Name: cfg.Names[0], Type: dnsmsg.TypeA, RD: true, EDNS: true}

	measure := func(transport string, once func() (time.Duration, error)) {
		lat, err := once()
		if err != nil {
			return
		}
		r.AddLatency(transport, lat)
		for i := 1; i < n; i++ {
			lat, err := once()
			if err != nil {
				return
			}
			r.AddLatency(transport, lat)
		}
	}

	measure("UDP", func() (time.Duration, error) {
		m, _, lat, err := c.ExchangeUDP(spec)
		if err == nil {
			suspect = refusesEDNS(m)
		}
		return lat, err
	})
	measure("TCP", func() (time.Duration, error) {
		_, _, lat, err := c.ExchangeTCP(spec)
		return lat, err
	})
	if !cfg.Profile.Has(chkDoT.ID) {
		return suspect // the profiles have DoT and DoH, or neither
	}
	measure("DoT", func() (time.Duration, error) {
		_, sess, err := c.ExchangeTLS(spec)
		if err != nil {
			return 0, err
		}
		return sess.Latency, nil
	})
	measure("DoH", func() (time.Duration, error) {
		_, res, err := c.ExchangeDoH(spec, true)
		if err != nil {
			return 0, err
		}
		return res.Latency, nil
	})
	return suspect
}

// refusesEDNS reports the answer that RFC 6891 §7 asks of a server without EDNS.
func refusesEDNS(m *dnsmsg.Message) bool {
	_, opt := m.OPT()
	return !opt && (m.Rcode() == dnsmsg.RcodeFormErr || m.Rcode() == dnsmsg.RcodeNotImp)
}

// lacksEDNS reports whether the server answers the question only without EDNS.
// Answers that are wrong in another way are left for the checks to judge. The
// query without EDNS goes first, because a silent server needs no other.
func lacksEDNS(c *client.Client, name string) bool {
	resent := c.Resent
	defer func() { c.Resent = resent }() // the report is about the queries of the checks
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true}
	m, _, _, err := c.ExchangeUDP(spec)
	if err != nil || rejected(m.ExtRcode()) {
		return false
	}
	spec.EDNS = true
	m, _, _, err = c.ExchangeUDP(spec)
	if err != nil {
		return client.IsTimeout(err)
	}
	return refusesEDNS(m)
}
