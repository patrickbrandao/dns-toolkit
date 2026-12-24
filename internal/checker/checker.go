// Package checker implements the DNS compliance checks. Every check maps to a
// requirement or recommendation from a DNS RFC; results carry the RFC
// reference so the report is self-explanatory.
package checker

import (
	"fmt"
	"net"
	"time"

	"dnscompliance/internal/client"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/report"
)

// Version is stamped into reports.
const Version = "1.0.0"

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
		c.DoHURL = "https://" + net.JoinHostPort(cfg.Server, "443") + "/dns-query"
	}
	r := &report.Report{
		Server:      net.JoinHostPort(cfg.Server, fmt.Sprint(portOrDefault(cfg.Port))),
		Port:        portOrDefault(cfg.Port),
		Names:       cfg.Names,
		StartedAt:   started,
		Mode:        "compliance",
		ToolVersion: Version,

		CapabilityDefs: capabilityDefs,
	}

	firstName := cfg.Names[0]
	collectLatency(r, c, firstName, cfg.Samples)
	runTransports(r, c, firstName, cfg.Samples)
	runProtocol(r, c, firstName)
	runEDNS(r, c, firstName)
	runRecordTypes(r, c, cfg.Names, cfg.Types)
	runNegative(r, c, cfg.Names)
	runDNSSEC(r, c, cfg.Names)
	runSecurity(r, c, firstName)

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

// add is a convenience wrapper around Report.Add.
func add(r *report.Report, group, check, name string, status report.Status, required bool, detail, rfc string, lat time.Duration) {
	r.Add(report.Result{
		Group:     group,
		Check:     check,
		Name:      name,
		Status:    status,
		Required:  required,
		Detail:    detail,
		RFC:       rfc,
		Latency:   lat,
		LatencyMS: report.Millis(lat),
		HasTime:   lat > 0,
	})
}

// collectLatency performs repeated queries over each transport so the report
// can show real latency distributions rather than a single sample. A transport
// that fails its first attempt is not retried: unreachable transports would
// otherwise cost one timeout per sample.
func collectLatency(r *report.Report, c *client.Client, name string, n int) {
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: true, EDNS: true}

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
		_, _, lat, err := c.ExchangeUDP(spec)
		return lat, err
	})
	measure("TCP", func() (time.Duration, error) {
		_, _, lat, err := c.ExchangeTCP(spec)
		return lat, err
	})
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
}
