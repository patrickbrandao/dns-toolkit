// Package checker implements the DNS compliance checks. Every check maps to a
// requirement or recommendation from a DNS RFC; results carry the RFC
// reference so the report is self-explanatory.
package checker

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"dnscompliance/internal/dnsmsg"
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
func Run(cfg Config) *Report {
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
	c := &Client{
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
	r := &Report{
		Server:      net.JoinHostPort(cfg.Server, fmt.Sprint(portOrDefault(cfg.Port))),
		Port:        portOrDefault(cfg.Port),
		Names:       cfg.Names,
		StartedAt:   started,
		Mode:        "compliance",
		ToolVersion: Version,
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

// querySpec describes one query to build.
type querySpec struct {
	name    string
	qtype   uint16
	qclass  uint16
	rd      bool
	edns    bool
	udpSize uint16
	do      bool
	version uint8
	options []dnsmsg.EDNSOption
	caseMix bool
	cd      bool
}

func (s querySpec) class() uint16 {
	if s.qclass == 0 {
		return dnsmsg.ClassIN
	}
	return s.qclass
}

// buildQuery packs the spec and returns the wire bytes and the query ID.
func buildQuery(spec querySpec) ([]byte, uint16, error) {
	name := spec.name
	if spec.caseMix {
		name = dnsmsg.ToggleCase(name)
	}
	id := randomID()
	m, err := dnsmsg.NewQuery(id, name, spec.qtype)
	if err != nil {
		return nil, 0, err
	}
	m.Questions[0].Class = spec.class()
	// NewQuery defaults to RD=1; honour the caller's choice explicitly.
	m.Flags &^= dnsmsg.FlagRD
	if spec.rd {
		m.Flags |= dnsmsg.FlagRD
	}
	if spec.cd {
		m.Flags |= dnsmsg.FlagCD
	}
	if spec.edns {
		size := spec.udpSize
		if size == 0 {
			size = 1232 // DNS flag day 2020 recommendation
		}
		m.AddOPT(size, spec.do, 0, spec.version, spec.options)
	}
	raw, err := m.Pack()
	if err != nil {
		return nil, 0, err
	}
	return raw, id, nil
}

var idCounter uint32

func randomID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint16(b[:])
	}
	return uint16(atomic.AddUint32(&idCounter, 1))
}

// exchangeUDP sends a query over UDP and validates the response ID.
func (c *Client) exchangeUDP(spec querySpec) (*dnsmsg.Message, []byte, time.Duration, error) {
	raw, id, err := buildQuery(spec)
	if err != nil {
		return nil, nil, 0, err
	}
	respRaw, lat, err := c.QueryUDP(raw)
	if err != nil {
		return nil, nil, lat, err
	}
	m, err := dnsmsg.Unpack(respRaw)
	if err != nil {
		return nil, respRaw, lat, fmt.Errorf("malformed response: %w", err)
	}
	if m.ID != id {
		return m, respRaw, lat, fmt.Errorf("response ID %d does not match query ID %d (RFC 1035 §4.1.1)", m.ID, id)
	}
	return m, respRaw, lat, nil
}

// exchangeTCP sends a query over a fresh TCP connection.
func (c *Client) exchangeTCP(spec querySpec) (*dnsmsg.Message, []byte, time.Duration, error) {
	raw, id, err := buildQuery(spec)
	if err != nil {
		return nil, nil, 0, err
	}
	respRaw, lat, err := c.QueryTCP(raw)
	if err != nil {
		return nil, nil, lat, err
	}
	m, err := dnsmsg.Unpack(respRaw)
	if err != nil {
		return nil, respRaw, lat, fmt.Errorf("malformed response: %w", err)
	}
	if m.ID != id {
		return m, respRaw, lat, fmt.Errorf("response ID %d does not match query ID %d", m.ID, id)
	}
	return m, respRaw, lat, nil
}

// exchangeTLS performs a DoT exchange.
func (c *Client) exchangeTLS(spec querySpec) (*dnsmsg.Message, *TLSSession, error) {
	raw, id, err := buildQuery(spec)
	if err != nil {
		return nil, nil, err
	}
	sess, err := c.QueryTLS(raw)
	if err != nil {
		return nil, sess, err
	}
	m, err := dnsmsg.Unpack(sess.Response)
	if err != nil {
		return nil, sess, fmt.Errorf("malformed response: %w", err)
	}
	if m.ID != id {
		return m, sess, fmt.Errorf("response ID %d does not match query ID %d", m.ID, id)
	}
	return m, sess, nil
}

// exchangeDoH performs a DoH exchange. RFC 8484 recommends ID 0 for HTTP
// cache friendliness, so the query is packed with ID 0.
func (c *Client) exchangeDoH(spec querySpec, post bool) (*dnsmsg.Message, *DoHResult, error) {
	name := spec.name
	m, err := dnsmsg.NewQuery(0, name, spec.qtype)
	if err != nil {
		return nil, nil, err
	}
	m.Flags = 0
	if spec.rd {
		m.Flags |= dnsmsg.FlagRD
	}
	if spec.edns {
		size := spec.udpSize
		if size == 0 {
			size = 1232
		}
		m.AddOPT(size, spec.do, 0, 0, spec.options)
	}
	raw, err := m.Pack()
	if err != nil {
		return nil, nil, err
	}
	var res *DoHResult
	if post {
		res, err = c.QueryDoHPost(raw)
	} else {
		res, err = c.QueryDoHGet(raw)
	}
	if err != nil {
		return nil, res, err
	}
	msg, err := dnsmsg.Unpack(res.Response)
	if err != nil {
		return nil, res, fmt.Errorf("malformed DoH response: %w", err)
	}
	return msg, res, nil
}

// describeErr turns transport errors into a short, report-friendly string.
func describeErr(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if isNetErr(err, &ne) && ne.Timeout() {
		return "timeout: " + err.Error()
	}
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:157] + "..."
	}
	return msg
}

func isNetErr(err error, target *net.Error) bool {
	for err != nil {
		if ne, ok := err.(net.Error); ok {
			*target = ne
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// add is a convenience wrapper around Report.Add.
func add(r *Report, group, check, name string, status Status, required bool, detail, rfc string, lat time.Duration) {
	r.Add(Result{
		Group:     group,
		Check:     check,
		Name:      name,
		Status:    status,
		Required:  required,
		Detail:    detail,
		RFC:       rfc,
		Latency:   lat,
		LatencyMS: ms(lat),
		HasTime:   lat > 0,
	})
}

// collectLatency performs repeated queries over each transport so the report
// can show real latency distributions rather than a single sample. A transport
// that fails its first attempt is not retried: unreachable transports would
// otherwise cost one timeout per sample.
func collectLatency(r *Report, c *Client, name string, n int) {
	spec := querySpec{name: name, qtype: dnsmsg.TypeA, rd: true, edns: true}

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
		_, _, lat, err := c.exchangeUDP(spec)
		return lat, err
	})
	measure("TCP", func() (time.Duration, error) {
		_, _, lat, err := c.exchangeTCP(spec)
		return lat, err
	})
	measure("DoT", func() (time.Duration, error) {
		_, sess, err := c.exchangeTLS(spec)
		if err != nil {
			return 0, err
		}
		return sess.Latency, nil
	})
	measure("DoH", func() (time.Duration, error) {
		_, res, err := c.exchangeDoH(spec, true)
		if err != nil {
			return 0, err
		}
		return res.Latency, nil
	})
}
