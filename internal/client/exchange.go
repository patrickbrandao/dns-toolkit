package client

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"dnstoolkit/internal/dnsmsg"
)

// ErrMalformed is wrapped by the errors about responses that cannot be parsed.
var ErrMalformed = errors.New("malformed response")

// QuerySpec describes one query to build.
type QuerySpec struct {
	Name    string
	Type    uint16
	Class   uint16 // default IN
	RD      bool
	EDNS    bool
	UDPSize uint16 // advertised EDNS buffer, default 1232
	DO      bool
	Version uint8  // EDNS version
	Z       uint16 // EDNS flags other than DO
	Options []dnsmsg.EDNSOption
	CaseMix bool // DNS 0x20 mixed-case QNAME
	CD      bool
	AD      bool // asks for the AD flag in the answer without DO (RFC 6840 section 5.7)
}

func (s QuerySpec) class() uint16 {
	if s.Class == 0 {
		return dnsmsg.ClassIN
	}
	return s.Class
}

// BuildQuery packs the spec and returns the wire bytes and the query ID.
func BuildQuery(spec QuerySpec) ([]byte, uint16, error) {
	name := spec.Name
	if spec.CaseMix {
		name = dnsmsg.ToggleCase(name)
	}
	id := randomID()
	m, err := dnsmsg.NewQuery(id, name, spec.Type)
	if err != nil {
		return nil, 0, err
	}
	m.Questions[0].Class = spec.class()
	// NewQuery defaults to RD=1; honour the caller's choice explicitly.
	m.Flags &^= dnsmsg.FlagRD
	if spec.RD {
		m.Flags |= dnsmsg.FlagRD
	}
	if spec.CD {
		m.Flags |= dnsmsg.FlagCD
	}
	if spec.AD {
		m.Flags |= dnsmsg.FlagAD
	}
	if spec.EDNS {
		size := spec.UDPSize
		if size == 0 {
			size = 1232 // DNS flag day 2020 recommendation
		}
		m.AddOPT(size, spec.DO, 0, spec.Version, spec.Options)
		m.Additionals[len(m.Additionals)-1].TTL |= uint32(spec.Z & 0x7FFF)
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

// ExchangeUDP sends a query over UDP and validates the response ID. The latency
// is that of the last attempt.
func (c *Client) ExchangeUDP(spec QuerySpec) (*dnsmsg.Message, []byte, time.Duration, error) {
	raw, id, err := BuildQuery(spec)
	if err != nil {
		return nil, nil, 0, err
	}
	respRaw, lat, err := c.QueryUDP(raw)
	for i := 0; i < c.UDPRetries && IsTimeout(err); i++ {
		c.Resent++
		respRaw, lat, err = c.QueryUDP(raw)
	}
	if err != nil {
		return nil, nil, lat, err
	}
	m, err := dnsmsg.Unpack(respRaw)
	if err != nil {
		return nil, respRaw, lat, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if m.ID != id {
		return m, respRaw, lat, fmt.Errorf("response ID %d does not match query ID %d (RFC 1035 §4.1.1)", m.ID, id)
	}
	return m, respRaw, lat, nil
}

// ExchangeTCP sends a query over a fresh TCP connection.
func (c *Client) ExchangeTCP(spec QuerySpec) (*dnsmsg.Message, []byte, time.Duration, error) {
	raw, id, err := BuildQuery(spec)
	if err != nil {
		return nil, nil, 0, err
	}
	respRaw, lat, err := c.QueryTCP(raw)
	if err != nil {
		return nil, nil, lat, err
	}
	m, err := dnsmsg.Unpack(respRaw)
	if err != nil {
		return nil, respRaw, lat, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if m.ID != id {
		return m, respRaw, lat, fmt.Errorf("response ID %d does not match query ID %d", m.ID, id)
	}
	return m, respRaw, lat, nil
}

// ExchangeTLS performs a DoT exchange.
func (c *Client) ExchangeTLS(spec QuerySpec) (*dnsmsg.Message, *TLSSession, error) {
	raw, id, err := BuildQuery(spec)
	if err != nil {
		return nil, nil, err
	}
	sess, err := c.QueryTLS(raw)
	if err != nil {
		return nil, sess, err
	}
	m, err := dnsmsg.Unpack(sess.Response)
	if err != nil {
		return nil, sess, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if m.ID != id {
		return m, sess, fmt.Errorf("response ID %d does not match query ID %d", m.ID, id)
	}
	return m, sess, nil
}

// ExchangeDoH performs a DoH exchange. RFC 8484 recommends ID 0 for HTTP
// cache friendliness, so the query is packed with ID 0.
func (c *Client) ExchangeDoH(spec QuerySpec, post bool) (*dnsmsg.Message, *DoHResult, error) {
	raw, _, err := BuildQuery(spec)
	if err != nil {
		return nil, nil, err
	}
	raw[0], raw[1] = 0, 0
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
		return nil, res, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return msg, res, nil
}

// Clean makes text from the network safe to print.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// DescribeErr turns transport errors into a short, report-friendly string.
// Errors of TLS and HTTP may quote the server, so the text is cleaned.
func DescribeErr(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if isNetErr(err, &ne) && ne.Timeout() {
		return "timeout: " + Clean(err.Error())
	}
	msg := Clean(err.Error())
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

// Transports lists the names accepted by Exchange.
var Transports = []string{"udp", "tcp", "dot", "doh"}

// Exchange sends spec over the named transport. A truncated UDP answer is
// retried over TCP, and the latency then covers both exchanges.
func (c *Client) Exchange(transport string, spec QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	switch transport {
	case "udp":
		m, _, lat, err := c.ExchangeUDP(spec)
		if err != nil || !m.TC() {
			return m, lat, err
		}
		tm, _, tlat, err := c.ExchangeTCP(spec)
		if err != nil {
			return nil, lat + tlat, fmt.Errorf("truncated over UDP and TCP retry failed: %w", err)
		}
		return tm, lat + tlat, nil
	case "tcp":
		m, _, lat, err := c.ExchangeTCP(spec)
		return m, lat, err
	case "dot":
		m, sess, err := c.ExchangeTLS(spec)
		if sess == nil {
			return m, 0, err
		}
		return m, sess.Latency, err
	case "doh":
		if c.DoHURL == "" {
			withURL := *c
			withURL.DoHURL = DoHURL(c.Server, 443)
			c = &withURL
		}
		m, res, err := c.ExchangeDoH(spec, true)
		if res == nil {
			return m, 0, err
		}
		return m, res.Latency, err
	}
	return nil, 0, fmt.Errorf("unknown transport %q", transport)
}

// RefusesEDNS reports the answer that RFC 6891 §7 asks of a server without EDNS.
func RefusesEDNS(m *dnsmsg.Message) bool {
	_, opt := m.OPT()
	return !opt && (m.Rcode() == dnsmsg.RcodeFormErr || m.Rcode() == dnsmsg.RcodeNotImp)
}

// AskOrdinary sends spec with ask and, if the server refuses EDNS, which is
// optional, sends it again without it. noEDNS says that the response, and its
// latency, are of that second query. Queries that need EDNS are sent once. So are
// the ones without answer: asking again would hide losses and double the wait.
func AskOrdinary(spec QuerySpec, ask func(QuerySpec) (*dnsmsg.Message, time.Duration, error)) (m *dnsmsg.Message, lat time.Duration, noEDNS bool, err error) {
	m, lat, err = ask(spec)
	if err != nil || !spec.EDNS || spec.DO || len(spec.Options) > 0 || !RefusesEDNS(m) {
		return m, lat, false, err
	}
	spec.EDNS = false
	m, lat, err = ask(spec)
	return m, lat, true, err
}

// IsTimeout reports whether err is a network timeout.
func IsTimeout(err error) bool {
	var ne net.Error
	return isNetErr(err, &ne) && ne.Timeout()
}
