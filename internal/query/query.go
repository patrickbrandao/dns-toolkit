// Package query builds DNS messages with full control over the header, EDNS
// and TSIG, sends them and describes the answers. The simpler client.QuerySpec
// is enough for tools that only ask ordinary questions.
package query

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/tsig"
)

// Query is one message to send.
type Query struct {
	Name   string
	Type   uint16
	Class  uint16 // default IN
	Opcode int
	Flags  uint16 // RD, AD, CD, AA...
	NoEDNS bool
	OPT    dnsmsg.OPTInfo // UDPSize defaults to 1232
	PadTo  int            // pad the message to a multiple of this (RFC 8467)
	Serial uint32         // of the client's copy, for IXFR
	Extra  []dnsmsg.RR    // answer section, for NOTIFY
	Key    *tsig.Key
}

// Build packs the message. mac is the TSIG, needed to verify the answer.
func (q Query) Build() (raw []byte, mac []byte, err error) {
	m, err := dnsmsg.NewQuery(NewID(), q.Name, q.Type)
	if err != nil {
		return nil, nil, err
	}
	m.Flags = q.Flags&^0x7800 | uint16(q.Opcode&0xF)<<11
	if q.Class != 0 {
		m.Questions[0].Class = q.Class
	}
	m.Answers = q.Extra
	if q.Type == dnsmsg.TypeIXFR {
		soa := append([]byte{0, 0}, binary.BigEndian.AppendUint32(nil, q.Serial)...)
		m.Authorities = []dnsmsg.RR{{Name: q.Name, Type: dnsmsg.TypeSOA, Class: dnsmsg.ClassIN, Data: append(soa, make([]byte, 16)...)}}
	}
	if !q.NoEDNS {
		addOPT := func(options []dnsmsg.EDNSOption) {
			size := q.OPT.UDPSize
			if size == 0 {
				size = 1232
			}
			m.Additionals = nil
			m.AddOPT(size, q.OPT.DO, q.OPT.ExtRcode, q.OPT.Version, options)
			m.Additionals[0].TTL |= uint32(q.OPT.Z)
		}
		addOPT(q.OPT.Options)
		if q.PadTo > 0 {
			raw, err := m.Pack()
			if err != nil {
				return nil, nil, err
			}
			pad := (q.PadTo - (len(raw)+4)%q.PadTo) % q.PadTo
			addOPT(append(append([]dnsmsg.EDNSOption(nil), q.OPT.Options...),
				dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionPadding, Data: make([]byte, pad)}))
		}
	}
	if raw, err = m.Pack(); err != nil {
		return nil, nil, err
	}
	if q.Key != nil {
		raw, mac = q.Key.Sign(raw, nil, time.Now())
	}
	return raw, mac, nil
}

// NewID returns a random message ID.
func NewID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// Reply is what came back.
type Reply struct {
	Msg       *dnsmsg.Message
	Transport string // the one that brought Msg
	Retried   bool   // truncated over UDP and asked again over TCP
	Latency   time.Duration
	TLS       *tls.ConnectionState
	HTTP      string // version and status, for DoH
	TSIG      error  // why the TSIG of the answer is not good; only with a key
}

// Options changes how a message is sent.
type Options struct {
	Tries    int  // over UDP, default 2
	KeepTC   bool // accept truncated answers
	DoHGet   bool
	Key      *tsig.Key
	QueryMAC []byte
}

// Send sends raw to srv and waits for the answer to it.
func Send(srv answer.Server, raw []byte, opt Options) (*Reply, error) {
	r := &Reply{Transport: srv.Transport}
	c := srv.Client
	var resp []byte
	var err error
	overTCP := func(dial func() (*client.TCPConn, error)) error {
		start := time.Now()
		conn, err := dial()
		if err != nil {
			r.Latency += time.Since(start)
			return err
		}
		defer conn.Close()
		r.TLS = conn.TLSState()
		resp, err = conn.Exchange(raw)
		r.Latency += time.Since(start)
		return err
	}
	dialTCP := func() (*client.TCPConn, error) { conn, _, err := c.DialTCP(); return conn, err }
	want := raw[:2]
	switch srv.Transport {
	case "tcp":
		err = overTCP(dialTCP)
	case "dot":
		err = overTCP(c.DialTLS)
	case "doh":
		if c.DoHURL == "" {
			c.DoHURL = client.DoHURL(c.Server, 443)
		}
		// ID 0 lets HTTP caches work (RFC 8484 section 4.1), except that a
		// signed message cannot be changed.
		if opt.Key == nil {
			raw = append([]byte{0, 0}, raw[2:]...)
			want = raw[:2]
		}
		send := c.QueryDoHPost
		if opt.DoHGet {
			send = c.QueryDoHGet
		}
		var res *client.DoHResult
		res, err = send(raw)
		r.Latency, resp, r.TLS = res.Latency, res.Response, res.TLS
		if res.Status != 0 {
			r.HTTP = fmt.Sprintf("%s %s, status %d", res.Proto, res.Method, res.Status)
		}
	default:
		tries := opt.Tries
		if tries < 1 {
			tries = 2
		}
		for i := 0; i < tries; i++ {
			if resp, r.Latency, err = c.QueryUDP(raw); !client.IsTimeout(err) {
				break
			}
		}
		if err == nil && len(resp) > 2 && resp[2]&2 != 0 && !opt.KeepTC {
			r.Transport, r.Retried = "tcp", true
			if err = overTCP(dialTCP); err != nil {
				err = fmt.Errorf("truncated over UDP and TCP retry failed: %w", err)
			}
		}
	}
	if err != nil {
		return r, err
	}
	if r.Msg, err = dnsmsg.Unpack(resp); err != nil {
		return r, fmt.Errorf("%w: %w", client.ErrMalformed, err)
	}
	switch {
	case r.Msg.ID != binary.BigEndian.Uint16(want):
		return r, fmt.Errorf("response ID %d does not match query ID %d (RFC 1035 §4.1.1)", r.Msg.ID, binary.BigEndian.Uint16(want))
	case !r.Msg.QR():
		return r, errors.New("the answer does not have the QR bit")
	}
	if opt.Key != nil {
		r.TSIG = tsig.NewVerifier(opt.Key, opt.QueryMAC).Check(r.Msg, time.Now())
	}
	return r, nil
}

// Do builds and sends q.
func Do(srv answer.Server, q Query, opt Options) (*Reply, error) {
	raw, mac, err := q.Build()
	if err != nil {
		return &Reply{}, err
	}
	opt.Key, opt.QueryMAC = q.Key, mac
	return Send(srv, raw, opt)
}

// SubnetOption encodes EDNS Client Subnet (RFC 7871).
func SubnetOption(prefix netip.Prefix) dnsmsg.EDNSOption {
	family := uint16(1)
	if prefix.Addr().Is6() {
		family = 2
	}
	data := binary.BigEndian.AppendUint16(nil, family)
	data = append(data, byte(prefix.Bits()), 0)
	addr := prefix.Masked().Addr().AsSlice()
	return dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionSubnet, Data: append(data, addr[:(prefix.Bits()+7)/8]...)}
}

// ParseSubnet reads an address or prefix; an address alone means the /24 or
// /56 that resolvers usually send (RFC 7871 section 11.1).
func ParseSubnet(s string) (netip.Prefix, error) {
	if s == "0" {
		s = "0.0.0.0/0"
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid subnet %q", s)
		}
		if a.Is4() {
			return a.Prefix(24)
		}
		return a.Prefix(56)
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("invalid subnet %q", s)
	}
	return p, nil
}

// ReverseName is the name whose PTR record describes addr.
func ReverseName(addr netip.Addr) string {
	var sb strings.Builder
	b := addr.Unmap().AsSlice()
	for i := len(b) - 1; i >= 0; i-- {
		if len(b) == 4 {
			fmt.Fprintf(&sb, "%d.", b[i])
		} else {
			fmt.Fprintf(&sb, "%x.%x.", b[i]&15, b[i]>>4)
		}
	}
	if len(b) == 4 {
		return sb.String() + "in-addr.arpa"
	}
	return sb.String() + "ip6.arpa"
}

// ParseOption reads "code" or "code:hex".
func ParseOption(s string) (dnsmsg.EDNSOption, error) {
	code, data, _ := strings.Cut(s, ":")
	n, err := strconv.ParseUint(code, 10, 16)
	if err != nil {
		return dnsmsg.EDNSOption{}, fmt.Errorf("invalid EDNS option %q: use code or code:hex", s)
	}
	raw, err := hex.DecodeString(data)
	if err != nil {
		return dnsmsg.EDNSOption{}, fmt.Errorf("invalid EDNS option %q: %w", s, err)
	}
	return dnsmsg.EDNSOption{Code: uint16(n), Data: raw}, nil
}

var optionNames = map[uint16]string{
	1: "LLQ", 2: "UL", 3: "NSID", 5: "DAU", 6: "DHU", 7: "N3U", 8: "CLIENT-SUBNET", 9: "EXPIRE", 10: "COOKIE",
	11: "TCP-KEEPALIVE", 12: "PADDING", 13: "CHAIN", 14: "KEY-TAG", 15: "EDE", 18: "REPORT-CHANNEL", 19: "ZONEVERSION",
}

// edeText has the codes of the IANA registry (RFC 8914 and later).
var edeText = []string{"Other Error", "Unsupported DNSKEY Algorithm", "Unsupported DS Digest Type", "Stale Answer", "Forged Answer",
	"DNSSEC Indeterminate", "DNSSEC Bogus", "Signature Expired", "Signature Not Yet Valid", "DNSKEY Missing", "RRSIGs Missing",
	"No Zone Key Bit Set", "NSEC Missing", "Cached Error", "Not Ready", "Blocked", "Censored", "Filtered", "Prohibited",
	"Stale NXDomain Answer", "Not Authoritative", "Not Supported", "No Reachable Authority", "Network Error", "Invalid Data",
	"Signature Expired before Valid", "Too Early", "Unsupported NSEC3 Iterations Value", "Unable to conform to policy", "Synthesized"}

// OptionText describes an EDNS option received from a server.
func OptionText(o dnsmsg.EDNSOption) (name, text string) {
	name = optionNames[o.Code]
	if name == "" {
		name = "OPT" + strconv.Itoa(int(o.Code))
	}
	d := o.Data
	text = strings.ToUpper(hex.EncodeToString(d))
	switch {
	case o.Code == dnsmsg.EDNSOptionNSID && printable(d):
		text += fmt.Sprintf(" (%q)", d)
	case o.Code == dnsmsg.EDNSOptionSubnet && len(d) >= 4:
		size := 4
		if d[1] == 2 {
			size = 16
		}
		if len(d)-4 <= size {
			a, _ := netip.AddrFromSlice(append(append([]byte(nil), d[4:]...), make([]byte, size-(len(d)-4))...))
			text = fmt.Sprintf("%s/%d/%d", a, d[2], d[3])
		}
	case o.Code == dnsmsg.EDNSOptionExpire && len(d) == 4:
		text = fmt.Sprintf("%d s", binary.BigEndian.Uint32(d))
	case o.Code == dnsmsg.EDNSOptionTCPKeep && len(d) == 2:
		text = fmt.Sprintf("%.1f s", float64(binary.BigEndian.Uint16(d))/10)
	case o.Code == dnsmsg.EDNSOptionPadding:
		text = fmt.Sprintf("%d bytes", len(d))
	case o.Code == dnsmsg.EDNSOptionEDE && len(d) >= 2:
		code := int(binary.BigEndian.Uint16(d))
		text = strconv.Itoa(code)
		if code < len(edeText) {
			text += " (" + edeText[code] + ")"
		}
		if len(d) > 2 {
			text += fmt.Sprintf(": %q", d[2:])
		}
	}
	return name, text
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 32 || c > 126 {
			return false
		}
	}
	return len(b) > 0
}
