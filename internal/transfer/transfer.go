// Package transfer copies zones with AXFR (RFC 5936) and IXFR (RFC 1995).
package transfer

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/tsig"
)

// Kinds of answer to a transfer request.
const (
	Full        = "full"        // the whole zone
	Incremental = "incremental" // differences since the client's serial
	Current     = "up-to-date"  // the client's copy is already the latest
)

// Result is a finished transfer. The RDATA of Records is not compressed.
type Result struct {
	Kind     string
	Serial   uint32
	Records  []dnsmsg.RR // in the order they came, with the SOA at both ends
	Messages int
	Bytes    int
	Duration time.Duration
}

// RefusedError is an answer with an error code.
type RefusedError struct{ Rcode string }

func (e *RefusedError) Error() string { return "the server answered " + e.Rcode }

// Limits that stop transfers that do not end.
const (
	MaxRecords = 5_000_000
	MaxBytes   = 1 << 30
)

// maxTime is for the whole transfer. The timeout of the connection is for each
// message, and a server could send one now and then forever.
var maxTime = time.Hour

// Run asks srv for zone over TCP, or over TLS (RFC 9103) when the server's
// transport is dot. typ is AXFR or IXFR, the latter with the serial of the
// client's copy.
func Run(srv answer.Server, zone string, typ uint16, serial uint32, key *tsig.Key) (*Result, error) {
	raw, mac, err := query.Query{Name: zone, Type: typ, Serial: serial, NoEDNS: true, Key: key}.Build()
	if err != nil {
		return nil, err
	}
	start := time.Now()
	var conn *client.TCPConn
	switch srv.Transport {
	case "dot":
		c := srv.Client
		c.MinTLS = tls.VersionTLS13 // RFC 9103 section 7.2
		if conn, err = c.DialTLS(); err != nil && strings.Contains(err.Error(), "protocol version") {
			err = fmt.Errorf("the server does not offer TLS 1.3, which zone transfers need (RFC 9103 section 7.2): %w", err)
		}
	case "doh":
		return nil, errors.New("zone transfers do not work over DoH")
	default:
		conn, _, err = srv.Client.DialTCP()
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.Send(raw); err != nil {
		return nil, err
	}
	var verifier *tsig.Verifier
	if key != nil {
		verifier = tsig.NewVerifier(key, mac)
	}
	res := &Result{}
	end := ending{asked: typ, have: serial}
	for !end.done {
		resp, err := conn.Receive()
		if err != nil {
			if res.Messages > 0 {
				err = fmt.Errorf("the transfer stopped after %d records: %w", len(res.Records), err)
			}
			return nil, err
		}
		m, err := dnsmsg.UnpackLimit(resp, 65535)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", client.ErrMalformed, err)
		}
		if !bytes.Equal(resp[:2], raw[:2]) || !m.QR() {
			return nil, errors.New("the answer does not match the request")
		}
		if verifier != nil {
			if err := verifier.Check(m, time.Now()); err != nil && (err != tsig.ErrUnsigned || m.Rcode() == dnsmsg.RcodeNoError) {
				return nil, err
			}
		}
		if m.ExtRcode() != dnsmsg.RcodeNoError {
			return nil, &RefusedError{m.ExtendedRcodeName()}
		}
		if len(m.Answers) == 0 {
			return nil, errors.New("the answer has no records")
		}
		res.Messages++
		res.Bytes += len(resp)
		for _, rr := range m.Answers {
			if rr.Data, err = m.Expand(rr); err != nil {
				return nil, fmt.Errorf("%s %s: %w", rr.Name, dnsmsg.TypeName(rr.Type), err)
			}
			if err := end.next(rr); err != nil {
				return nil, err
			}
			res.Records = append(res.Records, rr)
		}
		switch {
		case len(res.Records) > MaxRecords:
			return nil, fmt.Errorf("more than %d records", MaxRecords)
		case res.Bytes > MaxBytes:
			return nil, fmt.Errorf("more than %d MiB", MaxBytes>>20)
		case time.Since(start) > maxTime:
			return nil, fmt.Errorf("the transfer did not end in %s, after %d records", maxTime, len(res.Records))
		}
		end.message()
	}
	if verifier != nil {
		if err := verifier.Finish(); err != nil {
			return nil, err
		}
	}
	res.Kind, res.Serial, res.Duration = end.kind, end.serial, time.Since(start)
	return res, nil
}

// ending finds out where the transfer ends: at the second SOA of a full one,
// or at the third SOA with the new serial of an incremental one.
type ending struct {
	asked  uint16
	have   uint32
	serial uint32
	n      int // records so far
	latest int // SOA records with the new serial
	kind   string
	done   bool
}

func serialOf(rr dnsmsg.RR) uint32 {
	if len(rr.Data) < 20 {
		return 0
	}
	return binary.BigEndian.Uint32(rr.Data[len(rr.Data)-20:])
}

func (e *ending) next(rr dnsmsg.RR) error {
	isSOA := rr.Type == dnsmsg.TypeSOA
	switch {
	case e.done:
		return errors.New("there are records after the end of the transfer")
	case e.n == 0:
		if !isSOA {
			return errors.New("the transfer does not start with the SOA")
		}
		e.serial = serialOf(rr)
		e.latest = 1
	case e.n == 1 && e.asked == dnsmsg.TypeIXFR && isSOA && serialOf(rr) != e.serial:
		e.kind = Incremental
	case isSOA && serialOf(rr) == e.serial:
		e.latest++
		if e.kind == "" {
			e.kind = Full
		}
		e.done = e.kind == Full || e.latest == 3
	case e.n == 1:
		e.kind = Full
	}
	e.n++
	return nil
}

// message is called after each message: a lone SOA in the first one means
// that there is nothing newer.
func (e *ending) message() {
	if e.n == 1 && e.asked == dnsmsg.TypeIXFR && int32(e.serial-e.have) <= 0 {
		e.kind, e.done = Current, true
	}
}
