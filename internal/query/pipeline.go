package query

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/tsig"
)

// Pipeline sends all queries over one TCP or TLS connection without waiting
// for the answers, which may come in another order (RFC 7766 section 6.2.1.1).
// The order in which they came is returned too.
func Pipeline(srv answer.Server, qs []Query) (replies []*Reply, errs []error, order []int, err error) {
	replies, errs = make([]*Reply, len(qs)), make([]error, len(qs))
	raws, macs, byID := make([][]byte, len(qs)), make([][]byte, len(qs)), map[uint16]int{}
	for i, q := range qs {
		for tries := 0; ; tries++ { // the IDs must be different from each other
			if raws[i], macs[i], err = q.Build(); err != nil {
				return nil, nil, nil, err
			}
			id := binary.BigEndian.Uint16(raws[i])
			if _, taken := byID[id]; !taken {
				byID[id] = i
				break
			}
			if tries > 1000 {
				return nil, nil, nil, errors.New("too many queries for one connection")
			}
		}
	}
	c := srv.Client
	var conn *client.TCPConn
	switch srv.Transport {
	case "tcp":
		conn, _, err = c.DialTCP()
	case "dot":
		conn, err = c.DialTLS()
	default:
		err = errors.New("queries can only be pipelined over tcp:// and dot://")
	}
	if err != nil {
		return nil, nil, nil, err
	}
	defer conn.Close()
	start := time.Now()
	sent := make(chan error, 1)
	go func() {
		for _, raw := range raws {
			if err := conn.Send(raw); err != nil {
				sent <- err
				return
			}
		}
		sent <- nil
	}()
	strays := 0 // answers to nothing that was asked
	for left := len(qs); left > 0; {
		resp, rerr := conn.Receive()
		if rerr == nil && strays > len(qs) {
			rerr = errors.New("too many answers with an ID that was not expected")
		}
		if rerr != nil {
			for i := range qs {
				if replies[i] == nil && errs[i] == nil {
					errs[i] = fmt.Errorf("the connection ended after %d answers: %w", len(order), rerr)
					if strays > 0 {
						errs[i] = fmt.Errorf("%w (%d answers had an ID that was not expected)", errs[i], strays)
					}
				}
			}
			break
		}
		// A bad answer says nothing about the others.
		i, ok := 0, false
		if len(resp) >= 2 {
			i, ok = byID[binary.BigEndian.Uint16(resp)]
		}
		if !ok || replies[i] != nil || errs[i] != nil {
			strays++
			continue
		}
		left--
		m, uerr := dnsmsg.Unpack(resp)
		if uerr != nil {
			errs[i] = fmt.Errorf("%w: %w", client.ErrMalformed, uerr)
			continue
		}
		replies[i] = &Reply{Msg: m, Transport: srv.Transport, Latency: time.Since(start), TLS: conn.TLSState()}
		if qs[i].Key != nil {
			replies[i].TSIG = tsig.NewVerifier(qs[i].Key, macs[i]).Check(m, time.Now())
		}
		order = append(order, i)
	}
	conn.Close()
	<-sent
	return replies, errs, order, nil
}
