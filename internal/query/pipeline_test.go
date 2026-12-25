package query

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
)

// One bad answer does not take the good ones with it.
func TestPipelineWithBadAnswers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		send := func(b []byte) { _, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)) }
		var ids [][]byte
		for range 4 {
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			raw := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(conn, raw); err != nil {
				return
			}
			ids = append(ids, raw)
		}
		stray := uint16(1)
		for taken := true; taken; {
			taken = false
			for _, raw := range ids {
				if binary.BigEndian.Uint16(raw) == stray {
					stray, taken = stray+1, true
				}
			}
		}
		for i, raw := range ids {
			raw[2] |= 0x80
			switch i {
			case 1: // cut
				raw = raw[:14]
			case 2: // never answered; another ID instead
				binary.BigEndian.PutUint16(raw, stray)
			}
			send(raw)
		}
	}()
	srv, err := answer.ParseServer("tcp://"+l.Addr().String(), time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	var qs []Query
	for _, n := range []string{"a.test", "b.test", "c.test", "d.test"} {
		qs = append(qs, Query{Name: n, Type: dnsmsg.TypeA})
	}
	replies, errs, order, err := Pipeline(srv, qs)
	if err != nil {
		t.Fatal(err)
	}
	if replies[0] == nil || replies[3] == nil || errs[0] != nil || errs[3] != nil || len(order) != 2 {
		t.Errorf("the good answers were lost: %v, %v, order %v", replies, errs, order)
	}
	if replies[1] != nil || errs[1] == nil || !strings.Contains(errs[1].Error(), "malformed") {
		t.Errorf("the cut answer: %v", errs[1])
	}
	if replies[2] != nil || errs[2] == nil || !strings.Contains(errs[2].Error(), "not expected") {
		t.Errorf("the missing answer: %v", errs[2])
	}
}
