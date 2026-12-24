package transfer

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
)

// serve answers one query with the given messages and closes the connection.
func serve(t *testing.T, messages [][]dnsmsg.RR) answer.Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		q, err := dnsmsg.Unpack(req)
		if err != nil {
			return
		}
		for _, rrs := range messages {
			raw, err := (&dnsmsg.Message{ID: q.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagAA, Questions: q.Questions, Answers: rrs}).Pack()
			if err != nil {
				return
			}
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...))
		}
	}()
	srv, err := answer.ParseServer(l.Addr().String(), time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}
