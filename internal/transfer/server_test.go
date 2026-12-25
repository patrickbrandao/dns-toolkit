package transfer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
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

// A server that sends something now and then cannot hold the program forever.
func TestTransferHasATimeLimit(t *testing.T) {
	old := maxTime
	maxTime = -1
	defer func() { maxTime = old }()
	host := dnsmsg.RR{Name: "a.test", Type: dnsmsg.TypeA, Class: 1, Data: []byte{192, 0, 2, 1}}
	srv := serve(t, [][]dnsmsg.RR{{soa(1)}, {host}, {host}, {host}, {soa(1)}})
	if _, err := Run(srv, "test", dnsmsg.TypeAXFR, 0, nil); err == nil || !strings.Contains(err.Error(), "did not end") {
		t.Errorf("%v", err)
	}
}

// Transfers over TLS need version 1.3 (RFC 9103 section 7.2).
func TestTransferNeedsTLS13(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, max := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MaxVersion: max, NextProtos: []string{"dot"},
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if conn, err := l.Accept(); err == nil {
				_ = conn.(*tls.Conn).Handshake()
				conn.Close()
			}
		}()
		srv, err := answer.ParseServer("dot://"+l.Addr().String(), time.Second, true)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Run(srv, "test", dnsmsg.TypeAXFR, 0, nil)
		if refused := err != nil && strings.Contains(err.Error(), "RFC 9103"); refused != (max == tls.VersionTLS12) {
			t.Errorf("server up to %s: %v", tls.VersionName(max), err)
		}
		l.Close()
	}
}
