// Package mockdns runs a small, RFC-friendly authoritative/recursive DNS
// server over UDP, TCP, DNS-over-TLS and DNS-over-HTTPS. It serves a fixed
// example zone and is used by the integration tests and by cmd/dns-mock for
// offline demos of the toolkit.
package mockdns

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/tsig"
)

const (
	classCH = 3
	bigTXT  = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur."
)

// Options configures the mock server.
type Options struct {
	Host  string // default 127.0.0.1
	Zone  string // default example.test
	UDP   bool
	TCP   bool
	DoT   bool
	DoH   bool
	Quiet bool
	// Faults makes the server misbehave on purpose.
	Faults Faults
	// Handler replaces the fixture zone, for example with Authority.Handle.
	Handler func(*dnsmsg.Message) *dnsmsg.Message
	// TSIG makes the server refuse queries that are not signed with the key.
	TSIG *tsig.Key
	// Ports default to 0 (ephemeral).
	UDPPort int
	TCPPort int
	DoTPort int
	DoHPort int
}

// Server is a running mock DNS server.
type Server struct {
	Zone string

	UDPAddr string
	TCPAddr string
	DoTAddr string
	DoHAddr string

	faults  Faults
	queries atomic.Uint64 // received, to spread the ones that are dropped
	tsig    *tsig.Key
	handler func(*dnsmsg.Message) *dnsmsg.Message

	cert       tls.Certificate
	CertPEM    []byte
	KeyPEM     []byte
	udpConn    net.PacketConn
	tcpLn      net.Listener
	dotLn      net.Listener
	dohLn      net.Listener
	httpServer *http.Server
	wg         sync.WaitGroup
	closeOnce  sync.Once
	closed     chan struct{}

	mu    sync.Mutex
	conns map[net.Conn]bool // open, over TCP and TLS
}

// listen opens the UDP and TCP sockets. When the system chooses the port, TCP
// uses the one of UDP, as DNS servers usually do. It is only known to be free for
// UDP, so if something else has it for TCP, another one is tried.
func listen(opts Options, listenTCP func(network, addr string) (net.Listener, error)) (net.PacketConn, net.Listener, error) {
	const attempts = 20
	for i := 1; ; i++ {
		var conn net.PacketConn
		var err error
		if opts.UDP {
			if conn, err = net.ListenPacket("udp", net.JoinHostPort(opts.Host, strconv.Itoa(opts.UDPPort))); err != nil {
				return nil, nil, fmt.Errorf("udp listen: %w", err)
			}
		}
		if !opts.TCP {
			return conn, nil, nil
		}
		port := opts.TCPPort
		if port == 0 && conn != nil {
			port = conn.LocalAddr().(*net.UDPAddr).Port
		}
		ln, err := listenTCP("tcp", net.JoinHostPort(opts.Host, strconv.Itoa(port)))
		if err == nil {
			return conn, ln, nil
		}
		if conn != nil {
			// Closed only on return, so that the next attempt gets another port.
			defer conn.Close()
		}
		if conn == nil || opts.UDPPort != 0 || opts.TCPPort != 0 || i == attempts {
			return nil, nil, fmt.Errorf("tcp listen: %w", err)
		}
	}
}

// Start launches the requested transports on ephemeral ports.
func Start(opts Options) (*Server, error) {
	if opts.Host == "" {
		opts.Host = "127.0.0.1"
	}
	if opts.Zone == "" {
		opts.Zone = "example.test"
	}
	if !opts.UDP && !opts.TCP && !opts.DoT && !opts.DoH {
		opts.UDP, opts.TCP, opts.DoT, opts.DoH = true, true, true, true
	}
	s := &Server{Zone: dnsmsg.Fqdn(opts.Zone), closed: make(chan struct{}),
		faults: opts.Faults, handler: opts.Handler, tsig: opts.TSIG}
	if s.handler == nil {
		s.handler = s.Handle
	}
	cert, certPEM, keyPEM, err := selfSignedCert()
	if err != nil {
		return nil, err
	}
	s.cert, s.CertPEM, s.KeyPEM = cert, certPEM, keyPEM

	cleanup := func() {
		if s.udpConn != nil {
			s.udpConn.Close()
		}
		for _, ln := range []net.Listener{s.tcpLn, s.dotLn, s.dohLn} {
			if ln != nil {
				ln.Close()
			}
		}
	}

	if s.udpConn, s.tcpLn, err = listen(opts, net.Listen); err != nil {
		return nil, err
	}
	if s.udpConn != nil {
		s.UDPAddr = s.udpConn.LocalAddr().String()
	}
	if s.tcpLn != nil {
		s.TCPAddr = s.tcpLn.Addr().String()
	}
	if opts.DoT {
		ln, err := net.Listen("tcp", net.JoinHostPort(opts.Host, fmt.Sprint(opts.DoTPort)))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("dot listen: %w", err)
		}
		tlsLn := tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"dot"},
			MinVersion:   tls.VersionTLS12,
		})
		s.dotLn = tlsLn
		s.DoTAddr = ln.Addr().String()
	}
	if opts.DoH {
		ln, err := net.Listen("tcp", net.JoinHostPort(opts.Host, fmt.Sprint(opts.DoHPort)))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("doh listen: %w", err)
		}
		tlsLn := tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS12,
		})
		s.dohLn = tlsLn
		s.DoHAddr = ln.Addr().String()
		mux := http.NewServeMux()
		mux.HandleFunc("/dns-query", s.handleDoH)
		s.httpServer = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       30 * time.Second, // as over TCP
		}
	}

	if s.udpConn != nil {
		s.wg.Add(1)
		go s.serveUDP()
	}
	if s.tcpLn != nil {
		s.wg.Add(1)
		go s.serveTCP(s.tcpLn)
	}
	if s.dotLn != nil {
		s.wg.Add(1)
		go s.serveTCP(s.dotLn)
	}
	if s.httpServer != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			_ = s.httpServer.Serve(s.dohLn)
		}()
	}
	return s, nil
}

// Stop shuts the server down.
func (s *Server) Stop() {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.mu.Lock()
		for c := range s.conns {
			if t, ok := c.(*tls.Conn); ok {
				c = t.NetConn() // closing the TLS session could wait for the client
			}
			c.Close() // clients may keep them open for long
		}
		s.mu.Unlock()
		if s.udpConn != nil {
			s.udpConn.Close()
		}
		for _, ln := range []net.Listener{s.tcpLn, s.dotLn, s.dohLn} {
			if ln != nil {
				ln.Close()
			}
		}
		if s.httpServer != nil {
			s.httpServer.Close()
		}
		s.wg.Wait()
	})
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		if s.drop() {
			continue
		}
		resp := s.process(raw, true)
		if resp == nil {
			continue
		}
		if s.faults.Delay == 0 {
			_, _ = s.udpConn.WriteTo(resp, addr)
			continue
		}
		s.wg.Add(1)
		go func() { // one late answer must not hold the others
			defer s.wg.Done()
			if s.wait() {
				_, _ = s.udpConn.WriteTo(resp, addr)
			}
		}()
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			time.Sleep(10 * time.Millisecond) // as when there are no file descriptors left
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer conn.Close()
			if !s.track(conn) {
				return
			}
			defer s.untrack(conn)
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			for {
				var l [2]byte
				if _, err := io.ReadFull(conn, l[:]); err != nil {
					return
				}
				n := int(l[0])<<8 | int(l[1])
				req := make([]byte, n)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				if s.drop() {
					continue
				}
				resp := s.process(req, false)
				if resp == nil || !s.wait() {
					return
				}
				out := make([]byte, 2+len(resp))
				out[0] = byte(len(resp) >> 8)
				out[1] = byte(len(resp))
				copy(out[2:], resp)
				if _, err := conn.Write(out); err != nil {
					return
				}
			}
		}()
	}
}

// track remembers conn, so that Stop closes it. It is false after Stop.
func (s *Server) track(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
		return false
	default:
	}
	if s.conns == nil {
		s.conns = map[net.Conn]bool{}
	}
	s.conns[conn] = true
	return true
}

func (s *Server) untrack(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, conn)
}

func (s *Server) handleDoH(w http.ResponseWriter, req *http.Request) {
	var raw []byte
	switch req.Method {
	case http.MethodPost:
		if ct := req.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/dns-message") {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, 65536))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		raw = body
	case http.MethodGet:
		enc := req.URL.Query().Get("dns")
		if enc == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		var err error
		raw, err = base64.RawURLEncoding.DecodeString(enc)
		if err != nil {
			http.Error(w, "invalid dns parameter", http.StatusBadRequest)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.drop() {
		select { // the client gives up first
		case <-req.Context().Done():
		case <-s.closed:
		}
		return
	}
	resp := s.process(raw, false)
	if !s.wait() {
		return
	}
	if resp == nil {
		http.Error(w, "malformed DNS message", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "max-age=30")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}

// process parses a request, handles it and returns a packed response. When udp
// is true the response honours the request's advertised EDNS buffer and sets
// TC if the full answer would not fit.
func (s *Server) process(raw []byte, udp bool) []byte {
	req, err := dnsmsg.Unpack(raw)
	if err != nil || req.QR() { // answering an answer could start a loop between two servers
		return nil
	}
	if s.tsig != nil {
		sign, ok := s.tsig.Server(req, time.Now())
		if !ok {
			resp := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | req.Flags&0x7800 | dnsmsg.RcodeNotAuth, Questions: req.Questions}
			packed, _ := resp.Pack()
			return packed
		}
		req.Additionals = req.Additionals[:len(req.Additionals)-1]
		packed, err := s.answer(req).Pack()
		if err != nil {
			return nil
		}
		return sign(packed)
	}
	resp := s.answer(req)
	if s.faults.RefuseTCP && !udp {
		refused := &dnsmsg.Message{ID: resp.ID, Flags: dnsmsg.FlagQR | req.Flags&(dnsmsg.FlagRD|0x7800) | dnsmsg.RcodeRefused, Questions: req.Questions}
		if opt, ok := resp.OPT(); ok {
			opt.TTL &= 0x00FFFFFF // the RCODE of resp continues here
			refused.Additionals = []dnsmsg.RR{opt}
		}
		resp = refused
	}
	packed, err := resp.Pack()
	if err != nil {
		return nil
	}
	if !udp || s.faults.Oversize {
		return packed
	}
	max := 512
	if opt, ok := req.OPT(); ok {
		if info, err := dnsmsg.ParseOPT(opt); err == nil && int(info.UDPSize) > max {
			max = int(info.UDPSize)
		}
	}
	if len(packed) <= max && !s.faults.Truncate {
		return packed
	}
	// Truncate: keep the header, question and OPT; drop records; set TC.
	trunc := &dnsmsg.Message{
		ID:        resp.ID,
		Flags:     resp.Flags | dnsmsg.FlagTC,
		Questions: resp.Questions,
	}
	if opt, ok := resp.OPT(); ok {
		trunc.Additionals = []dnsmsg.RR{opt}
	}
	out, err := trunc.Pack()
	if err != nil {
		return packed
	}
	return out
}

// Handle answers one DNS message according to the mock zone.
func (s *Server) Handle(req *dnsmsg.Message) *dnsmsg.Message {
	resp := &dnsmsg.Message{
		ID:        req.ID,
		Flags:     dnsmsg.FlagQR | dnsmsg.FlagRA | dnsmsg.FlagAA | (req.Flags & (dnsmsg.FlagRD | 0x7800)),
		Questions: req.Questions,
	}
	if len(req.Questions) != 1 {
		resp.Flags &^= dnsmsg.FlagAA
		resp.SetRcode(dnsmsg.RcodeFormErr)
		return resp
	}
	q := req.Questions[0]

	var reqOpt dnsmsg.OPTInfo
	hasEDNS := false
	if opt, ok := req.OPT(); ok {
		if info, err := dnsmsg.ParseOPT(opt); err == nil {
			reqOpt, hasEDNS = info, true
		}
	}
	addOPT := func() {
		if !hasEDNS {
			return
		}
		var opts []dnsmsg.EDNSOption
		if reqOpt.HasOption(dnsmsg.EDNSOptionNSID) {
			opts = append(opts, dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionNSID, Data: []byte("mockdns")})
		}
		if data, ok := reqOpt.Option(dnsmsg.EDNSOptionCookie); ok && len(data) == 8 {
			echo := append([]byte(nil), data...)
			echo = append(echo, []byte("MOCKCKY1")...)
			opts = append(opts, dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionCookie, Data: echo})
		}
		resp.AddOPT(1232, reqOpt.DO, 0, 0, opts)
	}

	// EDNS version negotiation: only version 0 is supported.
	if hasEDNS && reqOpt.Version != 0 {
		resp.Flags &^= dnsmsg.FlagAA
		resp.AddOPT(1232, reqOpt.DO, 1, 0, nil) // extended RCODE 1 => BADVERS (16)
		return resp
	}

	if q.Class == classCH {
		resp.Flags &^= dnsmsg.FlagAA
		resp.SetRcode(dnsmsg.RcodeRefused)
		addOPT()
		return resp
	}
	if q.Type == dnsmsg.TypeAXFR {
		resp.Flags &^= dnsmsg.FlagAA
		resp.SetRcode(dnsmsg.RcodeRefused)
		addOPT()
		return resp
	}

	zone := strings.ToLower(dnsmsg.Fqdn(s.Zone))
	name := strings.ToLower(dnsmsg.Fqdn(q.Name))
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		resp.Flags &^= dnsmsg.FlagAA
		resp.SetRcode(dnsmsg.RcodeRefused)
		addOPT()
		return resp
	}

	var answers []dnsmsg.RR
	exists := true
	switch name {
	case zone:
		answers = s.zoneAnswers(q.Type)
	case "www." + zone:
		if q.Type == dnsmsg.TypeA || q.Type == dnsmsg.TypeANY {
			answers = append(answers, rr(name, dnsmsg.TypeA, s.aData("192.0.2.20")))
		}
	case "alias." + zone:
		if q.Type == dnsmsg.TypeCNAME || q.Type == dnsmsg.TypeA || q.Type == dnsmsg.TypeANY {
			answers = append(answers, rr(name, dnsmsg.TypeCNAME, nameData("www."+zone)))
			if q.Type != dnsmsg.TypeCNAME {
				answers = append(answers, rr("www."+zone, dnsmsg.TypeA, s.aData("192.0.2.20")))
			}
		}
	case "_sip._tcp." + zone:
		if q.Type == dnsmsg.TypeSRV || q.Type == dnsmsg.TypeANY {
			answers = append(answers, rr(name, dnsmsg.TypeSRV,
				srvData(10, 60, 5060, "sip."+zone)))
		}
	case "mail." + zone:
		if q.Type == dnsmsg.TypeA || q.Type == dnsmsg.TypeANY {
			answers = append(answers, rr(name, dnsmsg.TypeA, s.aData("192.0.2.25")))
		}
	case "sip." + zone:
		if q.Type == dnsmsg.TypeA || q.Type == dnsmsg.TypeANY {
			answers = append(answers, rr(name, dnsmsg.TypeA, s.aData("192.0.2.30")))
		}
	case "signed." + zone:
		answers = signedAnswers(name, q.Type, reqOpt.DO)
	default:
		exists = false
	}

	if !exists {
		resp.Flags &^= dnsmsg.FlagAA
		resp.SetRcode(dnsmsg.RcodeNXDomain)
		resp.Authorities = append(resp.Authorities, s.soaRR())
		addOPT()
		return resp
	}
	resp.Answers = answers
	if len(answers) == 0 {
		// NODATA: NOERROR with SOA in authority (RFC 2308).
		resp.Authorities = append(resp.Authorities, s.soaRR())
	}
	addOPT()
	return resp
}

func (s *Server) zoneAnswers(qtype uint16) []dnsmsg.RR {
	zone := s.Zone
	switch qtype {
	case dnsmsg.TypeA:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeA, s.aData("192.0.2.10"))}
	case dnsmsg.TypeAAAA:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeAAAA, net.ParseIP("2001:db8::10").To16())}
	case dnsmsg.TypeNS:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeNS, nameData("ns1."+zone))}
	case dnsmsg.TypeSOA:
		return []dnsmsg.RR{s.soaRR()}
	case dnsmsg.TypeMX:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeMX, mxData(10, "mail."+zone))}
	case dnsmsg.TypeTXT:
		return []dnsmsg.RR{
			rr(zone, dnsmsg.TypeTXT, txtData("v=spf1 -all")),
			rr(zone, dnsmsg.TypeTXT, txtData(bigTXT, bigTXT)),
			rr(zone, dnsmsg.TypeTXT, txtData(bigTXT, bigTXT)),
		}
	case dnsmsg.TypeCAA:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeCAA, caaData(0, "issue", "letsencrypt.org"))}
	case dnsmsg.TypeHTTPS:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeHTTPS, svcbData(1, ".", [][2]interface{}{{uint16(1), []byte("\x02h2")}}))}
	case dnsmsg.TypeANY:
		return []dnsmsg.RR{rr(zone, dnsmsg.TypeHINFO, hinfoData("RFC8482", ""))}
	}
	return nil
}

// signedAnswers imitates a signed zone apex whose DNSKEY set does not fit in
// a 1232-byte UDP answer. Keys and signatures are filler, not valid crypto.
func signedAnswers(name string, qtype uint16, do bool) []dnsmsg.RR {
	var out []dnsmsg.RR
	switch qtype {
	case dnsmsg.TypeA:
		out = append(out, rr(name, dnsmsg.TypeA, []byte{192, 0, 2, 40}))
	case dnsmsg.TypeDNSKEY:
		for i := 0; i < 5; i++ {
			key := append([]byte{1, 1, 3, 8}, bytes.Repeat([]byte{byte(i + 1)}, 256)...)
			out = append(out, rr(name, dnsmsg.TypeDNSKEY, key))
		}
	}
	if do && len(out) > 0 {
		sig := make([]byte, 18)
		binary.BigEndian.PutUint16(sig[0:2], qtype)
		sig[2], sig[3] = 8, byte(strings.Count(name, ".")+1)
		binary.BigEndian.PutUint32(sig[4:8], 300)
		binary.BigEndian.PutUint32(sig[8:12], 1893456000)  // expiration: 2030-01-01
		binary.BigEndian.PutUint32(sig[12:16], 1704067200) // inception: 2024-01-01
		binary.BigEndian.PutUint16(sig[16:18], 12345)
		sig = append(sig, nameData(name)...)
		out = append(out, rr(name, dnsmsg.TypeRRSIG, append(sig, bytes.Repeat([]byte{0xAB}, 256)...)))
	}
	return out
}

func (s *Server) soaRR() dnsmsg.RR {
	zone := s.Zone
	return rr(zone, dnsmsg.TypeSOA, soaData("ns1."+zone, "hostmaster."+zone,
		2024010101, 7200, 3600, 1209600, 3600))
}

func (s *Server) aData(ip string) []byte { return net.ParseIP(ip).To4() }

func rr(name string, typ uint16, data []byte) dnsmsg.RR {
	return dnsmsg.RR{Name: name, Type: typ, Class: dnsmsg.ClassIN, TTL: 300, Data: data}
}

func nameData(name string) []byte {
	b, _ := dnsmsg.PackName(strings.TrimSuffix(name, "..")) // the zone may be the root
	return b
}

func txtData(strs ...string) []byte {
	var out []byte
	for _, s := range strs {
		// A TXT character-string is limited to 255 octets (RFC 1035 §3.3).
		for len(s) > 255 {
			out = append(out, 255)
			out = append(out, s[:255]...)
			s = s[255:]
		}
		out = append(out, byte(len(s)))
		out = append(out, s...)
	}
	return out
}

func mxData(pref uint16, host string) []byte {
	b := make([]byte, 2, 2+len(host)+2)
	binary.BigEndian.PutUint16(b, pref)
	b = append(b, nameData(host)...)
	return b
}

func srvData(prio, weight, port uint16, target string) []byte {
	b := make([]byte, 6, 6+len(target)+2)
	binary.BigEndian.PutUint16(b[0:2], prio)
	binary.BigEndian.PutUint16(b[2:4], weight)
	binary.BigEndian.PutUint16(b[4:6], port)
	b = append(b, nameData(target)...)
	return b
}

func caaData(flags byte, tag, value string) []byte {
	b := []byte{flags, byte(len(tag))}
	b = append(b, tag...)
	b = append(b, value...)
	return b
}

func hinfoData(cpu, os string) []byte {
	b := []byte{byte(len(cpu))}
	b = append(b, cpu...)
	b = append(b, byte(len(os)))
	b = append(b, os...)
	return b
}

func svcbData(priority uint16, target string, params [][2]interface{}) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, priority)
	b = append(b, nameData(target)...)
	for _, p := range params {
		key := p[0].(uint16)
		val := p[1].([]byte)
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], key)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
		b = append(b, hdr[:]...)
		b = append(b, val...)
	}
	return b
}

func soaData(mname, rname string, serial, refresh, retry, expire, minimum uint32) []byte {
	b := nameData(mname)
	b = append(b, nameData(rname)...)
	var nums [20]byte
	binary.BigEndian.PutUint32(nums[0:4], serial)
	binary.BigEndian.PutUint32(nums[4:8], refresh)
	binary.BigEndian.PutUint32(nums[8:12], retry)
	binary.BigEndian.PutUint32(nums[12:16], expire)
	binary.BigEndian.PutUint32(nums[16:20], minimum)
	return append(b, nums[:]...)
}

// selfSignedCert creates a short-lived ECDSA certificate for localhost and
// the mock host, returning PEM encodings for tooling that needs to trust it.
func selfSignedCert() (tls.Certificate, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "mockdns"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost", "mockdns.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, certPEM, keyPEM, nil
}
