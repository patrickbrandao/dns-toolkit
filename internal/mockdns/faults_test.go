package mockdns

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
)

func TestParseFaults(t *testing.T) {
	f, err := ParseFaults("drop=20%, delay=50ms,servfail")
	if want := (Faults{Drop: 20, Delay: 50 * time.Millisecond, Rcode: dnsmsg.RcodeServFail}); err != nil || f != want {
		t.Errorf("got %+v, %v", f, err)
	}
	if f, err := ParseFaults(""); err != nil || f != (Faults{}) {
		t.Errorf("empty: %+v, %v", f, err)
	}
	for _, bad := range []string{"nope", "drop=0", "drop=101", "drop=x", "delay", "delay=1h", "delay=-1s", "servfail=1",
		"servfail,refused", "truncate,oversize", "drop,,delay=1s"} {
		if f, err := ParseFaults(bad); err == nil {
			t.Errorf("%q was accepted: %+v", bad, f)
		}
	}
	// Every documented name works and does something.
	for _, n := range FaultNames {
		name, _, _ := strings.Cut(n[0], "[")
		name = strings.Replace(name, "<duration>", "1s", 1)
		if f, err := ParseFaults(name); err != nil || f == (Faults{}) {
			t.Errorf("%q: %+v, %v", name, f, err)
		}
	}
}

// startFaulty returns a client of a server with the faults.
func startFaulty(t *testing.T, faults string, timeout time.Duration) *client.Client {
	t.Helper()
	f, err := ParseFaults(faults)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Start(Options{Faults: f})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	port := func(addr string) int {
		_, p, _ := net.SplitHostPort(addr)
		n, _ := strconv.Atoi(p)
		return n
	}
	return &client.Client{Server: "127.0.0.1", Port: port(s.UDPAddr), TLSPort: port(s.DoTAddr),
		DoHURL: "https://" + s.DoHAddr + "/dns-query", Insecure: true, Timeout: timeout}
}

var www = client.QuerySpec{Name: "www.example.test", Type: dnsmsg.TypeA, RD: true, EDNS: true}

func TestFaultsOnEveryTransport(t *testing.T) {
	servfail := startFaulty(t, "servfail", 3*time.Second)
	slow := startFaulty(t, "delay=60ms", 3*time.Second)
	silent := startFaulty(t, "drop", 100*time.Millisecond)
	for _, tr := range client.Transports {
		if m, _, err := servfail.Exchange(tr, www); err != nil || m.ExtRcode() != dnsmsg.RcodeServFail {
			t.Errorf("%s servfail: %v, %v", tr, m, err)
		}
		if _, lat, err := slow.Exchange(tr, www); err != nil || lat < 60*time.Millisecond {
			t.Errorf("%s delay: %s, %v", tr, lat, err)
		}
		if _, _, err := silent.Exchange(tr, www); !client.IsTimeout(err) {
			t.Errorf("%s drop: %v", tr, err)
		}
	}
}

func TestDropShareIsExact(t *testing.T) {
	for _, share := range []int{1, 10, 33, 100} {
		s, lost := &Server{faults: Faults{Drop: share}}, 0
		for i := 0; i < 1000; i++ {
			if s.drop() {
				lost++
			}
		}
		if lost != share*10 {
			t.Errorf("drop=%d lost %d of 1000", share, lost)
		}
	}
}

func TestMessageFaults(t *testing.T) {
	ask := func(faults string, spec client.QuerySpec) (*dnsmsg.Message, []byte, error) {
		m, raw, _, err := startFaulty(t, faults, 3*time.Second).ExchangeUDP(spec)
		return m, raw, err
	}
	big := client.QuerySpec{Name: "example.test", Type: dnsmsg.TypeTXT, RD: true, EDNS: true, UDPSize: 512}
	if m, _, err := ask("truncate", www); err != nil || !m.TC() || len(m.Answers) != 0 {
		t.Errorf("truncate: %v, %v", m, err)
	}
	if m, raw, err := ask("oversize", big); err != nil || m.TC() || len(raw) <= 512 {
		t.Errorf("oversize: %v, %d bytes, %v", m, len(raw), err)
	}
	if _, _, err := ask("wrong-id", www); err == nil || !strings.Contains(err.Error(), "ID") {
		t.Errorf("wrong-id: %v", err)
	}
	if m, _, err := ask("badvers", www); err != nil || m.ExtRcode() != dnsmsg.RcodeBadVers {
		t.Errorf("badvers: %v, %v", m, err)
	}
	if m, _, err := ask("refused", www); err != nil || m.ExtRcode() != dnsmsg.RcodeRefused {
		t.Errorf("refused: %v, %v", m, err)
	}
	if m, _, err := ask("no-edns", www); err != nil || len(m.Answers) != 1 || len(m.Additionals) != 0 {
		t.Errorf("no-edns: %v, %v", m, err)
	}
}

// Answering an answer would let two servers talk forever.
func TestAnswersAreIgnored(t *testing.T) {
	a, err := NewAuthority(Zone{Name: "example.test", Records: "@ SOA ns.example.test h.example.test 1 2 1 9 1\nwww.example.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, handler := range map[string]func(*dnsmsg.Message) *dnsmsg.Message{"mock": nil, "zones": a.Handle} {
		s, err := Start(Options{UDP: true, TCP: true, DoH: true, Handler: handler})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Stop)
		m, err := dnsmsg.NewQuery(7, "www.example.test", dnsmsg.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		question, _ := m.Pack()
		m.Flags |= dnsmsg.FlagQR
		reply, _ := m.Pack()

		conn, err := net.Dial("udp", s.UDPAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		buf := make([]byte, 1500)
		for _, tc := range []struct {
			raw    []byte
			answer bool
		}{{reply, false}, {question, true}} {
			_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = conn.Write(tc.raw)
			if _, err := conn.Read(buf); (err == nil) != tc.answer {
				t.Errorf("%s, UDP: answered %v, want %v", name, err == nil, tc.answer)
			}
		}

		stream, err := net.Dial("tcp", s.TCPAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = stream.Write(append([]byte{0, byte(len(reply))}, reply...))
		if n, err := stream.Read(buf); err != io.EOF {
			t.Errorf("%s, TCP: %d octets, %v, want the end", name, n, err)
		}

		https := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err := https.Post("https://"+s.DoHAddr+"/dns-query", "application/dns-message", bytes.NewReader(reply))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s, DoH: %s", name, resp.Status)
		}
	}
}
