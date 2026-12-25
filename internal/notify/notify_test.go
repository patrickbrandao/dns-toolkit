package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dnstoolkit/internal/monitor"
)

func event(t monitor.EventType) monitor.Event {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return monitor.Event{Event: t, Failures: 2, DownSince: at, DownSeconds: 90,
		Result: monitor.Result{Time: at, Sensor: "ns1", Kind: "authoritative", Server: "192.0.2.1",
			Transport: "udp", Target: "example.test", Record: "SOA", Reason: "timeout\nx"}}
}

func TestTextIsOneLine(t *testing.T) {
	for _, et := range []monitor.EventType{monitor.Failure, monitor.Recovery} {
		if s := Text(event(et)); strings.Contains(s, "\n") || !strings.HasPrefix(s, string(et)+` sensor="ns1"`) {
			t.Errorf("unexpected text %q", s)
		}
	}
	if s := Text(event(monitor.Recovery)); !strings.Contains(s, "down=1m30s") {
		t.Errorf("recovery lacks downtime: %q", s)
	}
}

func TestJSONLAppendsAndSurvivesRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	j, err := NewJSONL(path)
	if err != nil {
		t.Fatal(err)
	}
	send := func() {
		if err := j.Notify(context.Background(), event(monitor.Failure)); err != nil {
			t.Fatal(err)
		}
	}
	send()
	send()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	send()
	for file, want := range map[string]int{path + ".1": 2, path: 1} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
		if len(lines) != want {
			t.Errorf("%s has %d lines, want %d", file, len(lines), want)
		}
		var got map[string]any
		if err := json.Unmarshal(lines[0], &got); err != nil {
			t.Fatal(err)
		}
		if got["event"] != "failure" || got["sensor"] != "ns1" || got["ok"] != false {
			t.Errorf("unexpected event %v", got)
		}
	}
	if _, err := NewJSONL(filepath.Join(t.TempDir(), "missing", "x")); err == nil {
		t.Error("unwritable path accepted")
	}
}

func TestSyslogUDPAndTCP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s, err := NewSyslog(SyslogConfig{Address: "udp://" + pc.LocalAddr().String(), Facility: "local0", Tag: "mon"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Notify(context.Background(), event(monitor.Failure)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	// local0 (16) * 8 + error (3) = 131
	if re := regexp.MustCompile(`^<131>1 2026-01-02T03:04:05\.000Z \S+ mon \d+ failure - failure sensor="ns1"`); !re.Match(buf[:n]) {
		t.Errorf("unexpected datagram %q", buf[:n])
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b, _ := io.ReadAll(conn)
		got <- string(b)
	}()
	s, err = NewSyslog(SyslogConfig{Address: "tcp://" + ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Notify(context.Background(), event(monitor.Recovery)); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		// daemon (3) * 8 + notice (5) = 29
		if re := regexp.MustCompile(`^\d+ <29>1 `); !re.MatchString(msg) {
			t.Errorf("unexpected message %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message over TCP")
	}
}

// A receiver that is restarting when the event comes gets it in a later attempt.
func TestSyslogTriesAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	s, err := NewSyslog(SyslogConfig{Address: "unix://" + path})
	if err != nil {
		t.Fatal(err)
	}
	// Nobody comes back.
	s.backoff = time.Millisecond
	if err := s.Notify(context.Background(), event(monitor.Failure)); err == nil || !strings.HasPrefix(err.Error(), "attempt 3: ") {
		t.Errorf("without a receiver: %v", err)
	}
	// The wait ends with the context.
	s.backoff = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := s.Notify(ctx, event(monitor.Failure)); err == nil || !strings.HasPrefix(err.Error(), "attempt 1: ") {
		t.Errorf("canceled: %v", err)
	}
	// It comes back during the wait after the first attempt.
	s.backoff = 200 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- s.Notify(context.Background(), event(monitor.Failure)) }()
	time.Sleep(50 * time.Millisecond)
	ln, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := <-done; err != nil {
		t.Fatalf("the receiver came back: %v", err)
	}
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	if n, _, err := ln.ReadFrom(buf); err != nil || !strings.Contains(string(buf[:n]), "sensor=") {
		t.Errorf("received %q, %v", buf[:n], err)
	}
}

func TestSyslogUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix datagram sockets")
	}
	dir, err := os.MkdirTemp("", "syslog") // t.TempDir is too long for a socket path
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "log")
	pc, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s, err := NewSyslog(SyslogConfig{Address: "unix://" + path, Tag: "mon"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Notify(context.Background(), event(monitor.Failure)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if re := regexp.MustCompile(`^<27>Jan  \d \d\d:\d\d:05 mon\[\d+\]: failure sensor="ns1"`); !re.Match(buf[:n]) {
		t.Errorf("unexpected message %q", buf[:n])
	}
}

func TestSyslogRejects(t *testing.T) {
	for _, c := range []SyslogConfig{{}, {Address: "http://x"}, {Address: "udp://"},
		{Address: "udp://x", Facility: "nope"}, {Address: "udp://x", Tag: "a b"},
		{Address: "udp://x:65999"}, {Address: "tcp://x:0"}} {
		if _, err := NewSyslog(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestWebhook(t *testing.T) {
	var calls atomic.Int32
	status := []int{500, 429, 204}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got map[string]any
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got["event"] != "failure" {
			t.Errorf("bad body: %v %v", got, err)
		}
		if r.Header.Get("Authorization") != "Bearer x" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("bad headers: %v", r.Header)
		}
		w.WriteHeader(status[(calls.Add(1)-1)%3])
	}))
	defer srv.Close()
	w, err := NewWebhook(WebhookConfig{URL: srv.URL, Headers: map[string]string{"Authorization": "Bearer x"}})
	if err != nil {
		t.Fatal(err)
	}
	w.backoff = time.Millisecond
	if err := w.Notify(context.Background(), event(monitor.Failure)); err != nil {
		t.Errorf("not delivered after retries: %v", err)
	}
	if calls.Load() != 3 {
		t.Errorf("%d calls, want 3", calls.Load())
	}

	calls.Store(0)
	status = []int{403, 403, 403}
	if err := w.Notify(context.Background(), event(monitor.Failure)); err == nil || calls.Load() != 1 {
		t.Errorf("HTTP 403: err=%v after %d calls, want one failed call", err, calls.Load())
	}
}

// What could never be delivered is refused at start, not at the first failure of
// the DNS. The error does not show what may be a secret.
func TestWebhookRejects(t *testing.T) {
	for _, c := range []WebhookConfig{
		{URL: "x"}, {URL: "ftp://x/"}, {URL: "https://"}, {URL: "https://x:65999/secret"}, {URL: "https://x:0/secret"},
		{URL: "https://x/secret", Headers: map[string]string{"Authorization": "secret\n"}},
		{URL: "https://x/secret", Headers: map[string]string{"Authorization": "a\rsecret"}},
		{URL: "https://x/secret", Headers: map[string]string{"X Token": "secret"}},
		{URL: "https://x/secret", Headers: map[string]string{"": "secret"}},
	} {
		if _, err := NewWebhook(c); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, err := NewWebhook(WebhookConfig{URL: "https://[2001:db8::1]:8443/x", Headers: map[string]string{"X-Token_1": "a b\tç"}}); err != nil {
		t.Error(err)
	}
}

// net/http does not send a Host given among the other headers.
func TestWebhookHost(t *testing.T) {
	var host atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { host.Store(r.Host) }))
	defer srv.Close()
	w, err := NewWebhook(WebhookConfig{URL: srv.URL, Headers: map[string]string{"host": "alerts.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Notify(context.Background(), event(monitor.Failure)); err != nil || host.Load() != "alerts.example.net" {
		t.Errorf("Host %v, %v", host.Load(), err)
	}
}

// Only 307 and 308 repeat the POST. After the others the event would be lost,
// and the answer to the GET would look like a delivery.
func TestWebhookRedirects(t *testing.T) {
	for status, delivered := range map[int]bool{301: false, 302: false, 303: false, 307: true, 308: true} {
		var calls atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", status) })
		mux.HandleFunc("/ok", func(_ http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			var got map[string]any
			if err := json.NewDecoder(r.Body).Decode(&got); r.Method != http.MethodPost || err != nil || got["event"] != "failure" {
				t.Errorf("%d: %s with %v, %v", status, r.Method, got, err)
			}
		})
		srv := httptest.NewServer(mux)
		w, err := NewWebhook(WebhookConfig{URL: srv.URL + "/hook"})
		if err != nil {
			t.Fatal(err)
		}
		w.backoff = time.Millisecond
		err = w.Notify(context.Background(), event(monitor.Failure))
		srv.Close()
		if delivered != (err == nil) || delivered != (calls.Load() == 1) {
			t.Errorf("%d: %v after %d deliveries", status, err, calls.Load())
		}
	}
}

func TestWebhookErrorHidesURL(t *testing.T) {
	w, err := NewWebhook(WebhookConfig{URL: "http://127.0.0.1:1/secret-token"})
	if err != nil {
		t.Fatal(err)
	}
	w.backoff = time.Millisecond
	if err := w.Notify(context.Background(), event(monitor.Failure)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("unexpected error: %v", err)
	}
	if _, err := NewWebhook(WebhookConfig{URL: "ftp://x"}); err == nil {
		t.Error("ftp accepted")
	}
}

// blocked never delivers until its context ends.
type blocked struct{}

func (blocked) Name() string { return "blocked" }
func (blocked) Notify(ctx context.Context, _ monitor.Event) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestFanoutIsolatesSlowDestination(t *testing.T) {
	var out bytes.Buffer
	var errs atomic.Int32
	f := NewFanout([]Notifier{blocked{}, Stdout(func(ev monitor.Event) error { _, err := fmt.Fprintln(&out, Text(ev)); return err })}, func(string, error) { errs.Add(1) })
	for i := 0; i < 3; i++ {
		f.Send(event(monitor.Failure))
	}
	start := time.Now()
	f.Close(50 * time.Millisecond)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Close took %s", d)
	}
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Errorf("stdout got %d events, want 3", n)
	}
	if errs.Load() != 3 {
		t.Errorf("%d errors, want 3", errs.Load())
	}
}

// An output that nobody reads must hold neither the caller nor the exit.
func TestFanoutWithStuckOutput(t *testing.T) {
	r, w := io.Pipe()
	var mu sync.Mutex
	var said []string
	f := NewFanout([]Notifier{Stdout(func(ev monitor.Event) error { _, err := fmt.Fprintln(w, Text(ev)); return err })}, func(name string, err error) {
		mu.Lock()
		defer mu.Unlock()
		said = append(said, name+": "+err.Error())
	})
	const extra = 10
	start := time.Now()
	f.Send(event(monitor.Failure))
	for i := 0; i < queueSize+extra; i++ {
		f.Print(func() error { _, err := fmt.Fprintln(w, "result"); return err })
	}
	f.Close(10 * time.Millisecond)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	mu.Lock()
	all := strings.Join(said, "\n")
	mu.Unlock()
	if want := fmt.Sprintf("stdout: gave up with %d item(s)", queueSize+extra+1); !strings.Contains(all, want) || strings.Count(all, "queue full") > 1 {
		t.Errorf("want %q, got %q", want, all)
	}
	r.Close()
}

func TestPrintKeepsTheOrder(t *testing.T) {
	var out bytes.Buffer
	f := NewFanout([]Notifier{Stdout(func(monitor.Event) error { out.WriteString("e"); return nil })}, func(string, error) {})
	for i := 0; i < 3; i++ {
		f.Print(func() error { out.WriteString("r"); return nil })
		f.Send(event(monitor.Failure))
	}
	f.Close(time.Second)
	if out.String() != "rerere" {
		t.Errorf("got %q", out.String())
	}
}
