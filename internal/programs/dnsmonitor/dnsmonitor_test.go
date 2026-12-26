package dnsmonitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
)

func runArgs(ctx context.Context, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(ctx, args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func startMock(t *testing.T, port int) *mockdns.Server {
	t.Helper()
	srv, err := mockdns.Start(mockdns.Options{UDP: true, UDPPort: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv
}

func TestUsageErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"sensorz":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const sensors = `{"sensors":[{"name":"s","kind":"recursive","names":["a.test"]}]}` // without server
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-config", write("brace.json", sensors+"}")}, 2, "brace.json: there is something after the end"},
		{[]string{"-config", write("notify.json", sensors+`, "notify": {"webhook": {"url": "https://x.test/"}}}`)}, 2, "after the end"},
		{[]string{"-config", write("two.json", sensors+"\n"+sensors)}, 2, "after the end"},
		{[]string{"-config", write("blank.json", sensors+"\n\n \t\n")}, 2, "missing server"}, // read to the end
		{[]string{"-h"}, 0, "Usage:"},
		{nil, 2, "need -config"},
		{[]string{"127.0.0.1"}, 2, "need -config"},
		{[]string{"-nope"}, 2, "not defined"},
		{[]string{"-kind", "x", "127.0.0.1", "a.test"}, 2, "kind must be"},
		{[]string{"-syslog", "x", "127.0.0.1", "a.test"}, 2, "syslog"},
		{[]string{"-webhook", "x", "127.0.0.1", "a.test"}, 2, "webhook"},
		{[]string{"-config", bad}, 2, "sensorz"},
		{[]string{"-config", bad, "127.0.0.1", "a.test"}, 2, "cannot be combined"},
		{[]string{"-config", bad, "-timeout", "1s"}, 2, "set it in the file"},
	}
	for _, tc := range cases {
		code, _, stderr := runArgs(context.Background(), tc.args...)
		if code != tc.code || !strings.Contains(stderr, tc.want) {
			t.Errorf("%q: code %d, stderr %q; want %d and %q", tc.args, code, stderr, tc.code, tc.want)
		}
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	data, err := os.ReadFile("../../../docs/examples/dns-monitor.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func TestOnce(t *testing.T) {
	srv := startMock(t, 0)
	events := filepath.Join(t.TempDir(), "events.jsonl")

	code, out, _ := runArgs(context.Background(), "-once", "-jsonl", events, "-kind", "authoritative", srv.UDPAddr, "example.test")
	if code != 0 || !strings.Contains(out, " OK ") || !strings.Contains(out, "serial=2024010101") {
		t.Errorf("code %d, stdout %q", code, out)
	}
	if b, _ := os.ReadFile(events); len(b) != 0 {
		t.Errorf("event written for a healthy server: %s", b)
	}

	code, out, _ = runArgs(context.Background(), "-once", "-json", "-jsonl", events, srv.UDPAddr, "example.test", "nope.example.test")
	if code != 1 {
		t.Errorf("code %d, want 1", code)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !json.Valid([]byte(line)) {
			t.Errorf("stdout is not JSON Lines: %q", line)
		}
	}
	b, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(b, []byte("\n")); n != 1 || !bytes.Contains(b, []byte("NXDOMAIN")) {
		t.Errorf("want one NXDOMAIN event, got %s", b)
	}
}

func TestOnceWithoutEDNS(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, Faults: mockdns.Faults{RejectEDNS: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	if code, out, _ := runArgs(context.Background(), "-once", srv.UDPAddr, "example.test"); code != 0 || !strings.Contains(out, ", without EDNS") {
		t.Errorf("code %d, stdout %q", code, out)
	}
}

func TestContinuousStopsCleanly(t *testing.T) {
	srv := startMock(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, out, _ := runArgs(ctx, "-failures", "1", srv.UDPAddr, "nope.example.test")
	if code != 0 || strings.Count(out, "failure sensor=") != 1 {
		t.Errorf("code %d, stdout %q", code, out)
	}
}

// What was not checked is not healthy.
func TestOnceInterrupted(t *testing.T) {
	srv := startMock(t, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, _, stderr := runArgs(ctx, "-once", srv.UDPAddr, "example.test", "www.example.test")
	if code != 1 || !strings.Contains(stderr, "only 0 of 2") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left") }

func TestOutputErrors(t *testing.T) {
	srv := startMock(t, 0)
	for _, format := range []string{"text", "json", "jsonl"} {
		var stderr bytes.Buffer
		code := run(context.Background(), []string{"-once", "-format", format, srv.UDPAddr, "example.test"}, fullDisk{}, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "no space left") {
			t.Errorf("%s: code %d, stderr %q", format, code, stderr.String())
		}
	}
}

// With an output that nobody reads, the checks and the other destinations go
// on, and the program still ends when asked.
func TestStuckOutput(t *testing.T) {
	was := closeGrace
	closeGrace = 50 * time.Millisecond
	t.Cleanup(func() { closeGrace = was })
	srv := startMock(t, 0)
	events := filepath.Join(t.TempDir(), "events.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for full := false; !full; { // so that the first line already waits
		w.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := w.Write(make([]byte, 4096))
		full = err != nil
	}
	w.SetWriteDeadline(time.Time{})
	ended := make(chan int, 1)
	go func() {
		ended <- run(ctx, []string{"-verbose", "-interval", "1s", "-failures", "2", "-jsonl", events, srv.UDPAddr, "nope.example.test"}, w, io.Discard)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for b := []byte(nil); !bytes.Contains(b, []byte("NXDOMAIN")); time.Sleep(20 * time.Millisecond) {
		if b, _ = os.ReadFile(events); time.Now().After(deadline) {
			t.Fatal("the second check was not made")
		}
	}
	cancel()
	select {
	case code := <-ended:
		if code != 0 {
			t.Errorf("code %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the program did not end")
	}
}
