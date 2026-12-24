package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/monitorapi"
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
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-h"}, 0, "Usage:"},
		{nil, 2, "need -config"},
		{[]string{"127.0.0.1"}, 2, "need -config"},
		{[]string{"-nope"}, 2, "not defined"},
		{[]string{"-kind", "x", "127.0.0.1", "a.test"}, 2, "kind must be"},
		{[]string{"-syslog", "x", "127.0.0.1", "a.test"}, 2, "syslog"},
		{[]string{"-webhook", "x", "127.0.0.1", "a.test"}, 2, "webhook"},
		{[]string{"-config", bad}, 2, "sensorz"},
		{[]string{"-api", "127.0.0.1:0", "127.0.0.1", "a.test"}, 2, "token"},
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

func TestContinuousStopsCleanly(t *testing.T) {
	srv := startMock(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, out, _ := runArgs(ctx, "-failures", "1", srv.UDPAddr, "nope.example.test")
	if code != 0 || strings.Count(out, "failure sensor=") != 1 {
		t.Errorf("code %d, stdout %q", code, out)
	}
}

func TestAPI(t *testing.T) {
	const token = "test-token-0123456789"
	t.Setenv(tokenEnv, token)
	srv := startMock(t, 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0") // find a free port
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	code := make(chan int, 1)
	go func() {
		c, _, _ := runArgs(ctx, "-api", addr, "-failures", "1", srv.UDPAddr, "example.test", "nope.example.test")
		code <- c
	}()
	c, err := monitorapi.NewClient("http://"+addr, token)
	if err != nil {
		t.Fatal(err)
	}
	var st monitorapi.Status
	for deadline := time.Now().Add(10 * time.Second); len(st.Events) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no event in the API: %+v, %v", st, err)
		}
		st, err = c.Status(ctx)
	}
	if len(st.Sensors) != 1 || st.Sensors[0].Health != monitor.HealthDown || st.Sensors[0].Targets[0].Health != monitor.HealthOK {
		t.Errorf("unexpected status %+v", st)
	}
	cancel()
	select {
	case got := <-code:
		if got != 0 {
			t.Errorf("exit code %d", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
}
