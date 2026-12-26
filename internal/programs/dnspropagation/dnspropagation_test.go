package dnspropagation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
)

func exec(ctx context.Context, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(ctx, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestExpect(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	ctx := context.Background()
	code, out, _ := exec(ctx, "-resolvers", srv.UDPAddr, "-expect", "192.0.2.20", "www.example.test")
	if code != 0 || !strings.Contains(out, "1 of 1 resolver(s) have the current answer") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if code, out, _ = exec(ctx, "-resolvers", srv.UDPAddr, "-expect", "192.0.2.20", "www.example.test", "TYPE1"); code != 0 {
		t.Errorf("TYPE1: exit %d\n%s", code, out)
	}
	code, out, _ = exec(ctx, "-json", "-resolvers", srv.UDPAddr, "-expect", "192.0.2.99", "www.example.test", "A")
	var doc struct {
		Complete bool
		Counts   struct{ Outdated int }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 1 || doc.Complete || doc.Counts.Outdated != 1 {
		t.Errorf("exit %d, %v\n%s", code, err, out)
	}
	// Waiting stops when interrupted.
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	code, _, errOut := exec(ctx, "-wait", "1h", "-resolvers", srv.UDPAddr, "-expect", "192.0.2.99", "www.example.test")
	if code != 1 || !strings.Contains(errOut, "interrupted") || time.Since(start) > 5*time.Second {
		t.Errorf("wait: exit %d after %s: %s", code, time.Since(start), errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a.test", "A", "MX"}, {"a.test", "NOPE"}, {"a.test", "A,MX"}, {"a..test"},
		{"-resolvers", "x", "-resolvers-file", "y", "a.test"}, {"-resolvers-file", "/nonexistent", "a.test"},
		{"-resolvers", ",", "a.test"}, {"-wait", "1m", "-interval", "1s", "a.test"},
		{"-root", "ns.example", "a.test"}, {"-timeout", "0s", "a.test"}, {"-max-time", "0s", "a.test"}, {"-port", "0", "a.test"},
		{"-expect", "192.0.2.300", "a.test"}, {"-expect", "192.0.2.1", "a.test", "AAAA"}, {"a.test", "ANY"}, {"a.test", "TYPE255"}, {"a.test", "AXFR"}, {"a.test", "OPT"},
	} {
		if code, out, errOut := exec(context.Background(), args...); code != 2 || out != "" || errOut == "" {
			t.Errorf("run(%q) = %d %q %q", args, code, out, errOut)
		}
	}
	if code, out, _ := exec(context.Background(), "-list"); code != 0 || !strings.Contains(out, "8.8.8.8") {
		t.Errorf("-list: %d %q", code, out)
	}
}

// The servers of a zone may never answer, and there may be many.
func TestSilentServers(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	_, port, _ := net.SplitHostPort(silent.LocalAddr().String())
	args := []string{"-root", "127.0.0.1", "-port", port, "-timeout", "20s", "-resolvers", "127.0.0.1:9", "www.example.test"}
	code, out, errOut := exec(context.Background(), append([]string{"-max-time", "1ns"}, args...)...)
	if code != 1 || out != "" || !strings.Contains(errOut, "cannot tell the current answer: the time limit") {
		t.Errorf("-max-time: exit %d, %q, %q", code, out, errOut)
	}
	// An interruption does not wait for the question on its way, with -wait or without.
	for _, more := range [][]string{nil, {"-wait", "1h"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		code, out, errOut := exec(ctx, append(more, args...)...)
		cancel()
		if took := time.Since(start); code != 1 || out != "" || errOut != "interrupted\n" || took > 5*time.Second {
			t.Errorf("%q: exit %d after %s, %q, %q", more, code, took, out, errOut)
		}
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left") }

func TestOutputErrors(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	for _, args := range [][]string{{"-json", "-list"}, {"-json", "-resolvers", srv.UDPAddr, "-expect", "192.0.2.20", "www.example.test"}} {
		var errOut bytes.Buffer
		if code := run(context.Background(), args, fullDisk{}, &errOut); code != 1 || !strings.Contains(errOut.String(), "no space left") {
			t.Errorf("%q: exit %d, %q", args, code, errOut.String())
		}
	}
}

// A wait shorter than the interval still ends with a second look.
func TestShortWait(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	start := time.Now()
	code, out, errOut := exec(context.Background(), "-wait", "300ms", "-interval", "5s", "-resolvers", srv.UDPAddr, "-expect", "192.0.2.99", "www.example.test")
	if took := time.Since(start); code != 1 || took < 300*time.Millisecond || took > 4*time.Second || strings.Count(errOut, "next check") != 1 || out == "" {
		t.Errorf("exit %d after %s: %q", code, took, errOut)
	}
}
