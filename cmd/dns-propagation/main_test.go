package main

import (
	"bytes"
	"context"
	"encoding/json"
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
		{"-root", "ns.example", "a.test"}, {"-timeout", "0s", "a.test"}, {"-port", "0", "a.test"},
		{"a.test", "ANY"}, {"a.test", "TYPE255"}, {"a.test", "AXFR"}, {"a.test", "OPT"},
	} {
		if code, out, errOut := exec(context.Background(), args...); code != 2 || out != "" || errOut == "" {
			t.Errorf("run(%q) = %d %q %q", args, code, out, errOut)
		}
	}
	if code, out, _ := exec(context.Background(), "-list"); code != 0 || !strings.Contains(out, "8.8.8.8") {
		t.Errorf("-list: %d %q", code, out)
	}
}
