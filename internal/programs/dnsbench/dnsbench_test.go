package dnsbench

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/mockdns"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRun(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	code, out, errOut := exec("-json", "-qps", "50", "-duration", "200ms", "-max-loss", "0", srv.UDPAddr, "example.test")
	var res bench.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || res.Sent != 10 || res.Answered != 10 {
		t.Errorf("exit %d, %v\n%s%s", code, err, out, errOut)
	}
	code, out, _ = exec("-no-color", "-qps", "50", "-duration", "100ms", "tcp://127.0.0.1:1", "example.test")
	if code != 1 || !strings.Contains(out, "no valid answer") {
		t.Errorf("closed port: exit %d\n%s", code, out)
	}
}

// No packet may leave without -yes: these addresses are reserved for
// documentation, and the command must refuse them before sending.
func TestOutsideNeedsConfirmation(t *testing.T) {
	for _, server := range []string{"192.0.2.53", "tcp://198.51.100.1", "dot://[2001:db8::53]", "https://203.0.113.9/dns-query", "::ffff:192.0.2.53"} {
		code, out, errOut := exec("-qps", "1", "-duration", "1ms", server, "example.test")
		if code != 2 || out != "" || !strings.Contains(errOut, "-yes") || strings.Contains(errOut, "Sending") {
			t.Errorf("%s: exit %d %q", server, code, errOut)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"127.0.0.1"}, {"127.0.0.1", "a..b"}, {"-qps", "0", "127.0.0.1", "a.test"}, {"-qps", "1000000", "127.0.0.1", "a.test"},
		{"-duration", "2h", "127.0.0.1", "a.test"}, {"-in-flight", "0", "127.0.0.1", "a.test"}, {"-max-loss", "101", "127.0.0.1", "a.test"},
		{"-max-loss", "NaN", "127.0.0.1", "a.test"}, {"-timeout", "0s", "127.0.0.1", "a.test"}, {"-types", "NOPE", "127.0.0.1", "a.test"},
		{"-file", "/nonexistent", "127.0.0.1"}, {"quic://127.0.0.1", "a.test"},
	} {
		if code, out, errOut := exec(args...); code != 2 || out != "" || errOut == "" {
			t.Errorf("run(%q) = %d %q %q", args, code, out, errOut)
		}
	}
}
