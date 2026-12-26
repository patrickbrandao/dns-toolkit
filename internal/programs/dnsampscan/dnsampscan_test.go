package dnsampscan

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstoolkit/internal/mockdns"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func serve(t *testing.T, fault string) string {
	t.Helper()
	f, err := mockdns.ParseFaults(fault)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mockdns.Start(mockdns.Options{UDP: true, Faults: f})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	_, port, _ := net.SplitHostPort(srv.UDPAddr)
	return port
}

func TestRun(t *testing.T) {
	open, good := serve(t, "open-resolver"), serve(t, "")
	code, out, errOut := exec("-port", open, "127.0.0.1")
	if code != 1 || !strings.Contains(out, "✗ open-resolver") || !strings.Contains(out, "check    dig ") ||
		!strings.Contains(out, "1 vulnerable") || !strings.Contains(out, "test from outside") || !strings.Contains(errOut, "Asking 1 address") {
		t.Errorf("open: %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec("-port", good, "127.0.0.1"); code != 0 || !strings.Contains(out, "protected") || strings.Contains(out, "note:") {
		t.Errorf("protected: %d\n%s", code, out)
	}
	if code, out, _ := exec("-port", good, "-zone", "example.test", "127.0.0.1"); code != 1 || !strings.Contains(out, "✗ amplifier") || !strings.Contains(out, "example.test. TXT, ") {
		t.Errorf("amplifier: %d\n%s", code, out)
	}
	// Blanks around a name are not part of it.
	if code, out, _ := exec("-port", good, "-zone", " example.test ", "127.0.0.1"); code != 1 || !strings.Contains(out, "example.test. TXT, ") {
		t.Errorf("-zone with blanks: %d\n%s", code, out)
	}
	if code, out, _ := exec("-port", good, "-zone", "example.test", "-min-factor", "60", "127.0.0.1"); code != 0 {
		t.Errorf("-min-factor: %d\n%s", code, out)
	}
	// Its own name proves nothing: a warning, and a failure only with -strict.
	args := []string{"-port", good, "-name", "www.example.test", "127.0.0.1"}
	if code, out, _ := exec(args...); code != 0 || !strings.Contains(out, "inconclusive") {
		t.Errorf("inconclusive: %d\n%s", code, out)
	}
	if code, _, _ := exec(append([]string{"-strict"}, args...)...); code != 1 {
		t.Errorf("-strict: %d", code)
	}
	// Addresses without answer are only counted, unless -all is given.
	if code, out, _ := exec("-port", "1", "127.0.0.1"); code != 0 || strings.Contains(out, "closed") || !strings.Contains(out, "1 without answer") {
		t.Errorf("closed: %d\n%s", code, out)
	}
	if _, out, _ := exec("-all", "-port", "1", "127.0.0.1"); !strings.Contains(out, "closed") {
		t.Errorf("-all:\n%s", out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	if code := run(ctx, []string{"-port", good, "127.0.0.1"}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "interrupted") {
		t.Errorf("interrupted: %d\n%s", code, stdout.String())
	}
}

func TestJSON(t *testing.T) {
	list := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(list, []byte("# lab\n127.0.0.1/32 # one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := exec("-json", "-port", serve(t, "open-resolver"), "-file", list)
	var doc output
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 1 || doc.Vulnerable != 1 || doc.Tool == "" || len(doc.Findings) != 1 {
		t.Fatalf("%d, %v\n%s", code, err, out)
	}
	if f := doc.Findings[0]; f.State != "open-resolver" || f.Factor < 10 || len(f.Probes) != 5 || f.Probes[1].ResponseBytes < 1000 {
		t.Errorf("%+v", f)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"example.com"}, {"10.0.0.0/8"}, {"-file", "/nonexistent"}, {"-rate", "100000", "127.0.0.1"}, {"-name", ".", "127.0.0.1"},
		{"-zone", "a..b", "127.0.0.1"}, {"-min-factor", "NaN", "127.0.0.1"}, {"-min-factor", "inf", "127.0.0.1"}, {"-min-factor", "1", "127.0.0.1"}, {"-zone", " . ", "127.0.0.1"}, {"-timeout", "0s", "127.0.0.1"},
		{"192.0.2.1"}, {"127.0.0.1", "192.0.2.0/30"}, // not private, and without -yes
	} {
		if code, out, errOut := exec(args...); code != 2 || out != "" || !strings.HasPrefix(errOut, "error: ") {
			t.Errorf("%q: %d %q %q", args, code, out, errOut)
		}
	}
	if _, _, errOut := exec("127.0.0.1", "192.0.2.0/30"); !strings.Contains(errOut, "4 of 5") || !strings.Contains(errOut, "-yes") {
		t.Errorf("%s", errOut)
	}
}
