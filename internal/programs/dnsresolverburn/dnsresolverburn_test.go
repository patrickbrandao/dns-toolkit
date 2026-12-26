package dnsresolverburn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/version"
)

func TestCLIUsageAndSafety(t *testing.T) {
	call := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := run(context.Background(), args, &out, &errOut)
		return code, out.String(), errOut.String()
	}

	if code, out, _ := call("-version"); code != 0 || !strings.HasPrefix(out, prog+" "+version.Version) {
		t.Errorf("-version: code=%d out=%q", code, out)
	}
	if code, _, errOut := call("-h"); code != 0 || !strings.Contains(errOut, "Usage:") {
		t.Errorf("-h: code=%d err=%q", code, errOut)
	}
	if code, out, errOut := call(); code != 2 || out != "" || errOut == "" {
		t.Errorf("no args: code=%d out=%q err=%q", code, out, errOut)
	}
	// External address without -yes must fail with code 2 before sending anything.
	if code, _, errOut := call("192.0.2.1", "example.com"); code != 2 || !strings.Contains(errOut, "-yes") {
		t.Errorf("outside without -yes: code=%d err=%q", code, errOut)
	}
	// Conflicting flags
	for _, bad := range [][]string{
		{"-all-types", "-types", "A", "127.0.0.1", "example.test"},
		{"-forever", "-duration", "5s", "127.0.0.1", "example.test"},
		{"-forever", "-count", "10", "127.0.0.1", "example.test"},
		{"-noedns", "-dnssec", "127.0.0.1", "example.test"},
		{"-no-recv", "tcp://127.0.0.1", "example.test"},
		{"-profile", "nonexistent", "127.0.0.1", "example.test"},
		{"-wave", "triangle", "127.0.0.1", "example.test"},
		{"-wave", "burst", "-qps", "0", "127.0.0.1", "example.test"},
		{"-types", "BOGUS", "127.0.0.1", "example.test"},
		{"-shard", "3/2", "127.0.0.1", "example.test"},
		{"-no-recv", "-stop-on-loss", "5", "127.0.0.1", "example.test"},
		{"-no-recv", "-stop-on-servfail", "5", "127.0.0.1", "example.test"},
		{"-no-recv", "-stop-on-latency", "100ms", "127.0.0.1", "example.test"},
		{"-stop-on-loss", "NaN", "127.0.0.1", "example.test"},
		{"-stop-on-latency", "3s", "-timeout", "2s", "127.0.0.1", "example.test"},
		{"-canary", "1s", "-canary-name", "a..b", "127.0.0.1", "example.test"},
	} {
		if code, _, _ := call(bad...); code != 2 {
			t.Errorf("args %v: code=%d, want 2", bad, code)
		}
	}
}

func TestCLIRunAgainstMock(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{
		UDP: true, TCP: true, DoT: true, DoH: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	dir := t.TempDir()
	domainsFile := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(domainsFile, []byte("# test domains\nexample.test\nwww.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prefixFile := filepath.Join(dir, "prefixes.txt")
	if err := os.WriteFile(prefixFile, []byte("mail\napi\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. JSON output with file, prefix-file, www, count
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-json", "-no-color", "-qps", "500", "-count", "24", "-workers", "2",
		"-file", domainsFile, "-prefix-file", prefixFile, "-www", "-types", "A,AAAA",
		srv.UDPAddr,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("json run code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var doc struct {
		Tool string `json:"tool_version"`
		Plan struct {
			BaseNames int `json:"base_names"`
			Prefixes  int `json:"prefixes"`
		} `json:"plan"`
		Sent     uint64            `json:"sent"`
		Answered uint64            `json:"answered"`
		Rcodes   map[string]uint64 `json:"rcodes"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if doc.Tool != version.Version || doc.Sent != 24 || doc.Answered == 0 || doc.Plan.BaseNames != 2 || doc.Plan.Prefixes != 3 {
		t.Errorf("unexpected json doc: %+v", doc)
	}

	// 2. JSONL streaming interval + summary
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-jsonl", "-no-color", "-qps", "200", "-duration", "250ms", "-interval", "80ms",
		"-profile", "mixed-chaos", srv.UDPAddr, "example.test",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("jsonl run code=%d stderr=%s", code, errOut.String())
	}
	var hasInterval, hasSummary bool
	for sc := bufio.NewScanner(&out); sc.Scan(); {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("invalid jsonl line: %v", err)
		}
		if m["line"] == "interval" {
			hasInterval = true
		}
		if m["line"] == "summary" {
			hasSummary = true
		}
	}
	if !hasInterval || !hasSummary {
		t.Errorf("jsonl expected interval=%v summary=%v", hasInterval, hasSummary)
	}

	// 3. Fire-and-forget with canary + text output
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-no-color", "-qps", "0", "-count", "50", "-no-recv", "-canary", "50ms",
		"-types", "LEGACY", srv.UDPAddr, "example.test",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("fire-and-forget code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "fire-and-forget") || !strings.Contains(out.String(), "canary") {
		t.Errorf("unexpected text output:\n%s", out.String())
	}

	// 4. Ctrl-C (-forever cancelled via context) returns 1 and prints partial result
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	out.Reset()
	errOut.Reset()
	code = run(ctx, []string{"-json", "-no-color", "-forever", "-qps", "100", srv.UDPAddr, "example.test"}, &out, &errOut)
	if code != 1 {
		t.Errorf("cancelled -forever code=%d, want 1", code)
	}
	var inter struct {
		Interrupted bool   `json:"interrupted"`
		Sent        uint64 `json:"sent"`
	}
	if err := json.Unmarshal(out.Bytes(), &inter); err != nil || !inter.Interrupted || inter.Sent == 0 {
		t.Errorf("interrupted json: %v %+v\n%s", err, inter, out.String())
	}
}
