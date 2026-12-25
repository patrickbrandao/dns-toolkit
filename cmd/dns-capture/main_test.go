package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"-i", "eth0", "file"}, {"/nonexistent"}, {"-filter", "x", "f"}, {"-ports", "0", "f"}, {"-type", "NOPE", "f"},
		{"-host", "x", "f"}, {"-name", "a..b", "f"}, {"-tables", "x", "f"}, {"-levels", "-1", "f"}, {"-timeout", "0s", "f"}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if runtime.GOOS != "linux" {
		if code, _, errOut := exec("-i", "lo"); code != 1 || !strings.Contains(errOut, "tcpdump") {
			t.Errorf("-i = %d %s", code, errOut)
		}
	}
}

// sampleFile writes a pcap with a query for example.com A and its answer.
func sampleFile(t *testing.T) string {
	t.Helper()
	question := "076578616d706c6503636f6d0000010001"
	packet := func(ms byte, src, dst, ports, header, rest string) string {
		dns := header + question + rest
		n := 28 + len(dns)/2
		size := hex.EncodeToString([]byte{byte(n), 0, 0, 0})
		return "00f15365" + hex.EncodeToString([]byte{ms * 0x88 & 0xff, ms * 0x13, 0, 0}) + size + size +
			"450000" + hex.EncodeToString([]byte{byte(n)}) + "0000000040110000" + src + dst + ports + "00000000" + dns
	}
	text := "d4c3b2a1020004000000000000000000ffff000065000000" +
		packet(0, "0a000001", "0a000002", "9c400035", "000101000001000000000000", "") +
		packet(1, "0a000002", "0a000001", "00359c40", "000181800001000100000000", "c00c000100010000003c0004c0000201")
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "x.pcap")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFile(t *testing.T) {
	path := sampleFile(t)
	code, out, errOut := exec(path)
	if code != 0 || !strings.Contains(out, "1 queries and 1 responses") || !strings.Contains(out, "10.0.0.1 → 10.0.0.2") || !strings.Contains(out, "example.com") {
		t.Errorf("summary = %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec("-list", "-json", path); code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(out, "example.com. 60 IN A 192.0.2.1") {
		t.Errorf("-list = %d\n%s", code, out)
	}
	if code, out, _ := exec("-tables", "types", path); code != 0 || !strings.Contains(out, "Query types") || strings.Contains(out, "Clients") {
		t.Errorf("-tables = %d\n%s", code, out)
	}
	code, out, _ = exec("-json", path)
	var res struct {
		Queries int
		Latency []struct {
			Min float64 `json:"min_ms"`
		}
		Capture struct{ Packets int }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || res.Queries != 1 || res.Capture.Packets != 2 || len(res.Latency) != 1 || res.Latency[0].Min <= 0 {
		t.Errorf("-json = %d, %v\n%s", code, err, out)
	}
	// With the QR bit of both messages wrong, the client is still masked.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte("\x00\x01\x01\x00\x00\x01"), []byte("\x00\x01\x81\x00\x00\x01"), 1)
	data = bytes.Replace(data, []byte("\x00\x01\x81\x80\x00\x01"), []byte("\x00\x01\x01\x80\x00\x01"), 1)
	wrong := filepath.Join(t.TempDir(), "wrong.pcap")
	if err := os.WriteFile(wrong, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-anonymize", wrong}, {"-anonymize", "-list", wrong}} {
		if code, out, errOut := exec(args...); code != 0 || !strings.Contains(out, "10.0.0.0/24") || regexp.MustCompile(`10\.0\.0\.1\b`).MatchString(out) {
			t.Errorf("%q = %d\n%s%s", args, code, out, errOut)
		}
	}
	if code, _, errOut := exec("-name", "example.org", path); code != 1 || !strings.Contains(errOut, "no DNS message") {
		t.Errorf("nothing found = %d %s", code, errOut)
	}
}
