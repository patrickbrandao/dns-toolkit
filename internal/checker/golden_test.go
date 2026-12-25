package checker

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/*.golden")

var (
	reProbe  = regexp.MustCompile(`nx-[0-9a-f]{12}`)
	rePort   = regexp.MustCompile(`(127\.0\.0\.1):\d+`)
	reCipher = regexp.MustCompile(`cipher [A-Z0-9_]+`)
)

func normalize(s string) string {
	s = reProbe.ReplaceAllString(s, "nx-PROBE")
	s = rePort.ReplaceAllString(s, "$1:PORT")
	return reCipher.ReplaceAllString(s, "cipher CIPHER")
}

// TestGolden pins every result, capability and exit code for a few server
// behaviours, so that structural changes cannot silently alter the report.
// Run "go test ./internal/checker -run TestGolden -update" after an
// intentional change and review the diff.
func TestGolden(t *testing.T) {
	cases := []struct {
		name  string
		mock  mockdns.Options
		names []string
	}{
		{"full", mockdns.Options{}, []string{"example.test"}},
		{"cname", mockdns.Options{}, []string{"alias.example.test", "missing.example.test"}},
		{"refused", mockdns.Options{}, []string{"outside.invalid"}},
		{"signed", mockdns.Options{}, []string{"signed.example.test"}},
		{"oversized", mockdns.Options{Faults: mockdns.Faults{Oversize: true}}, []string{"example.test"}},
		{"udp-only", mockdns.Options{UDP: true}, []string{"example.test"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := mockdns.Start(tc.mock)
			if err != nil {
				t.Fatalf("start mock: %v", err)
			}
			defer srv.Stop()
			host, port := splitHostPort(t, srv.UDPAddr)
			cfg := Config{
				Server: host, Port: port, Insecure: true,
				Timeout: 3 * time.Second, Names: tc.names, Samples: 1,
				// Port 1 is closed: transports the mock does not serve are refused.
				TLSPort: 1, DoHURL: "https://127.0.0.1:1/dns-query",
			}
			if srv.DoTAddr != "" {
				_, cfg.TLSPort = splitHostPort(t, srv.DoTAddr)
			}
			if srv.DoHAddr != "" {
				_, p := splitHostPort(t, srv.DoHAddr)
				cfg.DoHURL = "https://" + net.JoinHostPort(host, itoa(p)) + "/dns-query"
			}
			rep := runChecked(t, cfg)

			var sb strings.Builder
			for _, r := range rep.Results {
				fmt.Fprintf(&sb, "%s | %s | %s | %s | required=%v | %s | %s\n    %s\n",
					r.Group, r.Check, r.Name, r.Status, r.Required, r.RFC, r.Level, normalize(r.Detail))
			}
			sb.WriteString("\n")
			for _, c := range rep.Capabilities() {
				fmt.Fprintf(&sb, "capability %s = %s\n", c.Name, c.State)
			}
			score, scored := rep.Score()
			fmt.Fprintf(&sb, "\nscore %d %v\n", score, scored)
			for _, r := range rep.TopFindings() {
				fmt.Fprintf(&sb, "finding %s %s %s\n", r.ID, r.Name, r.Status)
			}
			fmt.Fprintf(&sb, "\nsummary %+v\nverdict=%s %s\nexit=%d strict=%d\n",
				rep.Summary, rep.Verdict(), rep.Inconclusive, rep.ExitCode(false), rep.ExitCode(true))

			path := filepath.Join("testdata", tc.name+".golden")
			if *updateGolden {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			diffLines(t, string(want), sb.String())
		})
	}
}

func diffLines(t *testing.T, want, got string) {
	t.Helper()
	if want == got {
		return
	}
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	if len(w) != len(g) {
		t.Errorf("report has %d lines, want %d", len(g), len(w))
	}
	for i := 0; i < len(w) && i < len(g); i++ {
		if w[i] != g[i] {
			t.Errorf("line %d:\n  want %s\n  got  %s", i+1, w[i], g[i])
		}
	}
}
