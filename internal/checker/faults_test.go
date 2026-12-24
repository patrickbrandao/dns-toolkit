package checker

import (
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

// Each fault of the mock must be seen by the check about it, and only change
// the exit code when it breaks something mandatory.
func TestFaultsAreFound(t *testing.T) {
	const pass, fail, warn, info = report.StatusPass, report.StatusFail, report.StatusWarn, report.StatusInfo
	cases := []struct {
		fault string
		want  map[string]report.Status
		exit  int
	}{
		{"", map[string]report.Status{"edns.no-opt": pass, "edns.unknown-flag": pass, "edns.unknown-option": pass}, 0},
		{"always-opt", map[string]report.Status{"edns.no-opt": fail, "edns.unknown-flag": pass}, 0},
		{"unknown-flag", map[string]report.Status{"edns.unknown-flag": fail, "edns.unknown-option": pass}, 0},
		{"echo-flags", map[string]report.Status{"edns.unknown-flag": warn, "edns.no-opt": pass}, 0},
		{"unknown-option", map[string]report.Status{"edns.unknown-option": fail, "edns.unknown-flag": pass}, 0},
		{"no-edns", map[string]report.Status{"edns.support": warn, "edns.unknown-flag": info, "edns.no-opt": pass}, 0},
		{"oversize", map[string]report.Status{"protocol.truncation": fail}, 0},
		{"badvers", map[string]report.Status{"edns.unknown-flag": fail, "edns.no-opt": pass}, 0},
		{"servfail", map[string]report.Status{"transport.rcode": warn}, 0},
		{"wrong-id", map[string]report.Status{"transport.udp": fail, "transport.tcp": fail}, 1},
		{"drop", map[string]report.Status{"transport.udp": fail, "edns.no-opt": warn, "edns.unknown-flag": warn}, 1},
	}
	for _, tc := range cases {
		faults, err := mockdns.ParseFaults(tc.fault)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Faults: faults})
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		timeout := 3 * time.Second
		if faults.Drop > 0 {
			timeout = 20 * time.Millisecond
		}
		rep := Run(Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
			Timeout: timeout, Names: []string{"example.test"}, Types: []uint16{1}, Samples: 1})
		srv.Stop()
		for id, want := range tc.want {
			if res := rep.Find(id); res == nil || res.Status != want {
				t.Errorf("%q: %s = %+v, want %s", tc.fault, id, res, want)
			}
		}
		if got := rep.ExitCode(false); got != tc.exit {
			t.Errorf("%q: exit code %d, want %d", tc.fault, got, tc.exit)
		}
	}
}
