package cli

import (
	"net"
	"testing"

	"dnstoolkit/internal/mockdns"
)

func TestMainExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no command", nil, 2},
		{"unknown command", []string{"nope"}, 2},
		{"help", []string{"help"}, 0},
		{"version", []string{"version"}, 0},
		{"check help", []string{"check", "-h"}, 0},
		{"check version", []string{"check", "-version"}, 0},
		{"check without arguments", []string{"check"}, 2},
		{"check bad type", []string{"check", "-types", "NOPE", "127.0.0.1", "example.test"}, 2},
		{"mock help", []string{"mock", "-h"}, 0},
		{"mock bad flag", []string{"mock", "-nope"}, 2},
	}
	for _, tc := range cases {
		if got := Main("dns-toolkit", tc.args); got != tc.want {
			t.Errorf("%s: exit code %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCheckAgainstMock(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	_, tlsPort, err := net.SplitHostPort(srv.DoTAddr)
	if err != nil {
		t.Fatal(err)
	}
	flags := []string{"-json", "-insecure", "-samples", "1", "-tls-port", tlsPort,
		"-doh-url", "https://" + srv.DoHAddr + "/dns-query"}
	target := []string{srv.UDPAddr, "example.test"}

	if got := Main("dns-toolkit", append(append([]string{"check"}, flags...), target...)); got != 0 {
		t.Errorf("exit code %d, want 0", got)
	}
	// -insecure raises a warning, which -strict escalates.
	if got := Check("dnscompliance", append(append([]string{"-strict"}, flags...), target...)); got != 1 {
		t.Errorf("strict exit code %d, want 1", got)
	}
}
