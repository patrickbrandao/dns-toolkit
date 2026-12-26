package dnscompliance

import (
	"net"
	"testing"

	"dnstoolkit/internal/mockdns"
)

func TestExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no arguments", nil, 2},
		{"missing name", []string{"127.0.0.1"}, 2},
		{"unknown flag", []string{"-nope"}, 2},
		{"unknown type", []string{"-types", "NOPE", "127.0.0.1", "example.test"}, 2},
		{"port", []string{"-port", "0", "127.0.0.1", "example.test"}, 2},
		{"port in the server", []string{"127.0.0.1:99999", "example.test"}, 2},
		{"TLS port", []string{"-tls-port", "70000", "127.0.0.1", "example.test"}, 2},
		{"timeout", []string{"-timeout", "0s", "127.0.0.1", "example.test"}, 2},
		{"samples", []string{"-samples", "0", "127.0.0.1", "example.test"}, 2},
		{"DoH without TLS", []string{"-doh-url", "http://127.0.0.1/dns-query", "127.0.0.1", "example.test"}, 2},
		{"bad address", []string{"[2001:db8::zz]", "example.test"}, 2},
		{"empty label", []string{"127.0.0.1", "example.test.."}, 2},
		{"help", []string{"-h"}, 0},
		{"version", []string{"-version"}, 0},
	}
	for _, tc := range cases {
		if got := run(tc.args); got != tc.want {
			t.Errorf("%s: exit code %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestRunAgainstMock(t *testing.T) {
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

	if got := run(append(append([]string{}, flags...), target...)); got != 0 {
		t.Errorf("exit code %d, want 0", got)
	}
	// -insecure raises a warning, which -strict escalates.
	if got := run(append(append([]string{"-strict"}, flags...), target...)); got != 1 {
		t.Errorf("strict exit code %d, want 1", got)
	}
}
