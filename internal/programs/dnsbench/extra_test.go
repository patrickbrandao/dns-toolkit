package dnsbench

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/mockdns"
)

func TestRampAndUpdates(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test", Records: "@ SOA ns.a.test h.a.test 1 2 1 9 1\n@ NS ns.a.test"})
	if err != nil {
		t.Fatal(err)
	}
	a.Update = true
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	// The steps last one second: the ramp accepts 5% less than the rate, which in a shorter one is
	// less than what a busy computer may delay.
	ramp := func(more ...string) (int, string, string) {
		return exec(append([]string{"-ramp", "2", "-qps", "40", "-duration", "2s"}, more...)...)
	}
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() {
			code, out, errOut := ramp(srv.UDPAddr, "a.test")
			if code != 0 || !strings.Contains(out, "holds 40/s") || !strings.Contains(out, "the limit was not reached") || !strings.Contains(out, "NOERROR 40") || strings.Contains(out, "were errors") {
				t.Errorf("ramp: %d\n%s%s", code, out, errOut)
			}
		},
		func() { // Errors are answers: they do not stop the ramp, but it must say so.
			code, out, _ := ramp(srv.UDPAddr, "b.test")
			if code != 0 || !strings.Contains(out, "REFUSED 20\n") || !strings.Contains(out, "at 40/s, 40 of the 40 answers were errors") {
				t.Errorf("ramp of a refused name: %d\n%s", code, out)
			}
		},
		func() {
			if code, out, _ := ramp("-max-loss", "50", srv.UDPAddr, "a.test", "b.test"); code != 0 || strings.Contains(out, "were errors") {
				t.Errorf("errors within the limit: %d\n%s", code, out)
			}
		},
		func() {
			code, out, _ := ramp("-json", srv.UDPAddr, "a.test")
			var res bench.RampResult
			if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || res.HeldQPS != 40 || len(res.Steps) != 2 {
				t.Errorf("ramp -json: %d %v\n%s", code, err, out)
			}
		},
	} {
		wg.Add(1)
		go func(f func()) { defer wg.Done(); f() }(f)
	}
	wg.Wait()
	if code, out, _ := exec("-ramp", "2", "-qps", "10", "-duration", "200ms", "tcp://127.0.0.1:1", "a.test"); code != 1 || !strings.Contains(out, "even the first step") {
		t.Errorf("dead server: %d\n%s", code, out)
	}
	if code, out, errOut := exec("-qps", "50", "-duration", "200ms", "-update-zone", "a.test", srv.UDPAddr); code != 0 || !strings.Contains(out, "NOERROR 10") {
		t.Errorf("updates: %d\n%s%s", code, out, errOut)
	}
	if code, _, _ := exec("-qps", "50", "-duration", "100ms", "-update-zone", "b.test", srv.UDPAddr); code != 1 {
		t.Errorf("updates of a zone that is not there: %d", code)
	}
}

func TestExtraUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"-ramp", "1", "127.0.0.1", "a.test"}, {"-ramp", "50", "-qps", "10", "127.0.0.1", "a.test"}, {"-ramp", "10", "-qps", "100000", "127.0.0.1", "a.test"},
		{"-noedns", "-dnssec", "127.0.0.1", "a.test"}, {"-update-zone", "a.test", "127.0.0.1", "a.test"}, {"-update-zone", ".", "127.0.0.1"},
		{"-tsig", "nonsense", "127.0.0.1", "a.test"}, {"-update-zone", "a.test", "192.0.2.1"}, {"-ramp", "2", "192.0.2.1", "a.test"},
	} {
		if code, out, errOut := exec(args...); code != 2 || out != "" || errOut == "" {
			t.Errorf("run(%q) = %d %q %q", args, code, out, errOut)
		}
	}
}

// A false dnsperf: what it says is attached, and does not change the exit code.
func TestExternal(t *testing.T) {
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	dir := t.TempDir()
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	args := []string{"-json", "-external", "dnsperf", "-qps", "50", "-duration", "200ms", s.UDPAddr, "example.test"}
	for script, want := range map[string]string{
		"":                                    "not installed",
		"#!/bin/sh\nexit 1\n":                 "failed: exit status 1",
		"#!/bin/sh\necho 'Queries sent: 7'\n": "7 sent",
	} {
		if script != "" {
			if err := os.WriteFile(filepath.Join(dir, "dnsperf"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, &out, &errOut); code != 0 || !strings.Contains(out.String(), want) || !strings.Contains(out.String(), `"notice"`) {
			t.Errorf("%q: exit %d %s%s", want, code, out.String(), errOut.String())
		}
		os.Remove(filepath.Join(dir, "dnsperf"))
	}
	for _, extra := range [][]string{{"-ramp", "2"}, {"-external", "dnsviz"}, {"-tsig", "k:c2VjcmV0"}} { // the last flag wins
		var out, errOut bytes.Buffer
		if code := run(context.Background(), append(append([]string{}, args[:3]...), append(extra, args[3:]...)...), &out, &errOut); code != 2 {
			t.Errorf("%q: exit %d", extra, code)
		}
	}
}
