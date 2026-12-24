package main

import (
	"encoding/json"
	"strings"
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
	code, out, errOut := exec("-ramp", "2", "-qps", "40", "-duration", "400ms", srv.UDPAddr, "a.test")
	if code != 0 || !strings.Contains(out, "holds 40/s") || !strings.Contains(out, "the limit was not reached") {
		t.Errorf("ramp: %d\n%s%s", code, out, errOut)
	}
	code, out, _ = exec("-ramp", "2", "-qps", "40", "-duration", "400ms", "-json", srv.UDPAddr, "a.test")
	var res bench.RampResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || res.HeldQPS != 40 || len(res.Steps) != 2 {
		t.Errorf("ramp -json: %d %v\n%s", code, err, out)
	}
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
