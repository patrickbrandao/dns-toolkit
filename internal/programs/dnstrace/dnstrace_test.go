package dnstrace

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/trace"
	"dnstoolkit/internal/ui"
)

func exec(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"a.test", "A", "b"}, {"bad..name"}, {"a.test", "NOPE"}, {"a.test", "AXFR"},
		{"-root", "ns.example", "a.test"}, {"-port", "0", "a.test"}, {"-timeout", "0s", "a.test"}, {"-max-time", "0s", "a.test"}, {"-nope"}} {
		if code, out, errOut := exec(args...); code != 2 || errOut == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if code, out, _ := exec("-version"); code != 0 || !strings.HasPrefix(out, prog) {
		t.Errorf("-version = %d %q", code, out)
	}
}

// The delegations are tested in internal/trace; here one server is the root,
// with one zone served by it too and one by nobody.
func TestTrace(t *testing.T) {
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: ".", Records: "@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root\ntop.example A 192.0.2.9\nlame.example NS ns.lame.example\nns.lame.example A 127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	_, port, _ := net.SplitHostPort(s.UDPAddr)
	lab := []string{"-root", "127.0.0.1", "-port", port, "-timeout", "2s"}
	if code, out, errOut := exec(append(lab, "top.example")...); code != 0 || !strings.Contains(out, "top.example. 300 IN A 192.0.2.9") {
		t.Errorf("answer = %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := exec(append(lab, "-max-time", "1ns", "top.example")...); code != 1 || !strings.Contains(out, "- not known: the time limit") || strings.Contains(out, "✗") {
		t.Errorf("-max-time = %d\n%s", code, out)
	}
	if code, out, _ := exec(append(lab, "none.example")...); code != 0 || !strings.Contains(out, "does not exist") {
		t.Errorf("NXDOMAIN = %d\n%s", code, out)
	}
	code, out, _ := exec(append(lab, "-json", "www.lame.example", "MX")...)
	var res struct {
		Outcome  string
		Problems []string
		Steps    []struct{ Zone string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 1 || res.Outcome != "failed" || len(res.Steps) != 2 || len(res.Problems) == 0 {
		t.Errorf("lame = %d, %v\n%s", code, err, out)
	}
}

func TestTraceWithoutEDNS(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Records: "@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root\ntop.example A 192.0.2.9"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
		if _, edns := req.OPT(); edns {
			return &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.RcodeFormErr}
		}
		return a.Handle(req)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	_, port, _ := net.SplitHostPort(s.UDPAddr)
	if code, out, errOut := exec("-root", "127.0.0.1", "-port", port, "-timeout", "2s", "top.example"); code != 0 || !strings.Contains(out, ", without EDNS") {
		t.Errorf("%d\n%s%s", code, out, errOut)
	}
}

// What was not asked is shown, and is not a problem.
func TestPrintTimedOut(t *testing.T) {
	var out bytes.Buffer
	printText(&ui.Printer{Out: &out}, &out, &trace.Result{Type: "A", Outcome: trace.Answer, Zone: "x.test", TimedOut: true})
	if !strings.Contains(out.String(), "- some servers were not asked") || !strings.Contains(out.String(), "answered by zone x.test") {
		t.Errorf("%s", out.String())
	}
}
