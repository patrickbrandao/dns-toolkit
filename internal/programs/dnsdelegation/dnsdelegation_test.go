package dnsdelegation

import (
	"bytes"
	"encoding/json"
	"flag"
	"runtime"
	"strings"
	"testing"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/external"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a.test", "b.test"}, {"."}, {"bad..name"}, {"-root", "ns.example", "a.test"},
		{"-port", "0", "a.test"}, {"-timeout", "0s", "a.test"}, {"-nope"},
		{"-external", "dnsperf", "a.test"}, {"-external", "dnsviz", "-root", "127.0.0.1", "a.test"}, {"-external", "dnsviz", "-port", "54", "a.test"},
		{"-external", "dnsviz", "-external-timeout", "0s", "a.test"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 || errOut.Len() == 0 || out.Len() != 0 {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", args, code, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-version"}, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), prog) {
		t.Errorf("-version = %d %q", code, out.String())
	}
}

// Runs the whole program against the lab over real sockets. The lab needs
// several loopback addresses, which only Linux has by default.
func TestLabOverSockets(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs 127.0.0.0/8 on the loopback interface")
	}
	servers, err := mockdns.StartLab(mockdns.Lab(), 15533)
	if err != nil {
		t.Skip("cannot start the lab:", err)
	}
	for _, s := range servers {
		defer s.Stop()
	}
	for zone, want := range map[string]int{"good.test": 0, "lame.test": 1, "missing.test": 1} {
		var out, errOut bytes.Buffer
		code := run([]string{"-json", "-timeout", "500ms", "-root", mockdns.LabRoot, "-port", "15533", zone}, &out, &errOut)
		if code != want || !json.Valid(out.Bytes()) {
			t.Errorf("%s: exit %d, want %d; stdout %s", zone, code, want, out.String())
		}
	}
}

// Whatever an external tool says, the exit code is the one of this program.
func TestExternalResults(t *testing.T) {
	results := []external.Result{{Tool: external.Zonemaster, Notice: external.Notice, Status: report.StatusInfo, Detail: "1 CRITICAL",
		Findings: []external.Finding{{Severity: "CRITICAL", Code: "X", Text: "very bad"}}}, {Tool: external.DNSViz, Status: report.StatusSkip, Detail: "not installed"}}
	for _, format := range []string{"text", "json", "jsonl"} {
		var out, errOut bytes.Buffer
		fs := flag.NewFlagSet("", flag.ContinueOnError)
		o := cli.OutputFlags(fs, &out)
		if err := fs.Parse([]string{"-format", format}); err != nil {
			t.Fatal(err)
		}
		r := &report.Report{Names: []string{"a.test"}}
		r.Add(report.Result{ID: "zone.exists", Status: report.StatusPass, Required: true})
		r.Compute()
		if code := finish(o, r, results, true, &errOut); code != 0 {
			t.Errorf("%s: exit %d %s", format, code, errOut.String())
		}
		for _, want := range []string{"very bad", "not installed", external.Notice} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: no %q in %s", format, want, out.String())
			}
		}
	}
}
