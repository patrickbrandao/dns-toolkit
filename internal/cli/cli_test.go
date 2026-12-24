package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/report"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		stop bool
		out  string
	}{{[]string{"-version"}, 0, true, "prog "}, {[]string{"-h"}, 0, true, ""}, {[]string{"-nope"}, 2, true, ""}, {[]string{"x"}, 0, false, ""}} {
		var out, errOut bytes.Buffer
		code, stop := New("prog", "does things", "\n  %s x\n", &out, &errOut).Parse(tc.args)
		if code != tc.code || stop != tc.stop || !strings.HasPrefix(out.String(), tc.out) {
			t.Errorf("%q: %d %v %q", tc.args, code, stop, out.String())
		}
		if tc.args[0] == "-h" && (!strings.Contains(errOut.String(), "  prog x\n") || strings.Contains(errOut.String(), "%!")) {
			t.Errorf("usage: %s", errOut.String())
		}
	}
}

func TestReport(t *testing.T) {
	r := &report.Report{}
	r.Add(report.Result{ID: "a.b", Group: "g", Name: "t", Status: report.StatusWarn})
	r.Compute()
	run := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		a := New("prog", "", "", &out, &errOut)
		a.StrictFlag()
		if code, stop := a.Parse(args); stop {
			t.Fatal(code, errOut.String())
		}
		return a.ReportWith(r, map[string]any{"more": []int{1}}), out.String()
	}
	if code, out := run(); code != 0 || !strings.Contains(out, "t") {
		t.Errorf("text: %d %s", code, out)
	}
	if code, _ := run("-strict"); code != 1 {
		t.Errorf("-strict: %d", code)
	}
	code, out := run("-json")
	var doc struct {
		More    []int
		Results []struct{ ID string }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 || len(doc.More) != 1 || len(doc.Results) != 1 || doc.Results[0].ID != "a.b" {
		t.Errorf("-json: %d %v\n%s", code, err, out)
	}
	r.Inconclusive = "no answer"
	if code, _ := run(); code != 1 {
		t.Errorf("inconclusive: %d", code)
	}
}

func TestServer(t *testing.T) {
	notPEM := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(notPEM, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		ok   bool
	}{{nil, true}, {[]string{"-4"}, true}, {[]string{"-source", "127.0.0.1"}, true}, {[]string{"-4", "-6"}, false}, {[]string{"-source", "x"}, false},
		{[]string{"-pin", "AAAA"}, false}, {[]string{"-ca", notPEM}, false}, {[]string{"-timeout", "0s"}, false}} {
		a := New("prog", "", "", &bytes.Buffer{}, &bytes.Buffer{})
		c := a.ConnFlags(time.Second)
		if _, stop := a.Parse(tc.args); stop {
			t.Fatal(tc.args)
		}
		if _, err := c.Server("127.0.0.1"); (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.args, err)
		}
	}
}
