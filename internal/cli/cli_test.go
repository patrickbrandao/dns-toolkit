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

func TestNameservers(t *testing.T) {
	got := nameservers("# nameserver 192.0.2.9\nsearch x.test\nnameserver 192.0.2.1\n nameserver\t2001:db8::1 # b\nnameserver 192.0.2.1\nnameserver\n")
	if strings.Join(got, " ") != "192.0.2.1 2001:db8::1" {
		t.Errorf("%q", got)
	}
}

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
	r.Partial = true
	if code, _ := run(); code != 0 {
		t.Errorf("a part is inconclusive: %d", code)
	}
	if code, _ := run("-strict"); code != 1 {
		t.Errorf("a part is inconclusive, -strict: %d", code)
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

func TestFormats(t *testing.T) {
	doc := struct {
		Tool  string           `json:"tool"`
		Items []map[string]any `json:"items"`
		Names []string         `json:"names"`
		None  []int            `json:"none"`
		N     int              `json:"n"`
	}{"x", []map[string]any{{"a": "<b>"}, {"a": 2}}, []string{"y"}, nil, 3}
	const lines = `{"line":"items","a":"<b>"}
{"line":"items","a":2}
{"line":"names","value":"y"}
{"line":"summary","tool":"x","n":3}
`
	run := func(args ...string) string {
		var out, errOut bytes.Buffer
		a := New("prog", "", "", &out, &errOut)
		if _, stop := a.Parse(args); stop {
			return "stop: " + errOut.String()
		}
		if !a.JSON() {
			return "text"
		}
		a.WriteJSON(doc, "items", "names", "none")
		return out.String()
	}
	for _, args := range [][]string{{"-jsonl"}, {"-format", "jsonl"}, {"-json", "-jsonl"}, {"-format=jsonl", "-json=false"}} {
		if got := run(args...); got != lines {
			t.Errorf("%q:\n%s", args, got)
		}
	}
	for _, args := range [][]string{{}, {"-format", "text"}, {"-json", "-json=false"}} {
		if got := run(args...); got != "text" {
			t.Errorf("%q: %s", args, got)
		}
	}
	want, _ := json.MarshalIndent(doc, "", "  ")
	if got := run("-json"); got != strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(want))+"\n" {
		t.Errorf("-json:\n%s", got)
	}
	if got := run("-format", "xml"); !strings.Contains(got, "text, json or jsonl") {
		t.Errorf("-format xml: %s", got)
	}
}

// The colour decision is about stdout, not about the buffer before it.
func TestBuffer(t *testing.T) {
	var out bytes.Buffer
	a := New("prog", "", "", &out, &bytes.Buffer{})
	a.Parse([]string{"-color"})
	flush := a.Buffer()
	_ = a.Line("x", 1)
	if out.Len() != 0 || !a.UI().Color {
		t.Errorf("not buffered, or without colours: %q", out.String())
	}
	if err := flush(); err != nil || !strings.HasSuffix(out.String(), "}\n") {
		t.Errorf("%v %q", err, out.String())
	}
}
