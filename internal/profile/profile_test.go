package profile_test

import (
	"slices"
	"strings"
	"testing"

	"dnstoolkit/internal/checker"
	"dnstoolkit/internal/delegation"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
)

func TestFind(t *testing.T) {
	if p, err := profile.Find(""); p != nil || err != nil {
		t.Errorf("no name: %v, %v", p, err)
	}
	if _, err := profile.Find("nope"); err == nil || !strings.Contains(err.Error(), "zonemaster, icann-rst") {
		t.Errorf("unknown name: %v", err)
	}
	for _, p := range profile.All() {
		if got, err := profile.Find(p.Name); got != p || err != nil {
			t.Errorf("%s: %v, %v", p.Name, got, err)
		}
	}
}

// Every rule is about a check that exists and a case of the suite.
func TestRules(t *testing.T) {
	ids := append(checker.IDs(), delegation.IDs()...)
	for _, p := range profile.All() {
		if problems := p.Verify(ids); len(problems) > 0 {
			t.Errorf("%s: %s", p.Name, strings.Join(problems, "; "))
		}
	}
}

func result(id, variant string, s report.Status) report.Result {
	return report.Result{ID: id, Variant: variant, Status: s}
}

func TestApply(t *testing.T) {
	const pass, fail, warn, info = report.StatusPass, report.StatusFail, report.StatusWarn, report.StatusInfo
	untested := result("edns.badvers", "", warn)
	untested.Untested = true
	for _, tc := range []struct {
		name     string
		in       report.Result
		zm, rst  report.Status // empty: left out
		required bool          // with icann-rst
	}{
		{"a pass stays", result("transport.tcp", "", pass), pass, pass, true},
		{"severity goes down", result("transport.tcp", "", fail), warn, fail, true},
		{"severity goes up", result("edns.badvers", "", warn), warn, fail, true},
		{"nothing was seen", untested, warn, warn, false},
		{"information stays", result("edns.unknown-flag", "", info), info, info, true},
		{"kind of problem", result("consistency.parent-child", "extra", warn), info, info, false},
		{"other kind", result("consistency.parent-child", "", warn), fail, fail, true},
		{"information that is a problem", result("dnssec.ds", "unsigned", info), info, fail, true},
		{"unknown kind", result("dnssec.ds", "other", info), info, info, true},
		{"skipped by one", result("security.axfr", "", fail), info, "", false},
		{"not in a profile", result("transport.dot", "", warn), "", "", false},
	} {
		for name, want := range map[string]report.Status{"zonemaster": tc.zm, "icann-rst": tc.rst} {
			p, _ := profile.Find(name)
			r := &report.Report{Results: []report.Result{tc.in}}
			p.Apply(r, "dns-compliance", checker.IDs())
			switch {
			case want == "" && len(r.Results) == 0:
			case want == "" || len(r.Results) == 0 || r.Results[0].Status != want:
				t.Errorf("%s, %s: %+v, want %s", tc.name, name, r.Results, want)
			case name == "icann-rst" && r.Results[0].Required != tc.required:
				t.Errorf("%s, %s: required %v", tc.name, name, r.Results[0].Required)
			}
		}
	}
}

// One dead server is a warning, and no server at all is an error.
func TestEveryServerFails(t *testing.T) {
	p, _ := profile.Find("zonemaster")
	run := func(statuses ...report.Status) []report.Status {
		r := &report.Report{}
		for _, s := range statuses {
			r.Add(result("ns.udp", "", s))
		}
		p.Apply(r, "dns-delegation", delegation.IDs())
		var out []report.Status
		for _, res := range r.Results {
			out = append(out, res.Status)
		}
		return out
	}
	if got := run("PASS", "FAIL"); !slices.Equal(got, []report.Status{"PASS", "WARN"}) {
		t.Errorf("one of two: %v", got)
	}
	if got := run("FAIL", "FAIL"); !slices.Equal(got, []report.Status{"FAIL", "FAIL"}) {
		t.Errorf("both: %v", got)
	}
}

// The report never passes for the suite, and says what is missing.
func TestNotice(t *testing.T) {
	for _, p := range profile.All() {
		r := &report.Report{}
		p.Apply(r, "dns-compliance", checker.IDs())
		if r.Profile == nil || r.Profile.Name != p.Name || !strings.Contains(r.Profile.Notice, "certifies nothing") ||
			!strings.Contains(r.Profile.Notice, "dns-delegation -profile "+p.Name) {
			t.Errorf("%s: %+v", p.Name, r.Profile)
		}
		missing := strings.Join(r.Profile.NotCovered, "; ")
		if !strings.Contains(missing, "Nameserver04") || strings.Contains(missing, "Nameserver10") || !strings.Contains(missing, "DNSSEC") {
			t.Errorf("%s does not cover: %s", p.Name, missing)
		}
	}
	r := &report.Report{Results: []report.Result{result("transport.dot", "", report.StatusWarn)}}
	var none *profile.Profile
	none.Apply(r, "dns-compliance", nil)
	if r.Profile != nil || len(r.Results) != 1 {
		t.Errorf("without a profile: %+v", r)
	}
}
