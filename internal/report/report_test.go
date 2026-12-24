package report

import (
	"testing"
	"time"
)

func TestJitterUsesArrivalOrder(t *testing.T) {
	r := &Report{}
	for _, ms := range []int{10, 30, 10, 30} {
		r.AddLatency("UDP", time.Duration(ms)*time.Millisecond)
	}
	st := r.Stats()[0]
	if st.JitterMS != 20 {
		t.Errorf("jitter = %v ms, want 20", st.JitterMS)
	}
	if st.MinMS != 10 || st.MaxMS != 30 || st.AvgMS != 20 {
		t.Errorf("unexpected stats: %+v", st)
	}
}

func TestVerdict(t *testing.T) {
	cases := []struct {
		name   string
		reason string
		res    []Result
		want   Verdict
	}{
		{"pass", "", []Result{{Status: StatusPass, Required: true}}, VerdictCompliant},
		{"warning", "", []Result{{Status: StatusWarn}}, VerdictCompliant},
		{"optional failure", "", []Result{{Status: StatusFail}}, VerdictCore},
		{"refused", "REFUSED", []Result{{Status: StatusWarn}}, VerdictInconclusive},
		{"required failure wins", "REFUSED", []Result{{Status: StatusFail, Required: true}}, VerdictNonCompliant},
	}
	for _, tc := range cases {
		r := &Report{Inconclusive: tc.reason, Results: tc.res}
		r.Compute()
		if got := r.Verdict(); got != tc.want {
			t.Errorf("%s: verdict %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestScore(t *testing.T) {
	results := func(status Status, n int) (out []Result) {
		for i := 0; i < n; i++ {
			out = append(out, Result{Status: status})
		}
		return out
	}
	required := func(status Status) Result { return Result{Status: status, Required: true} }
	cases := []struct {
		name string
		res  []Result
		want int
		ok   bool
	}{
		{"all pass", append(results(StatusPass, 3), required(StatusPass)), 100, true},
		{"info and skip do not count", append(results(StatusInfo, 9), Result{Status: StatusPass}, Result{Status: StatusSkip}), 100, true},
		{"a warning is worth half", append(results(StatusPass, 1), results(StatusWarn, 1)...), 75, true},
		{"one warning in many is not 100", append(results(StatusPass, 400), results(StatusWarn, 1)...), 99, true},
		{"required counts as five", append(results(StatusFail, 5), required(StatusPass)), 50, true},
		{"a required failure caps the score", append(results(StatusPass, 95), required(StatusFail)), 49, true},
		{"nothing conclusive", results(StatusInfo, 2), 0, false},
	}
	for _, tc := range cases {
		r := &Report{Results: tc.res, Overview: true}
		r.Compute()
		if got, ok := r.Score(); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %d %v, want %d %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
	r := &Report{Results: results(StatusWarn, 1), Overview: true, Inconclusive: "REFUSED"}
	r.Compute()
	if n, ok := r.Score(); ok {
		t.Errorf("inconclusive run has the score %d", n)
	}
	if _, ok := (&Report{Results: results(StatusPass, 1)}).Score(); ok {
		t.Error("report without overview has a score")
	}
}

func TestTopFindings(t *testing.T) {
	r := &Report{Overview: true, Results: []Result{
		{ID: "a", Status: StatusWarn}, {ID: "b", Status: StatusPass}, {ID: "c", Status: StatusFail, Name: "one"},
		{ID: "c", Status: StatusFail, Name: "two"}, {ID: "d", Status: StatusFail, Required: true}, {ID: "e", Status: StatusWarn},
	}}
	var ids string
	for _, res := range r.TopFindings() {
		ids += res.ID + res.Name + " "
	}
	if ids != "d cone a " {
		t.Errorf("findings %q", ids)
	}
}
