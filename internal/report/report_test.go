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
