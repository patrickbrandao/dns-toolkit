package dnsmock

import "testing"

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"-h"}, 0},
		{[]string{"-version"}, 0},
		{[]string{"-nope"}, 2},
		{[]string{"-port", "99999"}, 1},
		{[]string{"-fault", "nope"}, 2},
		{[]string{"-lab", "-fault", "servfail"}, 2}, {[]string{"-root-rollover"}, 2},
	}
	for _, tc := range cases {
		if got := run(tc.args); got != tc.want {
			t.Errorf("run(%q) = %d, want %d", tc.args, got, tc.want)
		}
	}
}
