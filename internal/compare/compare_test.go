package compare

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"dnstoolkit/internal/answer"
)

func ans(rcode string, flags []string, ttl uint32, ips ...string) answer.Answer {
	a := answer.Answer{Rcode: rcode, Flags: flags}
	for _, ip := range ips {
		a.Records = append(a.Records, answer.Record{Name: "a.test", Type: "A", TTL: ttl, Data: ip})
	}
	return a
}

func TestDiff(t *testing.T) {
	base := ans("NOERROR", []string{"AA"}, 300, "192.0.2.1", "192.0.2.2")
	for name, tc := range map[string]struct {
		got  answer.Answer
		opt  Options
		want []string
	}{
		"equal":            {ans("NOERROR", []string{"AA"}, 300, "192.0.2.2", "192.0.2.1"), Options{TTL: true, Flags: true}, nil},
		"ttl ignored":      {ans("NOERROR", []string{"RA"}, 10, "192.0.2.1", "192.0.2.2"), Options{}, nil},
		"ttl":              {ans("NOERROR", nil, 10, "192.0.2.1", "192.0.2.2"), Options{TTL: true}, []string{"ttl 10, expected 300", "ttl 10, expected 300"}},
		"flags":            {ans("NOERROR", []string{"RA"}, 300, "192.0.2.1", "192.0.2.2"), Options{Flags: true}, []string{"flags [RA], expected [AA]"}},
		"records":          {ans("NOERROR", nil, 300, "192.0.2.1", "192.0.2.3"), Options{}, []string{"missing a.test A 192.0.2.2", "extra   a.test A 192.0.2.3"}},
		"rcode":            {ans("NXDOMAIN", nil, 0), Options{}, []string{"rcode NXDOMAIN, expected NOERROR", "missing", "missing"}},
		"no answer at all": {answer.Answer{Error: "timeout"}, Options{}, []string{"no answer: timeout"}},
	} {
		got := Diff(base, tc.got, tc.opt)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
			continue
		}
		for i := range got {
			if !strings.HasPrefix(got[i], tc.want[i]) {
				t.Errorf("%s: %q, want prefix %q", name, got[i], tc.want[i])
			}
		}
	}
	down := answer.Answer{Error: "timeout"}
	if len(Diff(down, base, Options{})) == 0 || len(Diff(down, down, Options{})) == 0 {
		t.Error("an unanswered question was reported as equal")
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	s := NewSnapshot("192.0.2.53", []answer.Question{{Name: "a.test", Type: "A"}}, []answer.Answer{ans("NOERROR", []string{"AA"}, 300, "192.0.2.1")})
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSnapshot(path)
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Errorf("got %+v, %v; want %+v", got, err, s)
	}
	if _, err := LoadSnapshot(path + ".missing"); err == nil {
		t.Error("missing file accepted")
	}
}
