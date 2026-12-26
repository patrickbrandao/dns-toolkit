package rrcheck

import (
	"strings"
	"testing"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/zonefile"
)

func parse(t *testing.T, lines ...string) (out []dnsmsg.RR) {
	t.Helper()
	for _, l := range lines {
		rr, err := zonefile.ParseRecord(l, "x.test", 60)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		out = append(out, rr)
	}
	return out
}

func TestScore(t *testing.T) {
	must, should, none := report.Must("RFC 1 §1"), report.Should("RFC 1 §1"), report.None("RFC 1 §1")
	f, w := Problem{Status: fail, Ref: none}, func(r report.Ref) Problem { return Problem{Status: warn, Ref: r} }
	for name, tc := range map[string]struct {
		problems []Problem
		want     int
	}{
		"none":             {nil, 100},
		"info":             {[]Problem{{Status: info, Ref: must}}, 100},
		"practice":         {[]Problem{w(none)}, 90},
		"SHOULD":           {[]Problem{w(should)}, 80},
		"MUST":             {[]Problem{w(must)}, 70},
		"two warnings":     {[]Problem{w(must), w(none)}, 60},
		"many warnings":    {[]Problem{w(must), w(must), w(must), w(must)}, 50},
		"failure":          {[]Problem{f}, 40},
		"failure, warning": {[]Problem{f, w(should)}, 20},
		"two failures":     {[]Problem{f, f}, 0},
		"refused":          {[]Problem{{Status: fail, Ref: none, Refused: true}}, 0},
	} {
		if got := Score(tc.problems); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}

// A problem of one record is not of its neighbours; one of the set is of all.
func TestScores(t *testing.T) {
	m := &dnsmsg.Message{Answers: parse(t, "a A 192.0.2.1", "a A 127.0.0.1", "A.x.test. A 10.0.0.1", "@ MX 0 .", "@ MX 5 a", "a HINFO x y", "a HINFO x z", "a SSHFP 4 2 abcd")}
	m.Answers = append(m.Answers, dnsmsg.RR{Name: "b.x.test", Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN, Data: []byte{1, 2, 3}},
		dnsmsg.RR{Name: "c.x.test", Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN},
		dnsmsg.RR{Name: "version.bind", Type: dnsmsg.TypeTXT, Class: 3, Data: []byte{1, 'x'}})
	found, unjudged := Answer(m, m.Answers)
	if strings.Join(unjudged, ",") != "HINFO" {
		t.Errorf("unjudged: %q", unjudged)
	}
	got := map[string]int{}
	for _, f := range found {
		for _, s := range f.Scores() {
			got[s.Name+" "+s.Type+" "+s.Data] = s.Score
		}
	}
	want := map[string]int{"a.x.test. A 192.0.2.1": 100, "a.x.test. A 127.0.0.1": 90, "a.x.test. A 10.0.0.1": 100, "x.test. MX 0 .": 40, "x.test. MX 5 a.x.test.": 40, "a.x.test. SSHFP 4 2 ABCD": 0}
	broken := 0
	for k, n := range got {
		if w, ok := want[k]; ok && w != n {
			t.Errorf("%s: %d, want %d", k, n, w)
		} else if !ok && n == 0 {
			broken++
		}
	}
	if len(got) != len(want)+2 || broken != 2 {
		t.Errorf("%v", got)
	}
	total := Total(found)
	if total.Judged != 8 || total.Lowest != 0 || total.Below != 6 || total.Average != (100+90+100+40+40)/8 || total.Records[0].Score != 0 || total.Records[5].Score != 90 {
		t.Errorf("%+v", total)
	}
	if Total(nil) != nil {
		t.Error("a total of nothing")
	}
	res := Results(found, true)
	if len(res) != 3 || res[0].ID != "record.a" || !res[0].Required || res[1].ID != "record.mx" || res[1].Required || !res[2].Required || Results(found, false)[2].Required {
		t.Errorf("%+v", res)
	}
}

// What a record says goes to the terminal.
func TestCleanText(t *testing.T) {
	for _, l := range []string{`_dmarc TXT "v=DMARC1; p=\027[31m"`, `_mta-sts TXT "v=STSv1; id=\027"`, `@ TXT "v=spf1 \027[2Jx -all"`, `_http._tcp URI 1 1 "\027[31m"`} {
		rr := parse(t, l)[0]
		f := Judge(rr.Name, rr.Type, [][]byte{rr.Data})
		for _, s := range f.Scores() {
			if len(s.Problems) == 0 {
				t.Errorf("%s: no problem", l)
			}
			for _, p := range s.Problems {
				if strings.Contains(p.Detail, "\x1b") || strings.Contains(s.Data, "\x1b") {
					t.Errorf("%s: %q %q", l, p.Detail, s.Data)
				}
			}
		}
	}
}
