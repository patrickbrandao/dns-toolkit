package rrcheck

import (
	"sort"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// What each kind of problem takes from the 100 points of a record. A failure leaves less
// than half, and warnings alone never do: a record that does not work is always below one
// that does.
const (
	weightRefused  = 100 // no zone with it is loaded
	weightFail     = 60
	weightRule     = 30 // a warning that goes against a MUST
	weightAdvice   = 20 // against a SHOULD
	weightPractice = 10 // against what no RFC demands
	leastWithWarn  = 50
)

// Weight is what the problem takes from the score of the record.
func (p Problem) Weight() int {
	switch {
	case p.Refused:
		return weightRefused
	case p.Status == fail:
		return weightFail
	case p.Status != warn:
		return 0
	case p.Ref.Level == report.LevelMust:
		return weightRule
	case p.Ref.Level == report.LevelShould:
		return weightAdvice
	}
	return weightPractice
}

// Score gives a record from 0 to 100 points, from all that is wrong with it.
func Score(problems []Problem) int {
	score, failed := 100, false
	for _, p := range problems {
		score -= p.Weight()
		failed = failed || p.Status == fail
	}
	if failed {
		return max(score, 0)
	}
	return max(score, leastWithWarn)
}

// Scores gives the score of each record of the set, with the reasons.
func (f Found) Scores() []report.RecordScore {
	out := make([]report.RecordScore, len(f.Data))
	for i, d := range f.Data {
		r := report.RecordScore{Name: dnsmsg.Dotted(f.Name), Type: dnsmsg.TypeName(f.Type), Data: dnsmsg.RDATAText(f.Type, d), Problems: []report.RecordProblem{}}
		var mine []Problem
		for _, p := range append(append([]Problem{}, f.Problems...), f.Elsewhere...) {
			if p.Record == 0 || p.Record == i+1 {
				mine = append(mine, p)
			}
		}
		sort.SliceStable(mine, func(i, j int) bool { return mine[i].rank() < mine[j].rank() })
		for _, p := range mine {
			r.Problems = append(r.Problems, report.RecordProblem{Status: p.Status, Detail: p.Text, RFC: p.Ref.RFC, Level: p.Ref.Level, Weight: p.Weight()})
		}
		r.Score = Score(mine)
		out[i] = r
	}
	return out
}

// Total sums up the scores of many sets; nil when there is no record to judge.
func Total(found []Found) *report.RecordScores {
	var all []report.RecordScore
	for _, f := range found {
		all = append(all, f.Scores()...)
	}
	return report.SumScores(all)
}
