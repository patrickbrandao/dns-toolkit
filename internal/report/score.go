package report

import "sort"

// RecordScore is what a DNS record is worth, from 0 to 100, and why.
type RecordScore struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Data     string          `json:"data"`
	Score    int             `json:"score"`
	Problems []RecordProblem `json:"problems"`
}

// RecordProblem is one reason; Weight is how many points it takes.
type RecordProblem struct {
	Status Status `json:"status"`
	Detail string `json:"detail"`
	RFC    string `json:"rfc"`
	Level  Level  `json:"level"`
	Weight int    `json:"weight"`
}

// RecordScores sums up the scores of many records. An average alone would hide a broken
// record among many good ones, so the lowest goes with it.
type RecordScores struct {
	Judged  int `json:"judged"`  // records whose content has rules
	Average int `json:"average"` // rounded down: 100 means that every record has 100
	Lowest  int `json:"lowest"`
	Below   int `json:"below"` // how many have less than 100
	// Records are those below 100, from the lowest, up to MaxRecordScores.
	Records []RecordScore `json:"records"`
}

// MaxRecordScores bounds the records listed in RecordScores.
const MaxRecordScores = 1000

// SumScores returns nil without scores.
func SumScores(all []RecordScore) *RecordScores {
	if len(all) == 0 {
		return nil
	}
	out := &RecordScores{Judged: len(all), Lowest: 100, Records: []RecordScore{}}
	sum := 0
	for _, r := range all {
		sum += r.Score
		out.Lowest = min(out.Lowest, r.Score)
		if r.Score < 100 {
			out.Records = append(out.Records, r)
		}
	}
	out.Average, out.Below = sum/len(all), len(out.Records)
	sort.SliceStable(out.Records, func(i, j int) bool { return out.Records[i].Score < out.Records[j].Score })
	if len(out.Records) > MaxRecordScores {
		out.Records = out.Records[:MaxRecordScores]
	}
	return out
}
