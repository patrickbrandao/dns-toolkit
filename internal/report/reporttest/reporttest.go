// Package reporttest has what the tests of the programs with a report share.
package reporttest

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"dnstoolkit/internal/report"
)

var row = regexp.MustCompile("(?m)^\\| `([a-z0-9-]+\\.[a-z0-9-]+)` \\| ([A-Z, ]+) \\| ([^|]+) \\|")

// Levels reads the table of levels in docs/RFC-CHECKLIST.md: the levels that the
// results of each check may have, with the usual one first.
func Levels(t *testing.T) map[string][]report.Level {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(here), "../../../docs/RFC-CHECKLIST.md"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]report.Level{}
	for _, m := range row.FindAllStringSubmatch(string(data), -1) {
		var levels []report.Level
		for _, l := range strings.Split(m[2], ", ") {
			levels = append(levels, report.Level(l))
		}
		// Two programs may have a check with the same ID.
		if old := out[m[1]]; old != nil && !slices.Equal(old, levels) {
			t.Errorf("%s has the levels %v and %v in the table", m[1], old, levels)
		}
		out[m[1]] = levels
	}
	return out
}

// Check fails when the check does not declare the level of its citation, or when
// the documentation says something else.
func Check(t *testing.T, id string, ref report.Ref) {
	t.Helper()
	if ref.RFC == "" || !ref.Level.Valid() {
		t.Errorf("%s: %+v does not declare an RFC and a level; use report.Must, Should, May or None", id, ref)
	}
	if l := Levels(t)[id]; len(l) == 0 || l[0] != ref.Level {
		t.Errorf("%s is %s here, but docs/RFC-CHECKLIST.md says %v", id, ref.Level, l)
	}
}

// Results fails when a result has no level, or one that is not documented.
func Results(t *testing.T, results []report.Result) {
	t.Helper()
	levels := Levels(t)
	for _, res := range results {
		id := res.ID
		if strings.HasPrefix(id, "types.") {
			id = "types.any"
		} else if strings.HasPrefix(id, "record.") {
			id = "record.any"
		}
		if !slices.Contains(levels[id], res.Level) {
			t.Errorf("%s (%s %q, %s) has the level %q, but docs/RFC-CHECKLIST.md says %v", res.ID, res.Status, res.Detail, res.RFC, res.Level, levels[id])
		}
	}
}
