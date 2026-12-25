// Package profile selects checks and changes their severity to those that a known
// test suite gives to the same problem. It has no I/O.
//
// A profile takes from the suite its list of cases and its levels, as documented.
// It is not the suite: each check only covers part of the case it is matched with.
package profile

import (
	"fmt"
	"slices"
	"strings"

	"dnstoolkit/internal/report"
)

// Rule is what a problem found by one check is worth.
type Rule struct {
	Case   string        // case of the suite about the same problem; empty when there is none
	Status report.Status // FAIL for ERROR and CRITICAL, WARN for WARNING, INFO for NOTICE

	// All replaces Status, when set, if the check finds a problem in every server.
	All report.Status
}

// Profile is a selection of checks. Rules are indexed by check ID, or by
// "ID/variant" for one kind of problem of that check (see report.Result.Variant).
type Profile struct {
	Name  string
	Suite string // the suite and the version of its documents that was read
	rules map[string]Rule
	cases []string // every case of the suite, in order
	other string   // what else the suite does
}

// All lists the profiles.
func All() []*Profile { return []*Profile{zonemaster, icannRST} }

// Names lists the names of the profiles, for messages.
func Names() string {
	var names []string
	for _, p := range All() {
		names = append(names, p.Name)
	}
	return strings.Join(names, ", ")
}

// Find returns the profile with the given name, or nil when name is empty.
func Find(name string) (*Profile, error) {
	if name == "" {
		return nil, nil
	}
	for _, p := range All() {
		if p.Name == name {
			return p, nil
		}
	}
	return nil, fmt.Errorf("unknown profile %q; the profiles are: %s", name, Names())
}

// Has reports whether the profile uses the check with the given ID. Without a
// profile, every check is used.
func (p *Profile) Has(id string) bool {
	if p == nil {
		return true
	}
	_, ok := p.rules[id]
	return ok
}

// Verify lists what is wrong with the rules: checks that are not in ids, and cases
// that are not of the suite. It is for tests.
func (p *Profile) Verify(ids []string) []string {
	var out []string
	for key, rule := range p.rules {
		id, _, kind := strings.Cut(key, "/")
		if !slices.Contains(ids, id) {
			out = append(out, "unknown check "+id)
		}
		if _, ok := p.rules[id]; kind && !ok {
			out = append(out, key+" without a rule for "+id)
		}
		if severity[rule.Status] == 0 {
			out = append(out, key+" without a status")
		}
		for _, c := range strings.Split(rule.Case, ", ") {
			if c != "" && !slices.Contains(p.cases, c) {
				out = append(out, key+": unknown case "+c)
			}
		}
	}
	return out
}

// rule returns the rule for res; own says that it is only for that kind of problem.
func (p *Profile) rule(res report.Result) (r Rule, own bool) {
	if res.Variant != "" {
		if r, ok := p.rules[res.ID+"/"+res.Variant]; ok {
			return r, true
		}
	}
	return p.rules[res.ID], false
}

// severity orders the statuses of a problem.
var severity = map[report.Status]int{report.StatusInfo: 1, report.StatusWarn: 2, report.StatusFail: 3}

// Apply leaves in r only the checks of the profile, with its severities, and says
// what the profile does not cover. tool is the name of the program, and checks the
// IDs of all its checks. Call it before r.Compute.
func (p *Profile) Apply(r *report.Report, tool string, checks []string) {
	if p == nil {
		return
	}
	r.Results = slices.DeleteFunc(r.Results, func(res report.Result) bool { return !p.Has(res.ID) })
	r.CapabilityDefs = slices.DeleteFunc(slices.Clone(r.CapabilityDefs), func(d report.CapabilityDef) bool { return !p.Has(d.CheckID) })

	problem := func(res report.Result) bool {
		return res.Status == report.StatusFail || res.Status == report.StatusWarn
	}
	ok := map[string]bool{}
	for _, res := range r.Results {
		if !problem(res) {
			ok[res.ID] = true
		}
	}
	for i := range r.Results {
		res := &r.Results[i]
		rule, own := p.rule(*res)
		status := rule.Status
		if rule.All != "" && !ok[res.ID] {
			status = rule.All
		}
		res.Case, res.Required = rule.Case, status == report.StatusFail
		switch {
		case !problem(*res) && !own:
		case res.Untested && severity[status] > severity[res.Status]:
			res.Required = false // nothing was seen that could be more serious
		default:
			res.Status = status
		}
	}

	r.Profile = &report.Profile{
		Name: p.Name,
		Notice: fmt.Sprintf("inspired by %s; it is not that suite, it does not predict its result and it certifies nothing. "+
			"Each check covers only part of the case it names", p.Suite),
		NotCovered: p.notCovered(checks),
	}
	if p.other != "" {
		r.Profile.NotCovered = append(r.Profile.NotCovered, p.other)
	}
	for _, other := range []string{"dns-compliance", "dns-delegation"} {
		if other != tool {
			r.Profile.Notice += fmt.Sprintf("; %s -profile %s covers other cases", other, p.Name)
		}
	}
}

// notCovered lists the cases of the suite that no check of the program is about.
func (p *Profile) notCovered(checks []string) []string {
	covered := map[string]bool{}
	for key, rule := range p.rules {
		id, _, _ := strings.Cut(key, "/")
		if slices.Contains(checks, id) {
			for _, c := range strings.Split(rule.Case, ", ") {
				covered[c] = true
			}
		}
	}
	var out []string
	for _, c := range p.cases {
		if !covered[c] {
			out = append(out, c)
		}
	}
	return compact(out)
}

// compact joins cases of one module: "Zone01", "Zone02", "Zone04" become "Zone01, 02, 04".
func compact(cases []string) []string {
	var out []string
	last := ""
	for _, c := range cases {
		module := strings.TrimRight(c, "0123456789")
		if module == last && len(module) < len(c) {
			out[len(out)-1] += ", " + c[len(module):]
			continue
		}
		out, last = append(out, c), module
	}
	return out
}
