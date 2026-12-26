package rrcheck

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// Group is the group of the results of Results.
const Group = "Records"

// maxExamples bounds how many problems a result lists.
const maxExamples = 8

// Found is a set of records and what is wrong with it.
type Found struct {
	Name     string
	Type     uint16
	Data     [][]byte
	Problems []Problem
	// Elsewhere are the problems that another check already tells. They count for the
	// score of the records, and are not repeated in the results.
	Elsewhere []Problem
}

// Judge is Set with what was judged.
func Judge(name string, typ uint16, data [][]byte) Found {
	return Found{Name: name, Type: typ, Data: data, Problems: Set(name, typ, data)}
}

// Answer judges the records of a section of a message. The types without rules for their
// content, of which only the format is checked, come in unjudged.
func Answer(m *dnsmsg.Message, section []dnsmsg.RR) (found []Found, unjudged []string) {
	type key struct {
		name string
		typ  uint16
	}
	at := map[key]int{}
	for _, rr := range section {
		if rr.Type == dnsmsg.TypeOPT || rr.Type == dnsmsg.TypeTSIG || rr.Class != dnsmsg.ClassIN {
			continue
		}
		name := dnsmsg.LowerName(rr.Name)
		data, err := m.Expand(rr)
		if err == nil && len(data) == 0 {
			err = dnsmsg.CheckRDATA(rr.Type, data)
		}
		if err != nil {
			found = append(found, Found{Name: name, Type: rr.Type, Data: [][]byte{rr.Data}, Problems: []Problem{{Status: fail, Refused: true,
				Ref: report.None("RFC 1035 §3.2.1"), Text: fmt.Sprintf("the data do not have the format of the type: %v", err)}}})
			continue
		}
		if !Judged(rr.Type) {
			if t := dnsmsg.TypeName(rr.Type); !slices.Contains(unjudged, t) {
				unjudged = append(unjudged, t)
			}
			continue
		}
		k := key{name, rr.Type}
		i, ok := at[k]
		if !ok {
			i = len(found)
			at[k] = i
			found = append(found, Found{Name: name, Type: rr.Type})
		}
		found[i].Data = append(found[i].Data, data)
	}
	for k, i := range at {
		found[i].Problems = Set(k.name, k.typ, found[i].Data)
	}
	return found, unjudged
}

// Results gives a result for each type, "record.mx", with the worst problems first. In a
// zone, what makes BIND refuse to load it is required.
func Results(found []Found, zone bool) []report.Result {
	byType := map[int][]Found{}
	var types []int
	for _, f := range found {
		t := int(f.Type)
		if byType[t] == nil {
			types = append(types, t)
		}
		byType[t] = append(byType[t], f)
	}
	sort.Ints(types)
	var out []report.Result
	for _, t := range types {
		typ := uint16(t)
		type item struct {
			Problem
			name string
		}
		var list []item
		count := 0
		for _, f := range byType[t] {
			count += len(f.Data)
			for _, p := range f.Problems {
				list = append(list, item{p, f.Name})
			}
		}
		text := dnsmsg.TypeName(typ)
		ref, status, detail, required := Source(typ), report.StatusPass, fmt.Sprint(count), false
		if len(list) > 0 {
			sort.SliceStable(list, func(i, j int) bool { return list[i].rank() < list[j].rank() })
			ref = list[0].Ref
			var parts []string
			for i, x := range list {
				if i == maxExamples {
					parts = append(parts, fmt.Sprintf("and %d more", len(list)-i))
					break
				}
				part := dnsmsg.Dotted(x.name) + ": " + x.Text
				if x.Ref != ref {
					part += " (" + x.Ref.RFC + ")"
				}
				parts = append(parts, part)
			}
			status, detail, required = list[0].Status, strings.Join(parts, "; "), zone && list[0].Refused
		}
		out = append(out, report.Result{ID: "record." + strings.ToLower(text), Group: Group, Check: text + " says something valid", Status: status, Required: required, Detail: detail, RFC: ref.RFC, Level: ref.Level})
	}
	return out
}

// rank orders the problems, from the worst.
func (p Problem) rank() int {
	switch {
	case p.Refused:
		return 0
	case p.Status == fail:
		return 1
	case p.Status == warn:
		return 2
	}
	return 3
}
