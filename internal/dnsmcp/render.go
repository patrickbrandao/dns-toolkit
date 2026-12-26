package dnsmcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/mcp"
)

const resultURI = "dns://result/"

// pack writes data as the result of a tool: the same JSON as text, for the clients
// that only read that, and as an object.
func (s *Server) pack(data map[string]any) *mcp.Result {
	raw := encode(data)
	return &mcp.Result{Content: []mcp.Content{mcp.Text(string(raw))}, Structured: json.RawMessage(raw)}
}

func encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSpace(b.Bytes())
}

// render shows an outcome with the detail asked for, in the space there is.
func (s *Server) render(o *outcome, detail string) *mcp.Result {
	if o.Failure != "" && o.Data == nil {
		return &mcp.Result{Content: []mcp.Content{mcp.Text(o.Failure)}, IsError: true}
	}
	problem, summary := verdict(o)
	out := map[string]any{"summary": summary, "problem": problem, "result_id": o.ID, "took_ms": o.TookMS}
	if o.cached {
		out["cached"], out["age_s"] = true, int(time.Since(o.Created).Seconds())
	}
	if tips := advise(o.Data); len(tips) > 0 {
		out["advice"] = tips
	}
	data := o.Data
	if detail != "full" {
		data, _ = brief(data).(map[string]any)
	}
	for k, v := range data {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	res := s.pack(out)
	for _, keep := range []int{100, 40, 15, 5, 2} {
		if len(res.Content[0].Text) <= s.cfg.Limits.Result {
			return res
		}
		cut := shorten(out, keep, 4000/keep+200).(map[string]any)
		cut["truncated"] = "lists and texts were cut to fit; dns_history_get with this result_id reads any part of it"
		res = s.pack(cut)
	}
	return res
}

// brief leaves out of the reports what is well, keeping only its totals.
func brief(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			if list, ok := x.([]any); ok && k == "results" && isReport(list) {
				bad := []any{}
				for _, r := range list {
					if status, _ := r.(map[string]any)["status"].(string); status == "FAIL" || status == "WARN" {
						bad = append(bad, r)
					}
				}
				if hidden := len(list) - len(bad); hidden > 0 {
					out["hidden"] = fmt.Sprintf(`%d results that are not problems; use detail "full" to see them`, hidden)
				}
				out[k] = bad
				continue
			}
			if k == "samples_ms" || k == "top_findings" {
				continue
			}
			out[k] = brief(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = brief(v[i])
		}
		return out
	}
	return v
}

// isReport tells the results of checks from other lists with the same name.
func isReport(list []any) bool {
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok || m["id"] == nil || m["status"] == nil || m["group"] == nil {
			return false
		}
	}
	return len(list) > 0
}

// shorten cuts the lists and the texts of a value.
func shorten(v any, items, text int) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			out[k] = shorten(x, items, text)
		}
		return out
	case []any:
		out := []any{}
		for i, x := range v {
			if i == items {
				out = append(out, fmt.Sprintf("… and %d more", len(v)-items))
				break
			}
			out = append(out, shorten(x, items, text))
		}
		return out
	case string:
		return clip(v, text)
	}
	return v
}

// verdict says in one line what an outcome shows, and whether that is a problem. A
// tool may say it itself, with "problem" and "summary".
func verdict(o *outcome) (problem bool, summary string) {
	d := o.Data
	if d == nil {
		return true, clip(o.Failure, 300)
	}
	problem, _ = d["problem"].(bool)
	if s, _ := d["summary"].(string); s != "" {
		return problem, clip(s, 500)
	}
	code := number(d["exit_code"])
	if sum, ok := d["summary"].(map[string]any); ok { // a report
		fail, warn := number(sum["fail"]), number(sum["warn"])
		top := []string{}
		list, _ := d["results"].([]any)
		for _, want := range []string{"FAIL", "WARN"} {
			for _, x := range list {
				r, _ := x.(map[string]any)
				if text := fmt.Sprint(r["check"]); r["status"] == want && len(top) < 5 && !slices.Contains(top, text) {
					top = append(top, text)
				}
			}
		}
		s := fmt.Sprintf("%d failed, %d warnings, %d passed", fail, warn, number(sum["pass"]))
		if v, _ := d["verdict"].(string); v != "" {
			s = v + ": " + s
		}
		if why, _ := d["inconclusive"].(string); why != "" {
			s = "inconclusive: " + why
		}
		if len(top) > 0 {
			s += " — " + strings.Join(top, "; ")
		}
		s += lowest(d)
		// The programs were asked to be strict, and their code counts warnings too.
		return fail > 0 || d["inconclusive"] != nil && d["inconclusive"] != "", clip(s, 500)
	}
	s := "done, no problem reported"
	if code != 0 {
		s = "done, and it reports a problem"
	}
	return code != 0 || problem, s
}

// lowest tells of the record with the lowest score, when it is not the best one.
func lowest(d map[string]any) string {
	scores, _ := d["record_scores"].(map[string]any)
	list, _ := scores["records"].([]any)
	if len(list) == 0 {
		return ""
	}
	r, _ := list[0].(map[string]any)
	return fmt.Sprintf(". Lowest score of a record: %d/100, %v %v", number(r["score"]), r["name"], r["type"])
}

func number(v any) int {
	switch v := v.(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

// tip explains a check that failed.
type tip struct {
	Cause string `json:"cause"`
	Fix   string `json:"fix"`
	Next  string `json:"next_tool,omitempty"`
}

// advise collects what is known about the problems in a result, whatever their depth.
func advise(data any) []any {
	ids := map[string]int{}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			id, _ := v["id"].(string)
			if status, _ := v["status"].(string); id != "" && (status == "FAIL" || status == "WARN") {
				rank := 1
				if status == "FAIL" {
					rank = 2
				}
				if v["required"] == true {
					rank += 2
				}
				ids[id] = max(ids[id], rank)
			}
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(data)
	order := []string{}
	for id := range ids {
		if _, ok := adviceFor(id); ok {
			order = append(order, id)
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if ids[order[i]] != ids[order[j]] {
			return ids[order[i]] > ids[order[j]]
		}
		return order[i] < order[j]
	})
	out := []any{}
	for i, id := range order {
		if i == 8 {
			break
		}
		t, _ := adviceFor(id)
		m := map[string]any{"id": id, "cause": t.Cause, "fix": t.Fix}
		if t.Next != "" {
			m["next_tool"] = t.Next
		}
		out = append(out, m)
	}
	return out
}
