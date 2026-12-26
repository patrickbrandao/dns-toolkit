package dnsmcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/store"
	"dnstoolkit/internal/version"
)

func argID(desc string) *mcp.Schema { return mcp.Str(desc).Max(32).Match(`^[0-9a-f]{16}$`) }

func jobTools() []*tool {
	return []*tool{
		{
			name: "dns_job_get", title: "Result of a job", group: "jobs", light: true, local: true,
			desc: "The state of background work, and its result when it ends. With wait_seconds it waits for the end, which is better than asking again and again. For a monitor, returns what it saw after the event after_event.",
			in: props{
				"job_id": argID("the job_id that a tool returned"), "wait_seconds": mcp.Int("wait at most this long for the end, or for new events", 0, 45).Def(0),
				"after_event": mcp.Num("only events after this number", 0, 1<<53), "limit": mcp.Int("events at most", 1, 500).Def(50),
				"detail": mcp.Enum("as in the other tools", "summary", "full").Def("summary"),
			},
			required: []string{"job_id"}, run: jobGet,
		},
		{
			name: "dns_job_list", title: "Jobs", group: "jobs", light: true, local: true,
			desc: "Background work: what is running, and what ended lately.",
			in:   props{"state": mcp.Enum("only those in this state", store.Working, store.Completed, store.Failed, store.Cancelled, store.Interrupted), "limit": mcp.Int("how many", 1, 200).Def(20)},
			run: func(c *call) (map[string]any, error) {
				return c.entries(store.Filter{Jobs: true, State: c.str("state"), Limit: c.num("limit")}, "jobs")
			},
		},
		{
			name: "dns_job_cancel", title: "Cancel a job", group: "jobs", light: true, local: true,
			desc: "Stops background work, such as a monitor. What it saw stays in the history.",
			in:   props{"job_id": argID("the job_id")}, required: []string{"job_id"},
			run: func(c *call) (map[string]any, error) {
				id := c.str("job_id")
				if c.s.cancelJob(c.who, id) {
					return map[string]any{"job_id": id, "summary": "it is stopping"}, nil
				}
				e, err := c.s.saved(c.ctx, c.who, id)
				if err != nil {
					return nil, err
				}
				return map[string]any{"job_id": id, "state": e.State, "summary": "it had already ended"}, nil
			},
		},
		{
			name: "dns_history_list", title: "Earlier results", group: "jobs", light: true, local: true,
			desc: "Results of earlier calls, kept by the server: when a problem started, or what was measured before a change. Newest first.",
			in: props{
				"target": mcp.Str("only about a name that contains this").Max(255), "tool": mcp.Str("only of this tool").Max(60),
				"problems": mcp.Bool("only those that found a problem"), "before": mcp.Str("only those before this time, as 2026-01-31T00:00:00Z; for the next page").Max(40), "limit": mcp.Int("how many", 1, 200).Def(20),
			},
			run: func(c *call) (map[string]any, error) {
				f := store.Filter{Tool: c.str("tool"), Target: c.str("target"), Limit: c.num("limit")}
				if s := c.str("before"); s != "" {
					t, err := time.Parse(time.RFC3339Nano, s)
					if err != nil {
						return nil, errors.New("before must be a time such as 2026-01-31T00:00:00Z")
					}
					f.Before = t
				}
				return c.entries(f, "results")
			},
		},
		{
			name: "dns_history_get", title: "One earlier result", group: "jobs", light: true, local: true,
			desc: "The complete result of an earlier call. For large ones, path goes into the result, as in sections.delegation.results or results.3, and offset and limit read a list by parts.",
			in: props{
				"result_id": argID("result_id of a result, or a job_id"), "path": mcp.Str("members, separated by dots").Max(300),
				"offset": mcp.Int("first item of a list", 0, 1<<30).Def(0), "limit": mcp.Int("items of a list", 1, 1000).Def(100),
			},
			required: []string{"result_id"}, run: historyGet,
		},
		{
			name: "dns_history_compare", title: "Compare two results", group: "jobs", light: true, local: true,
			desc: "What changed between two results of the same tool, such as dns_health before and after a change: checks that started to fail, that were solved, and data that is different.",
			in:   props{"before": argID("result_id of the first"), "after": argID("result_id of the second")}, required: []string{"before", "after"},
			run: historyCompare,
		},
		{
			name: "server_status", title: "State of this server", group: "jobs", light: true, local: true,
			desc: "What this server can do: groups of tools that are on, resolver, limits, names of the TSIG keys, cache and history. Look here when a tool that you expected is missing.",
			in:   props{}, run: status,
		},
	}
}

// entries lists what the store has.
func (c *call) entries(f store.Filter, as string) (map[string]any, error) {
	f.Owner, f.Anyone = ownerOf(c.who), c.who != nil && c.who.Admin
	limit := f.Limit
	if c.yes("problems") {
		f.Limit = 2000
	}
	list, err := c.s.store.List(c.ctx, f)
	if err != nil {
		c.s.log("reading the database: %v", err)
		return nil, errors.New("the database failed; the operator can see why in the log")
	}
	out := []any{}
	last := time.Time{}
	for _, e := range list {
		if c.yes("problems") && !e.Problem {
			continue
		}
		if len(out) == limit {
			break
		}
		m := map[string]any{"id": e.ID, "tool": e.Tool, "target": e.Target, "state": e.State, "created": e.Created.UTC().Format(time.RFC3339Nano), "summary": e.Summary, "problem": e.Problem}
		if e.Owner != "" && f.Anyone {
			m["owner"] = e.Owner
		}
		if e.State == store.Working {
			if j := c.s.find(c.who, e.ID); j != nil {
				for k, v := range c.s.jobInfo(j) {
					if k == "running_for_s" || k == "progress" || k == "events" {
						m[k] = v
					}
				}
			}
		}
		out, last = append(out, m), e.Created
	}
	d := map[string]any{as: out, "summary": fmt.Sprintf("%d entries", len(out))}
	if len(out) == limit {
		d["next_before"] = last.UTC().Format(time.RFC3339Nano)
	}
	return d, nil
}

func jobGet(c *call) (map[string]any, error) {
	id := c.str("job_id")
	after := int64(0)
	if v, ok := c.args["after_event"].(float64); ok {
		after = int64(v)
	}
	deadline := time.NewTimer(time.Duration(c.num("wait_seconds")) * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	j := c.s.find(c.who, id)
	for over := c.num("wait_seconds") == 0; j != nil && !over; {
		if j.tool.forever {
			j.mu.Lock()
			fresh := j.events > after
			j.mu.Unlock()
			if fresh {
				break
			}
		}
		select {
		case <-j.done:
			over = true
		case <-deadline.C:
			over = true
		case <-c.ctx.Done():
			return nil, c.ctx.Err()
		case <-tick.C:
		}
	}
	var d map[string]any
	running := j != nil
	if j != nil {
		select {
		case <-j.done:
			running = false
		default:
		}
	}
	if running {
		d = c.s.jobInfo(j)
	} else {
		e, err := c.s.saved(c.ctx, c.who, id)
		if err != nil {
			return nil, err
		}
		d = map[string]any{"job_id": id, "tool": e.Tool, "state": e.State, "problem": e.Problem, "summary": e.Summary}
		if o := decode(e); o != nil {
			if raw, ok := c.s.render(o, c.str("detail")).Structured.(json.RawMessage); ok {
				var v map[string]any
				if json.Unmarshal(raw, &v) == nil {
					d["result"] = v
				}
			} else if o.Failure != "" {
				d["failure"] = o.Failure
			}
		}
	}
	events, err := c.s.store.Events(c.ctx, id, after, c.num("limit"))
	if err != nil {
		return nil, errors.New("the database failed")
	}
	if len(events) > 0 {
		list := []any{}
		for _, e := range events {
			var v any
			_ = json.Unmarshal(e.Data, &v)
			list = append(list, map[string]any{"seq": e.Seq, "time": e.Time.UTC().Format(time.RFC3339), "event": v})
		}
		d["seen"], d["last_event"] = list, events[len(events)-1].Seq
	}
	return d, nil
}

// result returns the data of a saved result.
func (c *call) result(id string) (*store.Entry, *outcome, error) {
	e, err := c.s.saved(c.ctx, c.who, id)
	if err != nil {
		return nil, nil, err
	}
	o := decode(e)
	if o == nil {
		return nil, nil, fmt.Errorf("%s has no result: it is %s", id, e.State)
	}
	if o.Data == nil {
		return nil, nil, fmt.Errorf("%s failed: %s", id, o.Failure)
	}
	return e, o, nil
}

func historyGet(c *call) (map[string]any, error) {
	e, o, err := c.result(c.str("result_id"))
	if err != nil {
		return nil, err
	}
	var v any = o.Data
	path := strings.Trim(c.str("path"), ".")
	if path != "" {
		// Names have dots too, as the names of domains that are keys: the longest wins.
		words := strings.Split(path, ".")
		for len(words) > 0 {
			used := 0
			switch x := v.(type) {
			case map[string]any:
				for n := len(words); n > 0 && used == 0; n-- {
					if next, ok := x[strings.Join(words[:n], ".")]; ok {
						v, used = next, n
					}
				}
			case []any:
				if i, err := strconv.Atoi(words[0]); err == nil && i >= 0 && i < len(x) {
					v, used = x[i], 1
				}
			}
			if used == 0 {
				return nil, fmt.Errorf("there is no %q; what is there: %s", strings.Join(words, "."), strings.Join(outline(v), ", "))
			}
			words = words[used:]
		}
	}
	d := map[string]any{"result_id": e.ID, "tool": e.Tool, "created": e.Created.UTC().Format(time.RFC3339), "path": path, "arguments": json.RawMessage(e.Args)}
	if list, ok := v.([]any); ok {
		from := min(c.num("offset"), len(list))
		to := min(from+c.num("limit"), len(list))
		d["total"], d["offset"], v = len(list), from, list[from:to]
		if to < len(list) {
			d["next_offset"] = to
		}
	}
	d["value"] = v
	for _, keep := range []int{200, 50, 20, 5} {
		if len(encode(d)) <= c.s.cfg.Limits.Result {
			return d, nil
		}
		d["value"] = shorten(v, keep, 4000)
		d["truncated"], d["parts"] = "too large: read it by parts, with path and offset", outline(v)
	}
	d["value"] = nil
	return d, nil
}

// outline lists the members of a value with their sizes.
func outline(v any) []string {
	out := []string{}
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			switch x := x.(type) {
			case []any:
				k += fmt.Sprintf(" (list of %d)", len(x))
			case map[string]any:
				k += fmt.Sprintf(" (%d members)", len(x))
			}
			out = append(out, k)
		}
		sort.Strings(out)
	case []any:
		out = append(out, fmt.Sprintf("a list with items from 0 to %d", len(v)-1))
	}
	if len(out) > 60 {
		out = append(out[:60], "…")
	}
	return out
}

func historyCompare(c *call) (map[string]any, error) {
	e1, o1, err := c.result(c.str("before"))
	if err != nil {
		return nil, err
	}
	e2, o2, err := c.result(c.str("after"))
	if err != nil {
		return nil, err
	}
	if e1.Tool != e2.Tool {
		return nil, fmt.Errorf("they are of different tools: %s and %s", e1.Tool, e2.Tool)
	}
	was, is := checks(o1.Data), checks(o2.Data)
	worse, better, same := []any{}, []any{}, 0
	rank := map[string]int{"FAIL": 2, "WARN": 1}
	keys := map[string]bool{}
	for k := range was {
		keys[k] = true
	}
	for k := range is {
		keys[k] = true
	}
	order := []string{}
	for k := range keys {
		order = append(order, k)
	}
	sort.Strings(order)
	for _, k := range order {
		a, b := was[k], is[k]
		line := map[string]any{"check": k, "before": a.status, "after": b.status, "detail": b.detail}
		switch {
		case rank[b.status] > rank[a.status]:
			worse = append(worse, line)
		case rank[b.status] < rank[a.status]:
			line["detail"] = a.detail
			better = append(better, line)
		case rank[b.status] > 0:
			same++
		}
	}
	d := map[string]any{"before": e1.Created.UTC().Format(time.RFC3339), "after": e2.Created.UTC().Format(time.RFC3339), "new_problems": worse, "solved": better, "still": same}
	changes := []any{}
	differences("", o1.Data, o2.Data, &changes)
	d["data_changes"] = changes
	d["problem"] = len(worse) > 0
	d["summary"] = fmt.Sprintf("%d new problems, %d solved, %d still there; %d changes in the data", len(worse), len(better), same, len(changes))
	return d, nil
}

type checked struct{ status, detail string }

func checks(v any) map[string]checked {
	out := map[string]checked{}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			id, _ := v["id"].(string)
			status, _ := v["status"].(string)
			if id != "" && status != "" {
				name, _ := v["name"].(string)
				detail, _ := v["detail"].(string)
				out[strings.TrimSpace(id+" "+name)] = checked{status, detail}
				return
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
	walk(v)
	return out
}

// noisy are the members that differ in every run.
var noisy = map[string]bool{"started_at": true, "duration_ms": true, "latency_ms": true, "results": true, "summary": true, "ttl": true, "id": true, "took_ms": true,
	"ms": true, "min_ms": true, "avg_ms": true, "max_ms": true, "findings": true, "wire": true, "time": true, "top_findings": true, "root_cause": true, "samples_ms": true}

func differences(path string, a, b any, out *[]any) {
	if len(*out) >= 60 {
		return
	}
	x, ok1 := a.(map[string]any)
	y, ok2 := b.(map[string]any)
	if ok1 && ok2 {
		keys := []string{}
		for k := range x {
			keys = append(keys, k)
		}
		for k := range y {
			if _, ok := x[k]; !ok {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !noisy[k] && !strings.HasSuffix(k, "_ms") {
				differences(strings.TrimPrefix(path+"."+k, "."), x[k], y[k], out)
			}
		}
		return
	}
	s, t := string(encode(a)), string(encode(b))
	if s != t && sorted(a) != sorted(b) {
		*out = append(*out, map[string]any{"path": path, "before": clip(s, 400), "after": clip(t, 400)})
	}
}

// sorted writes a list without its order, which answers of the DNS do not keep.
func sorted(v any) string {
	list, ok := v.([]any)
	if !ok {
		return string(encode(v))
	}
	s := []string{}
	for _, x := range list {
		s = append(s, string(encode(x)))
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

func status(c *call) (map[string]any, error) {
	s := c.s
	on := map[string]any{}
	count := 0
	for name, desc := range groups {
		mine := []any{}
		for _, t := range s.tools {
			if t.group == name && (c.who == nil || c.who.Allows == nil || c.who.Allows(t.name)) {
				mine = append(mine, t.name)
			}
		}
		count += len(mine)
		g := map[string]any{"about": desc, "tools": mine}
		if len(mine) == 0 {
			g["off"] = "turned off by the operator, or not allowed for this key"
			if offByDefault[name] {
				g["off"] = "off by default; the operator turns it on with tools.enable, or DNS_MCP_ENABLE=" + name
			}
		}
		on[name] = g
	}
	keys := []string{}
	for name := range s.cfg.TSIG {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	resolver, err := c.resolver()
	if err != nil {
		resolver = "none: " + err.Error()
	}
	db := "memory: lost when the server stops"
	if s.cfg.Database != "" {
		db = "SQLite"
	}
	s.mu.Lock()
	running := 0
	for _, j := range s.jobs {
		if maySee(c.who, j.owner) {
			running++
		}
	}
	s.mu.Unlock()
	l := s.cfg.Limits
	d := map[string]any{"version": version.Version, "uptime_s": int(time.Since(s.begun).Seconds()), "you": ownerOf(c.who), "groups": on, "resolver": resolver,
		"running": running, "history": map[string]any{"kind": db, "days": s.cfg.History.Days, "max": s.cfg.History.Max},
		"limits":    map[string]any{"requests_per_minute": l.Rate, "calls": l.Calls, "jobs": l.Jobs, "wait": time.Duration(l.Wait).String(), "result_bytes": l.Result},
		"tsig_keys": keys, "files": s.cfg.Files != "", "public_load": s.cfg.PublicLoad, "platform": runtime.GOOS + "/" + runtime.GOARCH,
		"summary": fmt.Sprintf("dns-mcp %s with %d tools for you; asks %s by default", version.Version, count, resolver)}
	if c.who == nil || c.who.Admin {
		d["cache"] = s.cache.state()
	}
	return plainMap(d)
}

func plainMap(d map[string]any) (map[string]any, error) {
	v, err := plain(d)
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}
