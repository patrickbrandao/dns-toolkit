package external

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Tools that look at a zone, following the delegation from the root of the Internet.
const (
	Zonemaster = "zonemaster-cli"
	DNSViz     = "dnsviz"
)

// Zone runs the tools on the zone, one after the other. The timeout is for each.
func Zone(ctx context.Context, tools []string, zone string, ipv6 bool, timeout time.Duration) []Result {
	ctx, stop := untilHangup(ctx)
	defer stop()
	out := []Result{}
	for _, t := range tools {
		res := Result{Tool: t, Notice: Notice}
		switch {
		case !SafeName(zone):
			res.Status, res.Detail = "SKIP", "not run: the name has characters that are not passed to other programs"
		case t == Zonemaster:
			zonemaster(ctx, &res, strings.TrimSuffix(zone, "."), ipv6, timeout)
		case t == DNSViz:
			dnsviz(ctx, &res, strings.TrimSuffix(zone, "."), ipv6, timeout)
		}
		out = append(out, res)
	}
	return out
}

func zonemaster(ctx context.Context, res *Result, zone string, ipv6 bool, timeout time.Duration) {
	args := []string{"--json", "--no-raw", "--level=NOTICE"}
	if !ipv6 {
		args = append(args, "--no-ipv6")
	}
	out, ok := run(ctx, res, timeout, step{args: append(args, "--", zone)})
	if !ok {
		return
	}
	res.attach(out)
	var doc struct {
		Results []struct{ Level, Tag, Testcase, Message string }
	}
	if err := json.Unmarshal(out, &doc); err != nil || doc.Results == nil {
		res.Status, res.Detail = "SKIP", "failed: its output is not the JSON that was expected; see it in the report"
		return
	}
	var all []Finding
	for _, r := range doc.Results {
		code := r.Tag
		if r.Testcase != "" {
			code = r.Testcase + " " + r.Tag
		}
		all = append(all, Finding{r.Level, code, r.Message})
	}
	res.find(all, []string{"CRITICAL", "ERROR", "WARNING", "NOTICE"})
}

func dnsviz(ctx context.Context, res *Result, zone string, ipv6 bool, timeout time.Duration) {
	probe := []string{"probe", "-d", "1", "-A", "-a", "."}
	if !ipv6 {
		probe = append(probe, "-4")
	}
	out, ok := run(ctx, res, timeout, step{args: append(probe, "--", zone)}, step{args: []string{"grok", "-l", "warning", "-c"}})
	if !ok {
		return
	}
	res.attach(out)
	if len(bytes.TrimSpace(out)) == 0 { // it writes nothing when there is nothing to say
		res.find(nil, nil)
		return
	}
	var doc any
	if err := json.Unmarshal(out, &doc); err != nil {
		res.Status, res.Detail = "SKIP", "failed: its output is not the JSON that was expected; see it in the report"
		return
	}
	var all []Finding
	seen := map[Finding]bool{}
	walk(doc, "", func(f Finding) {
		if !seen[f] { // the same problem is told once for each place where it shows
			seen[f] = true
			all = append(all, f)
		}
	})
	res.find(all, []string{"error", "warning"})
}

// walk collects the errors and warnings, which are anywhere in the output of dnsviz.
func walk(v any, about string, found func(Finding)) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			walk(x, about, found)
		}
	case map[string]any:
		if id, ok := v["id"].(string); ok {
			about = id
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			severity := map[string]string{"errors": "error", "warnings": "warning"}[k]
			list, _ := v[k].([]any)
			if severity == "" || list == nil {
				inside := about
				if strings.HasSuffix(k, ".") || strings.Contains(k, "/IN/") {
					inside = k
				}
				walk(v[k], inside, found)
				continue
			}
			for _, x := range list {
				m, _ := x.(map[string]any)
				text, _ := m["description"].(string)
				code, _ := m["code"].(string)
				if s, ok := x.(string); ok {
					text = s // before version 0.10
				}
				if text != "" {
					found(Finding{severity, code, strings.TrimPrefix(about+": "+text, ": ")})
				}
			}
		}
	}
}
