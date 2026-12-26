package report_test

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/checker"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
)

// schema validates with the subset of JSON Schema that report.schema.json uses.
type schema struct {
	defs   map[string]any
	strict bool // members that the schema does not describe are errors
}

var annotations = map[string]bool{"$schema": true, "$id": true, "$defs": true, "title": true, "description": true, "format": true}

func (s schema) check(path string, rule map[string]any, v any) (errs []string) {
	bad := func(format string, args ...any) { errs = append(errs, path+": "+fmt.Sprintf(format, args...)) }
	for key, want := range rule {
		switch key {
		case "$ref":
			errs = append(errs, s.check(path, s.defs[strings.TrimPrefix(want.(string), "#/$defs/")].(map[string]any), v)...)
		case "const":
			if !reflect.DeepEqual(v, want) {
				bad("%v is not %v", v, want)
			}
		case "enum":
			found := false
			for _, w := range want.([]any) {
				found = found || v == w
			}
			if !found {
				bad("%v is not in %v", v, want)
			}
		case "type":
			kinds, ok := want.([]any)
			if !ok {
				kinds = []any{want}
			}
			found := false
			for _, k := range kinds {
				found = found || k == kind(v) || k == "number" && kind(v) == "integer"
			}
			if !found {
				bad("%v is a %s, not %v", v, kind(v), want)
			}
		case "minimum":
			if n, ok := v.(float64); ok && n < want.(float64) {
				bad("%v is below %v", v, want)
			}
		case "maximum":
			if n, ok := v.(float64); ok && n > want.(float64) {
				bad("%v is above %v", v, want)
			}
		case "maxItems":
			if l, ok := v.([]any); ok && len(l) > int(want.(float64)) {
				bad("%d items", len(l))
			}
		case "pattern":
			if t, ok := v.(string); ok && !regexp.MustCompile(want.(string)).MatchString(t) {
				bad("%q does not match %s", t, want)
			}
		case "required":
			m, _ := v.(map[string]any)
			for _, name := range want.([]any) {
				if _, ok := m[name.(string)]; !ok {
					bad("%s is missing", name)
				}
			}
		case "properties":
			props := want.(map[string]any)
			m, _ := v.(map[string]any)
			for name, member := range m {
				if p, ok := props[name]; ok {
					errs = append(errs, s.check(path+"."+name, p.(map[string]any), member)...)
				} else if s.strict {
					bad("%s is not in the schema", name)
				}
			}
		case "items":
			l, _ := v.([]any)
			for i, item := range l {
				errs = append(errs, s.check(path+"["+strconv.Itoa(i)+"]", want.(map[string]any), item)...)
			}
		default:
			if !annotations[key] {
				bad("the test does not know the keyword %q", key)
			}
		}
	}
	return errs
}

func kind(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if v == math.Trunc(v) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	}
	return "object"
}

func decode(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The published schema describes everything the reports write, and nothing that
// they do not.
func TestReportsFollowTheSchema(t *testing.T) {
	data, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	root := decode(t, data)
	s := schema{defs: root["$defs"].(map[string]any), strict: true}
	if v := root["properties"].(map[string]any)["schema_version"].(map[string]any)["const"]; v != float64(report.SchemaVersion) {
		t.Errorf("the schema is for version %v, the reports are %d", v, report.SchemaVersion)
	}

	run := func(faults mockdns.Faults) *report.Report {
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Faults: faults})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Stop()
		_, port, _ := net.SplitHostPort(srv.UDPAddr)
		n, _ := strconv.Atoi(port)
		return checker.Run(checker.Config{Server: "127.0.0.1", Port: n, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
			Timeout: 3 * time.Second, Names: []string{"example.test"}, Samples: 2})
	}
	refused := run(mockdns.Faults{Rcode: 5})
	reports := map[string]*report.Report{
		"compliance": run(mockdns.Faults{}), "failing": run(mockdns.Faults{WrongID: true}), "refused": refused,
		"empty": {Mode: "zone"}, "profile": {Mode: "delegation", Results: []report.Result{{ID: "ns.tcp", Status: "WARN", Level: "MUST"}}},
		"scores": {Mode: "zone", RecordScores: report.SumScores([]report.RecordScore{{Name: "a.", Type: "A", Data: "0.0.0.0", Score: 90,
			Problems: []report.RecordProblem{{Status: "WARN", Detail: "x", RFC: "RFC 6890", Level: "NONE", Weight: 10}}}})},
	}
	profiles := profile.All()
	profiles[0].Apply(reports["profile"], "dns-delegation", []string{"ns.tcp"})
	for name, r := range reports {
		out, err := r.JSON()
		if err != nil {
			t.Fatal(err)
		}
		got := decode(t, out)
		for _, e := range s.check(name, root, got) {
			t.Error(e)
		}
		if _, ok := got["score"]; ok != (name == "compliance" || name == "failing") {
			t.Errorf("%s: score present = %v", name, ok)
		}
	}

	// The validator itself must notice a wrong report.
	out, _ := refused.JSON()
	broken := decode(t, out)
	broken["verdict"], broken["port"], broken["extra"] = "fine", "53", 1
	delete(broken, "summary")
	if errs := s.check("broken", root, broken); len(errs) != 4 {
		t.Errorf("%d errors in a report with 4: %q", len(errs), errs)
	}
}
