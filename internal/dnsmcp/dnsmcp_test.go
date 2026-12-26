package dnsmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/checker"
	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/realip"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/store"
)

// The tools start this same binary to run the programs, so the one of the tests has to
// know how to be them.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "run" {
		os.Exit(Main(os.Args, nil))
	}
	os.Exit(m.Run())
}

func none(string) string { return "" }

func newServer(t *testing.T, st store.Store, set func(*Config)) *Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DNS.Resolver = "127.0.0.1:1" // nothing may leave this computer
	cfg.DNS.Root = "127.0.0.1"
	cfg.DNS.Timeout = Duration(time.Second)
	if set != nil {
		set(&cfg)
	}
	if err := cfg.finish(none); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, st, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mock(t *testing.T) string {
	t.Helper()
	m, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	return m.UDPAddr
}

// use calls a tool as a client does.
func use(t *testing.T, s *Server, who *mcp.Principal, name, args string) (map[string]any, string) {
	t.Helper()
	for _, x := range s.mcp.Tools {
		if x.Name != name {
			continue
		}
		in, err := x.Input.Check(json.RawMessage(args))
		if err != nil {
			return nil, err.Error()
		}
		res, err := x.Call(context.Background(), &mcp.Request{Principal: who}, in)
		if err != nil {
			return nil, err.Error()
		}
		if res.IsError {
			return nil, res.Content[0].Text
		}
		var d map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].Text), &d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return d, ""
	}
	return nil, "there is no such tool"
}

func good(t *testing.T, s *Server, name, args string) map[string]any {
	t.Helper()
	d, fail := use(t, s, nil, name, args)
	if fail != "" {
		t.Fatalf("%s %s: %s", name, args, fail)
	}
	return d
}

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, x := range catalog() {
		if seen[x.name] || groups[x.group] == "" || x.title == "" || len(x.desc) < 40 || x.run == nil {
			t.Errorf("%s: repeated, without a group or incomplete", x.name)
		}
		seen[x.name] = true
		if _, ok := x.in[x.target]; x.target != "" && !ok {
			t.Errorf("%s: its target %q is not an argument", x.name, x.target)
		}
		for _, r := range x.required {
			if x.in[r] == nil {
				t.Errorf("%s: needs %q, which is not an argument", x.name, r)
			}
		}
		for k, a := range x.in {
			if a.Description == "" {
				t.Errorf("%s: %q has no description", x.name, k)
			}
		}
	}
	// What the texts tell the agent to call has to exist.
	texts := map[string]string{"instructions": read("instructions.md"), "skill": read("skill.md")}
	for _, p := range playbooks {
		texts[p[0]] = read("playbook/" + p[0] + ".md")
	}
	for _, r := range references {
		texts[r.name] = r.text()
	}
	for _, p := range prompts() {
		texts["prompt "+p.Name] = p.Text(map[string]string{})
	}
	for _, x := range catalog() {
		texts["tool "+x.name] = x.desc
	}
	for id, a := range advice {
		if a.Next != "" && !seen[a.Next] {
			t.Errorf("advice of %s: there is no tool %q", id, a.Next)
		}
	}
	word := regexp.MustCompile(`\b(?:dns|mail|rdap|whois|cert|tls|ip|server)_[a-z_]+\b`)
	for where, text := range texts {
		for _, w := range word.FindAllString(text, -1) {
			if !seen[w] {
				t.Errorf("%s names %q, which is not a tool", where, w)
			}
		}
	}
	// Each file of the playbooks is used.
	files, err := knowledge.ReadDir("knowledge/playbook")
	if err != nil || len(files) != len(playbooks) {
		t.Errorf("%d files and %d playbooks: %v", len(files), len(playbooks), err)
	}
}

// Every check that has advice must be one that some program or tool gives.
func TestAdviceExists(t *testing.T) {
	code := strings.Builder{}
	for _, dir := range []string{"../checker", "../delegation", "../validate", "../keys", "../zonecheck", "../diagnose", "../maildns", "../update", "../exposure", "../propagation", "../programs"} {
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				b, _ := os.ReadFile(path)
				code.Write(b)
			}
			return nil
		})
	}
	text := code.String()
	known := map[string]bool{}
	for _, id := range checker.IDs() {
		known[id] = true
	}
	for id := range advice {
		built := strings.HasPrefix(id, "dangling.") || id == "record.any" // with the type of the record
		if !known[id] && !built && !strings.Contains(text, `"`+id+`"`) {
			t.Errorf("nothing gives the check %q", id)
		}
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	file := func(text string) string {
		p := filepath.Join(dir, "c.json")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const key = "abcdefghijklmnopqrstuvwxyz"
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := LoadConfig(file(`{"http":{"listen":":9000"},"keys":[{"name":"a","key":"`+key+`","tools":["query","mail_health"]}],"limits":{"wait":"5s"}}`),
		env(map[string]string{"DNS_MCP_LISTEN": "127.0.0.1:1", "DNS_MCP_TOKEN": key + "2", "DNS_MCP_DENY": "10.0.0.0/8, 192.0.2.1", "DNS_MCP_SSE": "yes"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.Listen != "127.0.0.1:1" || len(c.Keys) != 2 || c.Keys[0].Value != "" || !c.HTTP.OldSSE || len(c.deny) != 2 || time.Duration(c.Limits.Wait) != 5*time.Second || c.Limits.Calls != 16 {
		t.Errorf("%+v", c)
	}
	p := c.Keys[0].principal()
	for name, want := range map[string]bool{"dns_query": true, "mail_health": true, "mail_servers": false, "dns_job_get": true, "dns_bench": false} {
		if p.Allows(name) != want {
			t.Errorf("%s allowed: %v", name, !want)
		}
	}
	for text, word := range map[string]string{
		`{"htp":{}}`:                                                                   "unknown field",
		`{"keys":[{"name":"a","key":"short"}]}`:                                        "less than",
		`{"keys":[{"name":"a"}]}`:                                                      "exactly one",
		`{"keys":[{"key":"` + key + `"}]}`:                                             "name of its own",
		`{"keys":[{"name":"a","key_sha256":"1"}]}`:                                     "64 hexadecimal",
		`{"keys":[{"name":"a","key_env":"NO"}]}`:                                       "is empty",
		`{"keys":[{"name":"a","key":"` + key + `","tools":["nothing"]}]}`:              "no group or tool",
		`{"keys":[{"name":"a","key":"` + key + `"},{"name":"b","key":"` + key + `"}]}`: "same value",
		`{"tools":{"enable":["x"]}}`:                                                   "no group or tool",
		`{"targets":{"deny":["x"]}}`:                                                   "not an address",
		`{"limits":{"calls":0}}`:                                                       "too small",
		`{"limits":{"wait":5}}`:                                                        "duration",
		`{"http":{"path":"/health"}}`:                                                  "path",
		`{"http":{"respond":"x"}}`:                                                     "respond",
		`{"http":{"tls_cert":"x"}}`:                                                    "TLS needs both",
		`{"services":{"rdap":"file:///etc"}}`:                                          "must be a URL",
		`{} {}`:                                                                        "after the object",
		`{"dns":{"resolver":"ftp://x"}}`:                                               "resolver",
	} {
		if _, err := LoadConfig(file(text), none); err == nil || !strings.Contains(err.Error(), word) {
			t.Errorf("%s: %v", text, err)
		}
	}
	if _, err := LoadConfig("", env(map[string]string{"DNS_MCP_SSE": "perhaps"})); err == nil {
		t.Error("a value that is neither true nor false passed")
	}
	// Open to the network without a key only if the operator insists.
	for listen, ok := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "localhost:1": true, ":1": false, "0.0.0.0:1": false, "192.0.2.1:1": false, "nothing": false} {
		c := DefaultConfig()
		c.HTTP.Listen = listen
		if err := c.exposed(); (err == nil) != ok {
			t.Errorf("%s: %v", listen, err)
		}
	}
	c = DefaultConfig()
	c.HTTP.Listen, c.AllowOpen = ":1", true
	if err := c.exposed(); err != nil {
		t.Error(err)
	}
}

// The live tools judge what the records say, and a broken one is a problem.
func TestRecordContents(t *testing.T) {
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Records: "@ SOA ns.x.test h.x.test 7 7200 3600 1209600 300\n@ NS ns.x.test\nns.x.test A 192.0.2.1\n" +
		"@ TXT v=spf1 +all\n@ TXT other\n@ MX 0 .\nlo.x.test A 127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	s := newServer(t, nil, nil)
	defer s.Close()
	ask := func(tool, args string) (map[string]any, string) {
		d := good(t, s, tool, strings.Replace(args, "SRV", m.UDPAddr, 1))
		return d, fmt.Sprint(d["summary"])
	}
	d, text := ask("dns_query", `{"name":"x.test","types":["TXT"],"server":"SRV"}`)
	if d["problem"] != true || !strings.Contains(text, "one with a score of 40/100: SPF: +all lets anyone") {
		t.Errorf("%v", d)
	}
	first := d["results"].([]any)[0].(map[string]any)
	if len(first["checks"].([]any)) != 1 || number(first["records_judged"]) != 2 {
		t.Errorf("%v", first)
	}
	if d, text = ask("dns_query", `{"name":"lo.x.test","server":"SRV"}`); d["problem"] != false || !strings.Contains(text, "90/100") {
		t.Errorf("a warning: %v", d)
	}
	if d, text = ask("dns_query", `{"name":"x.test","types":["MX"],"server":"SRV"}`); d["problem"] != false || strings.Contains(text, "score") {
		t.Errorf("a good record: %v", d)
	}
	d, _ = ask("dns_overview", `{"name":"x.test","server":"SRV"}`)
	scores, _ := d["record_scores"].(map[string]any)
	if d["problem"] != true || number(scores["lowest"]) != 40 || !strings.Contains(fmt.Sprint(d["advice"]), "record.txt") {
		t.Errorf("%v", d)
	}
	const zone = `@ 300 SOA ns1 h %d 7200 3600 1209600 300\n@ NS ns1\nns1 A 192.0.2.1\n`
	d, _ = ask("dns_change_review", fmt.Sprintf(`{"zone":"a.test","before_text":"`+zone+`","after_text":"`+zone+`_dmarc TXT \"v=DMARC1; p=foo\"\n"}`, 1, 2))
	if d["problem"] != true || !strings.Contains(fmt.Sprint(d["results"]), "p=foo is not valid") {
		t.Errorf("%v", d)
	}
}

// The same expectations as in the file of dns-monitor.
func TestExpect(t *testing.T) {
	s := newServer(t, nil, nil)
	defer s.Close()
	srv := mock(t)
	d := good(t, s, "dns_query", `{"name":"www.example.test","server":"`+srv+`","cookie":true,"mixed_case":true}`)
	first, _ := d["results"].([]any)[0].(map[string]any)["answer"].([]any)[0].(string)
	value := first[strings.LastIndexByte(first, ' ')+1:]
	for _, tc := range []struct {
		more    string
		problem bool
		why     string
	}{
		{`"expect":["` + value + `"]`, false, ""},
		{`"expect":["` + value + `"],"expect_exact":true`, false, ""},
		{`"expect":["203.0.113.99"]`, true, "is missing from the answer"},
	} {
		d := good(t, s, "dns_probe", `{"server":"`+srv+`","names":["www.example.test"],`+tc.more+`}`)
		if d["problem"] != tc.problem || !strings.Contains(string(encode(d)), tc.why) {
			t.Errorf("%s: %v", tc.more, d)
		}
	}
	if _, fail := use(t, s, nil, "dns_probe", `{"server":"`+srv+`","names":["www.example.test"],"expect_exact":true}`); !strings.Contains(fail, "expect_exact") {
		t.Errorf("without values: %q", fail)
	}
}

// The rollover of the root key, rehearsed only with tools.
func TestLab(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the lab needs several addresses 127.x, which only Linux has")
	}
	s := newServer(t, nil, nil)
	defer s.Close()
	id := good(t, s, "dns_mock", `{"lab":true,"root_rollover":true}`)["job_id"].(string)
	d := good(t, s, "dns_job_get", `{"job_id":"`+id+`","wait_seconds":20}`)
	found := regexp.MustCompile(`\. DS [0-9]+ 15 2 [0-9A-F]{64}`).FindAllString(string(encode(d["seen"])), -1)
	if len(found) != 2 {
		t.Fatalf("%d anchors in %v", len(found), d)
	}
	for _, tc := range []struct {
		anchors string
		problem bool
	}{{found[0] + `\n` + found[1], false}, {found[1], false}, {found[0], true}} {
		for tool, about := range map[string]string{"dns_keys": `"zone":"."`, "dns_validate": `"name":"www.good.test"`} {
			d := good(t, s, tool, `{`+about+`,"root_server":"127.0.0.1:5533","trust_anchors":"`+tc.anchors+`"}`)
			if d["problem"] != tc.problem {
				t.Errorf("%s with %q: %v", tool, tc.anchors, d["summary"])
			}
		}
	}
	good(t, s, "dns_job_cancel", `{"job_id":"`+id+`"}`)
}

func TestLabArguments(t *testing.T) {
	s := newServer(t, nil, func(c *Config) { c.Targets.Deny = []string{"192.0.2.0/24"} })
	defer s.Close()
	for args, want := range map[string]string{
		`{"zone":"x.test","root_server":"192.0.2.1:53"}`:                            "does not let",
		`{"zone":"x.test","root_server":"abc"}`:                                     "must be an address",
		`{"zone":"x.test","root_server":"127.0.0.1:1","trust_anchors":"not a key"}`: "anchor",
	} {
		if _, fail := use(t, s, nil, "dns_keys", args); !strings.Contains(fail, want) {
			t.Errorf("%s: %q", args, fail)
		}
	}
	c := &call{ctx: context.Background(), s: s, args: map[string]any{"root_server": "127.0.0.1:5533", "trust_anchors": ". DS 1 13 2 AB"}}
	flags, err := c.from()
	if c.dir != "" {
		defer os.RemoveAll(c.dir)
	}
	if text := strings.Join(flags, " "); err != nil || !strings.Contains(text, "-root=127.0.0.1 -port=5533 -anchor="+c.dir) {
		t.Errorf("%s: %v", text, err)
	}
}

func TestExplainTerms(t *testing.T) {
	s := newServer(t, nil, nil)
	defer s.Close()
	for _, topic := range []string{"record score", "SPF", "accounturi", "root key rollover", "DMARC"} {
		if d := good(t, s, "dns_explain", `{"topic":"`+topic+`"}`); d["meaning"] == nil {
			t.Errorf("%s: %v", topic, d)
		}
	}
	d := good(t, s, "dns_zonecheck", `{"zone":"a.test","text":"$TTL 300\n@ SOA ns1 h 1 7200 3600 1209600 300\n@ NS ns1\nns1 A 192.0.2.1\n@ TXT \"v=spf1 +all\"\n"}`)
	if !strings.Contains(fmt.Sprint(d["summary"]), "Lowest score of a record: 40/100, a.test. TXT") {
		t.Errorf("%v", d["summary"])
	}
}

func TestOnce(t *testing.T) {
	ids := func(list ...string) (out []finding) {
		for _, id := range list {
			out = append(out, finding{ID: id})
		}
		return out
	}
	for _, tc := range [][2][]finding{
		{ids("record.txt", "spf.record", "record.caa"), ids("spf.record", "record.caa")},
		{ids("record.txt", "caa.syntax", "record.caa", "record.mx"), ids("record.txt", "caa.syntax", "record.mx")},
	} {
		if got := once(tc[0]); !slices.Equal(got, tc[1]) {
			t.Errorf("%v", got)
		}
	}
}

func TestCalls(t *testing.T) {
	s := newServer(t, nil, nil)
	defer s.Close()
	srv := mock(t)
	d := good(t, s, "dns_query", `{"name":"www.example.test","server":"`+srv+`"}`)
	if d["problem"] != false || !strings.Contains(string(encode(d)), "192.0.2.") {
		t.Errorf("%v", d)
	}
	id := d["result_id"]
	if again := good(t, s, "dns_query", `{"name":"www.example.test","server":"`+srv+`"}`); again["cached"] != true || again["result_id"] != id {
		t.Errorf("the cache was not used: %v", again)
	}
	if fresh := good(t, s, "dns_query", `{"name":"www.example.test","server":"`+srv+`","fresh":true}`); fresh["cached"] != nil || fresh["result_id"] == id {
		t.Errorf("fresh used the cache: %v", fresh)
	}
	got := good(t, s, "dns_history_get", `{"result_id":"`+id.(string)+`"}`)
	if got["tool"] != "dns_query" || got["value"] == nil {
		t.Errorf("%v", got)
	}
	if _, fail := use(t, s, nil, "dns_history_get", `{"result_id":"`+id.(string)+`","path":"nothing.there"}`); !strings.Contains(fail, "there is no") {
		t.Errorf("a wrong path: %q", fail)
	}
	if list := good(t, s, "dns_history_list", `{"target":"www.example"}`); len(list["results"].([]any)) != 2 {
		t.Errorf("history: %v", list)
	}
	d = good(t, s, "dns_compare", `{"names":["www.example.test"],"servers":["`+srv+`","`+srv+`"],"types":["A"]}`)
	if d["problem"] != false {
		t.Errorf("the same server is different from itself: %v", d["summary"])
	}
	d = good(t, s, "dns_snapshot", `{"names":["www.example.test"],"server":"`+srv+`"}`)
	d = good(t, s, "dns_snapshot_compare", `{"snapshot_id":"`+d["result_id"].(string)+`"}`)
	if d["problem"] != false || number(d["compared"]) == 0 {
		t.Errorf("snapshot: %v", d)
	}
	if d = good(t, s, "dns_update_check", `{"zone":"example.test","server":"`+srv+`"}`); d["problem"] != true || !strings.Contains(d["summary"].(string), "WITHOUT A KEY") {
		t.Errorf("a server open to updates: %v", d)
	}
	if d = good(t, s, "dns_transfer", `{"zone":"example.test","server":"`+srv+`"}`); d["problem"] != false || !strings.Contains(d["summary"].(string), "REFUSED") {
		t.Errorf("a refused transfer: %v", d)
	}
	const zone = `$TTL 3600\n@ SOA ns1 h 1 7200 3600 1209600 300\n@ NS ns1\nns1 A 192.0.2.1\n`
	if d = good(t, s, "dns_zonecheck", `{"zone":"a.test","text":"`+zone+`"}`); d["problem"] != false || d["server"] != "the text given" {
		t.Errorf("a zone with a warning: %v", d)
	}
	if d = good(t, s, "dns_record_check", `{"record":"x.test. HTTPS 1 . mandatory=port"}`); d["problem"] != true || !strings.Contains(fmt.Sprint(d["summary"]), "0/100: port is mandatory") {
		t.Errorf("%v", d)
	}
	if d = good(t, s, "dns_record_check", `{"record":"x.test. MX 10 a.test."}`); d["problem"] != false || number(d["score"]) != 100 {
		t.Errorf("%v", d)
	}
	if d = good(t, s, "dns_zonecheck", `{"zone":"a.test","text":"`+zone+`@ TXT \"v=spf1 +all\"\n"}`); !strings.Contains(fmt.Sprint(d["advice"], d["next"], d), "dns_record_check") {
		t.Errorf("no advice for record.txt: %v", d)
	}
	if d = good(t, s, "dns_zonecheck", `{"zone":"a.test","text":"`+zone+`ns1 CNAME x\n"}`); d["problem"] != true {
		t.Errorf("a zone with a mistake: %v", d)
	}
	if _, fail := use(t, s, nil, "dns_zonecheck", `{"zone":"a.test","file":"/etc/passwd"}`); fail == "" {
		t.Error("a file of the server was read")
	}
	if d = good(t, s, "dns_record_check", `{"record":"www.x.test. 300 IN A 999.1.1.1"}`); d["problem"] != true || !strings.Contains(fmt.Sprint(d["summary"]), "not valid") {
		t.Errorf("an invalid record: %v", d)
	}
	if d = good(t, s, "dns_record_check", `{"record":"www.x.test. 300 IN A 192.0.2.1"}`); d["problem"] == true || !strings.Contains(fmt.Sprint(d["summary"]), "192.0.2.1") {
		t.Errorf("a valid record: %v", d)
	}
	// Failures and arguments that are not right are told, and nothing becomes a flag.
	for _, c := range [][3]string{
		{"dns_query", `{"name":"-h"}`, "name"},
		{"dns_query", `{"name":"a b"}`, "name"},
		{"dns_query", `{"name":"x.test","server":"-config=/etc/passwd"}`, "server"},
		{"dns_query", `{"name":"x.test","types":["A;id"]}`, "types"},
		{"dns_query", `{"name":"x.test","types":["AXFR"]}`, "dns_transfer"},
		{"dns_query", `{"name":"x.test","server":"file:///etc/passwd"}`, ""},
		{"dns_query", `{"nome":"x.test"}`, "nome"},
		{"dns_bench", `{"server":"192.0.2.1","names":["a.test"],"confirm":true}`, "allow"},
		{"dns_amp_scan", `{"targets":["198.51.100.0/24"],"confirm":true}`, "allow"},
		{"dns_update", `{"server":"127.0.0.1","zone":"a.test","confirm":true,"add":["a.test 1 A 192.0.2.1"]}`, "no such tool"},
	} {
		if _, fail := use(t, s, nil, c[0], c[1]); fail == "" || !strings.Contains(fail, c[2]) {
			t.Errorf("%s %s: %q", c[0], c[1], fail)
		}
	}
	// What the mock does badly on purpose is a problem with advice.
	d = good(t, s, "dns_compliance", `{"server":"`+srv+`","names":["www.example.test"]}`)
	if d["result_id"] == nil || strings.Contains(string(encode(d)), `"status":"PASS"`) {
		t.Errorf("the summary shows what passed: %v", d["summary"])
	}
}

func TestDenied(t *testing.T) {
	s := newServer(t, nil, func(c *Config) { c.Targets.Deny = []string{"127.0.0.0/8"}; c.DNS.Resolver = "192.0.2.1" })
	defer s.Close()
	srv := mock(t)
	for _, c := range [][2]string{
		{"dns_query", `{"name":"www.example.test","server":"` + srv + `"}`},
		{"dns_query", `{"name":"www.example.test","server":"[::ffff:127.0.0.1]:` + srv[strings.LastIndex(srv, ":")+1:] + `"}`},
		{"dns_query", `{"name":"www.example.test","server":"localhost:` + srv[strings.LastIndex(srv, ":")+1:] + `"}`},
		{"dns_query", `{"name":"www.example.test","server":"0.0.0.0:` + srv[strings.LastIndex(srv, ":")+1:] + `"}`},
		{"dns_query", `{"name":"www.example.test","server":"tcp://0:` + srv[strings.LastIndex(srv, ":")+1:] + `"}`},
		{"dns_query", `{"name":"www.example.test","server":"[::]:` + srv[strings.LastIndex(srv, ":")+1:] + `"}`},
		{"dns_query", `{"name":"www.example.test","server":"https://127.0.0.1:1/dns-query"}`},
		{"dns_resolver_burn", `{"server":"0.0.0.0:` + srv[strings.LastIndex(srv, ":")+1:] + `","names":["www.example.test"],"duration_s":1}`},
		{"dns_amp_scan", `{"targets":["127.0.0.1"]}`},
		{"dns_amp_scan", `{"targets":["127.0.0.1/32"]}`},
		{"dns_amp_scan", `{"targets":["0.0.0.0"]}`},
		{"dns_bench", `{"server":"` + srv + `","names":["www.example.test"],"duration_s":1}`},
	} {
		d, fail := use(t, s, nil, c[0], c[1])
		if fail == "" && !strings.Contains(string(encode(d)), "closed") || strings.Contains(string(encode(d)), "192.0.2.10") {
			t.Errorf("%s %s reached a closed address: %v", c[0], c[1], d)
		}
	}
}

func TestDeniedAddresses(t *testing.T) {
	c := DefaultConfig()
	c.Targets.Deny = []string{"127.0.0.0/8", "::1", "fe80::/10"}
	if err := c.finish(func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	for a, want := range map[string]bool{
		"127.0.0.1": true, "::ffff:127.0.0.1": true, "0.0.0.0": true, "::": true, "::ffff:0.0.0.0": true, "::1": true, "::1%lo0": true,
		"fe80::1%en0": true, "64:ff9b::7f00:1": true, "192.0.2.1": false, "2001:db8::1": false, "64:ff9b::c000:201": false,
	} {
		if got := c.denied(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	// Without a list nothing is closed, and a DoH server with a port or an IPv6 address
	// is not taken for a name.
	if c = DefaultConfig(); c.denied(netip.MustParseAddr("0.0.0.0")) {
		t.Error("an address is closed without a list")
	}
	s := newServer(t, nil, func(c *Config) { c.Targets.Deny = []string{"10.0.0.0/8"} })
	defer s.Close()
	for _, srv := range []string{"https://127.0.0.1:1/dns-query", "https://[2001:db8::1]/dns-query"} {
		if _, err := (&call{ctx: context.Background(), s: s}).server(srv); err != nil {
			t.Errorf("%s: %v", srv, err)
		}
	}
}

// The history is cleaned while it grows, and not only once an hour.
func TestHistoryIsBounded(t *testing.T) {
	st := store.NewMemory(100000, 1<<30)
	s := newServer(t, st, func(c *Config) { c.History.Max = 5; c.Limits.Rate = 0 })
	defer s.Close()
	n := 0
	for i := 0; i < 300; i++ {
		good(t, s, "dns_calc", fmt.Sprintf(`{"op":"reverse","value":"192.0.2.%d"}`, i%250))
	}
	for i := 0; i < 100; i++ {
		list, err := st.List(context.Background(), store.Filter{Anyone: true})
		if err != nil {
			t.Fatal(err)
		}
		if n = len(list); n <= 10 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("%d entries, where 5 should stay", n)
}

func TestJobs(t *testing.T) {
	st := store.NewMemory(100, 1<<20)
	s := newServer(t, st, nil)
	srv := mock(t)
	ana, bia, root := &mcp.Principal{Name: "ana"}, &mcp.Principal{Name: "bia"}, &mcp.Principal{Name: "root", Admin: true}
	d, fail := use(t, s, ana, "dns_monitor", `{"server":"`+srv+`","names":["www.example.test"],"interval_s":5,"every_probe":true}`)
	if fail != "" {
		t.Fatal(fail)
	}
	id := d["job_id"].(string)
	arg := `{"job_id":"` + id + `","wait_seconds":20}`
	d, fail = use(t, s, ana, "dns_job_get", arg)
	if fail != "" || d["state"] != store.Working || d["seen"] == nil {
		t.Fatalf("no event of the monitor: %v %s", d, fail)
	}
	if _, fail := use(t, s, bia, "dns_job_get", arg); fail == "" {
		t.Error("another key read the job")
	}
	if _, fail := use(t, s, bia, "dns_job_cancel", `{"job_id":"`+id+`"}`); fail == "" {
		t.Error("another key cancelled the job")
	}
	if d, fail := use(t, s, root, "dns_job_list", `{}`); fail != "" || len(d["jobs"].([]any)) != 1 {
		t.Errorf("an administrator does not see the job: %v %s", d, fail)
	}
	if k := (tasks{s}).Task(ana, id); k == nil || k.Status != mcp.TaskWorking {
		t.Errorf("task: %+v", k)
	}
	if (tasks{s}).Task(bia, id) != nil {
		t.Error("another key sees the task")
	}

	// A monitor goes on after a restart, if its key is still there.
	s.Close()
	again := newServer(t, unclosed{st}, func(c *Config) { c.Keys = []Key{{Name: "ana", Value: strings.Repeat("a", 30)}} })
	if d, fail := use(t, again, ana, "dns_job_get", `{"job_id":"`+id+`"}`); fail != "" || d["state"] != store.Working {
		t.Errorf("the monitor did not start again: %v %s", d, fail)
	}
	if _, fail := use(t, again, ana, "dns_job_cancel", `{"job_id":"`+id+`"}`); fail != "" {
		t.Error(fail)
	}
	if d, fail := use(t, again, ana, "dns_job_get", `{"job_id":"`+id+`","wait_seconds":20,"after_event":1000}`); fail != "" || d["state"] != store.Cancelled {
		t.Errorf("after cancelling: %v %s", d, fail)
	}
	again.Close()
	third := newServer(t, unclosed{st}, nil)
	defer third.Close()
	if len(third.jobs) != 0 {
		t.Error("a cancelled monitor started again")
	}
}

// unclosed is a store that outlives the server, as a file does.
type unclosed struct{ store.Store }

func (unclosed) Close() error { return nil }

func TestBackground(t *testing.T) {
	s := newServer(t, nil, func(c *Config) { c.Limits.Jobs = 1 })
	defer s.Close()
	srv := mock(t)
	d := good(t, s, "dns_bench", `{"server":"`+srv+`","names":["www.example.test"],"duration_s":2,"qps":20,"background":true}`)
	id, _ := d["job_id"].(string)
	if id == "" {
		t.Fatalf("%v", d)
	}
	if _, fail := use(t, s, nil, "dns_bench", `{"server":"`+srv+`","names":["www.example.test"],"duration_s":2,"background":true}`); !strings.Contains(fail, "limit") {
		t.Errorf("a second job passed the limit: %q", fail)
	}
	d = good(t, s, "dns_job_get", `{"job_id":"`+id+`","wait_seconds":30}`)
	res, _ := d["result"].(map[string]any)
	if d["state"] != store.Completed || number(res["answered"]) < 30 {
		t.Errorf("%v", d)
	}
	// A program is stopped with its call.
	d = good(t, s, "dns_bench", `{"server":"`+srv+`","names":["www.example.test"],"duration_s":60,"qps":5,"background":true}`)
	id = d["job_id"].(string)
	time.Sleep(300 * time.Millisecond)
	good(t, s, "dns_job_cancel", `{"job_id":"`+id+`"}`)
	begun := time.Now()
	d = good(t, s, "dns_job_get", `{"job_id":"`+id+`","wait_seconds":30}`)
	if d["state"] != store.Cancelled || time.Since(begun) > 10*time.Second {
		t.Errorf("after %s: %v", time.Since(begun), d)
	}
}

func TestCompareResults(t *testing.T) {
	s := newServer(t, nil, nil)
	defer s.Close()
	put := func(id, status, ns string) {
		raw := `{"id":"` + id + `","tool":"dns_health","data":{"servers":["b","` + ns + `"],"took_ms":5,"results":[{"id":"ns.tcp","group":"g","check":"TCP","status":"` + status + `","name":"n","detail":"d"}]}}`
		if err := s.store.Put(context.Background(), store.Entry{ID: id, Tool: "dns_health", State: store.Completed, Created: time.Now(), Updated: time.Now(), Result: json.RawMessage(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := strings.Repeat("a", 16), strings.Repeat("b", 16)
	put(a, "PASS", "a")
	put(b, "FAIL", "c")
	d := good(t, s, "dns_history_compare", `{"before":"`+a+`","after":"`+b+`"}`)
	if len(d["new_problems"].([]any)) != 1 || len(d["data_changes"].([]any)) != 1 || d["problem"] != true {
		t.Errorf("%v", d)
	}
	d = good(t, s, "dns_history_compare", `{"before":"`+b+`","after":"`+a+`"}`)
	if len(d["solved"].([]any)) != 1 || d["problem"] != false {
		t.Errorf("%v", d)
	}
}

func TestReference(t *testing.T) {
	s := newServer(t, nil, nil)
	defer s.Close()
	for args, want := range map[string]string{
		`{"op":"idn","value":"ação.com.br"}`:                                 "xn--ao-siap.com.br",
		`{"op":"reverse","value":"192.0.2.1"}`:                               "1.2.0.192.in-addr.arpa",
		`{"op":"reverse","value":"192.0.2.0/23"}`:                            "3.0.192.in-addr.arpa",
		`{"op":"reverse","value":"2001:db8::/32"}`:                           "8.b.d.0.1.0.0.2.ip6.arpa",
		`{"op":"nsec3","value":"example","salt":"aabbccdd","iterations":12}`: "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM", // RFC 5155, appendix A
		`{"op":"ttl","value":"1h30m"}`:                                       "5400",
		`{"op":"time","value":"20260101000000"}`:                             "1767225600",
		`{"op":"ds","value":"dskey.example.com","other":"256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="}`: "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A", // RFC 4509
	} {
		d := good(t, s, "dns_calc", args)
		if !strings.Contains(strings.ToLower(string(encode(d))), strings.ToLower(want)) {
			t.Errorf("%s: %v", args, d)
		}
	}
	for _, args := range []string{`{"op":"reverse","value":"x"}`, `{"op":"serial","value":"x"}`, `{"op":"time","value":"x"}`, `{"op":"ttl","value":"x"}`, `{"op":"ds","value":"a.test","other":"x"}`, `{"op":"none","value":"x"}`} {
		if _, fail := use(t, s, nil, "dns_calc", args); fail == "" {
			t.Errorf("%s passed", args)
		}
	}
	for topic, want := range map[string]string{"servfail": "checking_disabled", "EDE 9": "DNSKEY Missing", "tlsa": "TLSA", "algorithm 13": "ECDSA", "ns.tcp": "TCP", "AD": "valid"} {
		d := good(t, s, "dns_explain", `{"topic":"`+topic+`"}`)
		if !strings.Contains(string(encode(d)), want) {
			t.Errorf("%s: %v", topic, d)
		}
	}
	d := good(t, s, "dns_decode", `{"data":"AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"}`)
	if !strings.Contains(string(encode(d)), "www.example.com IN A") {
		t.Errorf("%v", d)
	}
	if _, fail := use(t, s, nil, "dns_decode", `{"data":"zz"}`); fail == "" {
		t.Error("two letters were decoded")
	}
}

func TestSmaller(t *testing.T) {
	s := newServer(t, nil, func(c *Config) { c.Limits.Result = 3000 })
	defer s.Close()
	rows := []any{}
	for i := 0; i < 400; i++ {
		rows = append(rows, map[string]any{"n": float64(i), "text": strings.Repeat("é", 300)})
	}
	o := &outcome{ID: "x", Tool: "dns_query", Created: time.Now(), Data: map[string]any{"rows": rows, "results": []any{
		map[string]any{"id": "ns.tcp", "group": "g", "status": "PASS"}, map[string]any{"id": "ns.udp", "group": "g", "status": "FAIL"}}}}
	res := s.render(o, "summary")
	text := res.Content[0].Text
	if len(text) > 3000 || !strings.Contains(text, "truncated") || !strings.Contains(text, "more") {
		t.Errorf("%d bytes: %.200s", len(text), text)
	}
	if strings.Contains(text, "ns.tcp") || !strings.Contains(text, "ns.udp") || !strings.Contains(text, "advice") {
		t.Errorf("%s", text)
	}
	if len(o.Data["rows"].([]any)) != 400 {
		t.Error("the original was changed")
	}
}

func TestHTTP(t *testing.T) {
	const ana, bob = "ana-ana-ana-ana-ana-ana-ana", "bob-bob-bob-bob-bob-bob-bob"
	s := newServer(t, nil, func(c *Config) {
		c.HTTP.Hosts = []string{"dns.example"}
		c.Keys = []Key{{Name: "ana", Value: ana}, {Name: "bob", Value: bob, Tools: []string{"reference"}}}
	})
	defer s.Close()
	proxies, err := realip.Load("")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	srv := httptest.NewServer(s.handler(slog.New(slog.NewJSONHandler(&log, nil)), proxies))
	defer srv.Close()
	ask := func(key, host, body string) (int, string) {
		r, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("X-Forwarded-For", "45.80.10.20")
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		if host != "" {
			r.Host = host
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	const list = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	call := func(tool, args string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	}
	if code, _ := ask("", "", list); code != 401 {
		t.Errorf("without a key: %d", code)
	}
	if code, _ := ask(ana+"x", "", list); code != 401 {
		t.Errorf("with a wrong key: %d", code)
	}
	if code, _ := ask(ana, "evil.example", list); code != 403 {
		t.Errorf("with a foreign Host: %d", code)
	}
	if code, body := ask(ana, "dns.example", list); code != 200 || !strings.Contains(body, `"dns_health"`) {
		t.Errorf("list: %d %.200s", code, body)
	}
	if _, body := ask(bob, "", list); strings.Contains(body, `"dns_health"`) || !strings.Contains(body, `"dns_calc"`) {
		t.Errorf("bob sees: %.300s", body)
	}
	if _, body := ask(bob, "", call("dns_query", `{"name":"a.test"}`)); !strings.Contains(body, `"error"`) {
		t.Errorf("bob used a tool of others: %.300s", body)
	}
	if _, body := ask(bob, "", call("dns_calc", `{"op":"ttl","value":"1h"}`)); !strings.Contains(body, "3600") {
		t.Errorf("bob: %.300s", body)
	}
	if e, err := s.store.List(context.Background(), store.Filter{Anyone: true}); err != nil || len(e) != 1 || e[0].Client != "45.80.10.20" || e[0].Peer != "127.0.0.1" || e[0].Owner != "bob" {
		t.Errorf("history: %+v %v", e, err)
	}
	res, err := http.Get(srv.URL + "/health")
	if err != nil || res.StatusCode != 200 {
		t.Errorf("health: %v", err)
	}
	res.Body.Close()
	text := log.String()
	for _, want := range []string{`"client_ip":"45.80.10.20"`, `"client_ip_source":"x-forwarded-for"`, `"peer_ip":"127.0.0.1"`, `"key":"bob"`, `"status":401`} {
		if !strings.Contains(text, want) {
			t.Errorf("the log does not have %s", want)
		}
	}
	if strings.Contains(text, ana) || strings.Contains(text, bob) {
		t.Error("a key is in the log")
	}
}

func TestCommand(t *testing.T) {
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		return serve(args, nil, strings.NewReader(""), &out, &errOut), out.String(), errOut.String()
	}
	if code, out, _ := run("-call", "dns_calc", "-args", `{"op":"ttl","value":"2h"}`); code != 0 || !strings.Contains(out, "7200") {
		t.Errorf("%d %s", code, out)
	}
	if code, out, _ := run("-tools", "-json"); code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, "dns_health") {
		t.Errorf("%d %.200s", code, out)
	}
	if code, out, _ := run("-new-key", "-json"); code != 0 || !strings.Contains(out, "dnsmcp_") {
		t.Errorf("%d %s", code, out)
	}
	if code, _, _ := run("-check"); code != 0 {
		t.Errorf("-check: %d", code)
	}
	for _, args := range [][]string{{"-listen", ":0"}, {"-call", "nothing"}, {"-call", "dns_calc", "-args", "{"}, {"word"}, {"-config", "/nothing"}, {"-health", "-listen", "127.0.0.1:1"}} {
		if code, _, errOut := run(args...); code == 0 || errOut == "" {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	var out, errOut bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}` + "\n")
	if code := serve([]string{"-stdio"}, nil, in, &out, &errOut); code != 0 {
		t.Errorf("-stdio: %d %s", code, errOut.String())
	}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l != "" && !json.Valid([]byte(l)) {
			t.Errorf("the output has something that is not a message: %q", l)
		}
	}
}

// What the server has is in its manual: tools with their groups, options and variables.
func TestManual(t *testing.T) {
	data, err := os.ReadFile("../../docs/DNS-MCP.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	rows := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z]+)`[^|]*\\|(.*)\\|$").FindAllStringSubmatch(doc, -1) {
		rows[m[1]] += m[2]
	}
	for _, x := range catalog() {
		if !strings.Contains(rows[x.group], "`"+x.name+"`") {
			t.Errorf("%s is not in the row of the group %s", x.name, x.group)
		}
	}
	source, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range regexp.MustCompile("DNS_MCP_[A-Z0-9_]+").FindAllString(string(source), -1) {
		if !strings.Contains(doc, "`"+v+"`") {
			t.Errorf("the variable %s is not in the manual", v)
		}
	}
	n := 0
	if _, err := LoadConfig("../../docs/examples/dns-mcp.json", func(name string) string {
		if strings.HasPrefix(name, "DNS_MCP_KEY_") {
			n++
			return strings.Repeat("k", 30) + fmt.Sprint(n)
		}
		return ""
	}); err != nil {
		t.Errorf("the example: %v", err)
	}
}

// Every check that may find a problem has an advice.
func TestAdvice(t *testing.T) {
	informs := strings.Fields(`edns.nsid types.any dnssec.signed resolver.ede resolver.cache resolver.identity
		resolver.egress resolver.subnet resolver.minimisation resolver.dns64 resolver.canary resolver.ddr network.public-resolver network.ipv6 name.wildcard dangling.none
		enumeration.names blocklist.usable change.none change.caa change.wildcard`)
	for id := range reporttest.Levels(t) {
		if tip := advice[id]; tip.Cause == "" && !slices.Contains(informs, id) {
			t.Errorf("%s has no advice", id)
		}
	}
	for id, tip := range advice {
		known := slices.ContainsFunc(catalog(), func(x *tool) bool { return x.name == tip.Next })
		if tip.Next != "" && !known {
			t.Errorf("%s points to the tool %q", id, tip.Next)
		}
	}
}
