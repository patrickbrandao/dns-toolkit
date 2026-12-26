package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeResources struct{}

func (fakeResources) List(*Principal) []Resource {
	return []Resource{{URI: "x://a", Name: "a", MIME: "text/plain"}}
}
func (fakeResources) Templates() []Template { return []Template{{URI: "x://{id}", Name: "any"}} }
func (fakeResources) Read(_ context.Context, _ *Principal, uri string) (string, string, time.Duration, bool) {
	return "text of a", "text/plain", time.Minute, uri == "x://a"
}

type fakeTasks struct {
	mu        sync.Mutex
	task      Task
	cancelled bool
}

func (f *fakeTasks) Task(_ *Principal, id string) *Task {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.task.ID {
		return nil
	}
	t := f.task
	return &t
}
func (f *fakeTasks) Cancel(*Principal, string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelled = true
	return true
}

// newServer is a server with a tool of each kind. stopped receives the name of a
// tool that was cancelled.
func newServer() (*Server, *fakeTasks, chan string) {
	stopped := make(chan string, 8)
	tasks := &fakeTasks{task: Task{ID: "t1", Status: TaskWorking, Created: time.Now(), Updated: time.Now(), Interval: 1000}}
	tool := func(name string, in *Schema, f func(context.Context, *Request, map[string]any) (*Result, error)) *Tool {
		return &Tool{Name: name, Description: name, Input: in, Call: f}
	}
	s := &Server{
		Info: Info{Name: "test", Version: "1"}, Instructions: "do well", ListTTL: time.Minute,
		Resources: fakeResources{}, Tasks: tasks,
		Prompts: []*Prompt{{Name: "p", Arguments: []Argument{{Name: "zone", Required: true, Values: []string{"alpha", "beta"}}},
			Text: func(a map[string]string) string { return "look at " + a["zone"] }}},
		Skills: []Skill{{Name: "k", Description: `says "hi"`, Files: map[string]string{"SKILL.md": "# K\n", "ref/a.md": "a"}}},
		Tools: []*Tool{
			tool("echo", Object(map[string]*Schema{"text": Str("text")}, "text"), func(_ context.Context, r *Request, a map[string]any) (*Result, error) {
				return &Result{Content: []Content{Text(a["text"].(string) + "|" + r.Client.Name)}, Structured: a}, nil
			}),
			tool("fail", Object(nil), func(context.Context, *Request, map[string]any) (*Result, error) { return nil, errors.New("it broke") }),
			tool("panic", Object(nil), func(context.Context, *Request, map[string]any) (*Result, error) { panic("secret detail") }),
			tool("slow", Object(nil), func(ctx context.Context, r *Request, _ map[string]any) (*Result, error) {
				r.Progress(1, 3, "one")
				r.Progress(1, 3, "again")
				select {
				case <-ctx.Done():
					stopped <- "slow"
				case <-time.After(300 * time.Millisecond):
				}
				r.Progress(3, 3, "three")
				return &Result{Content: []Content{Text("slept")}}, nil
			}),
			tool("hang", Object(nil), func(ctx context.Context, _ *Request, _ map[string]any) (*Result, error) {
				<-ctx.Done()
				stopped <- "hang"
				return nil, ctx.Err()
			}),
			tool("job", Object(nil), func(_ context.Context, r *Request, _ map[string]any) (*Result, error) {
				return &Result{Content: []Content{Text("ask for t1")}, Task: tasks.Task(nil, "t1")}, nil
			}),
		},
	}
	return s, tasks, stopped
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"me","version":"1"}}`

var metaTasks = strings.Replace(meta, `Capabilities":{}`, `Capabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}`, 1)

type reply1 struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params map[string]any  `json:"params"`
	Result map[string]any  `json:"result"`
	Error  *Error          `json:"error"`
}

func newHTTP(s *Server) *HTTP {
	return &HTTP{Server: s, Path: "/mcp", Respond: RespondAuto, StreamAfter: 50 * time.Millisecond, MaxBody: 1 << 16, OldSSE: true,
		Hosts: []string{"127.0.0.1"}, Origins: []string{"http://localhost"}}
}

// request builds a request with the fields that go with the body.
func request(t *testing.T, url, method, params string) *http.Request {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + params + `}}`
	r, err := http.NewRequest("POST", url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if strings.Contains(params, `"_meta"`) {
		r.Header.Set("MCP-Protocol-Version", Version)
		r.Header.Set("Mcp-Method", method)
		var p struct{ Name, URI, TaskID string }
		_ = json.Unmarshal([]byte("{"+params+"}"), &p)
		if v := p.Name + p.URI + p.TaskID; v != "" {
			r.Header.Set("Mcp-Name", v)
		}
	}
	return r
}

func do(t *testing.T, r *http.Request) (int, reply1, http.Header) {
	t.Helper()
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	var out reply1
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("%v in %s", err, data)
		}
	}
	return res.StatusCode, out, res.Header
}

func TestHTTPModern(t *testing.T) {
	s, _, _ := newServer()
	ts := httptest.NewServer(newHTTP(s))
	defer ts.Close()
	call := func(method, params string) (int, reply1) {
		code, r, _ := do(t, request(t, ts.URL+"/mcp", method, params))
		return code, r
	}
	code, r := call("server/discover", meta)
	if code != 200 || r.Result["resultType"] != "complete" || r.Result["instructions"] != "do well" || r.Result["ttlMs"] == nil || r.Result["cacheScope"] == nil {
		t.Errorf("discover: %d %+v", code, r)
	}
	if v := r.Result["supportedVersions"].([]any); v[0] != Version || len(v) != 5 {
		t.Errorf("versions: %v", v)
	}
	if r.Result["_meta"].(map[string]any)[metaServer] == nil {
		t.Error("no serverInfo")
	}
	for _, m := range []string{"tools/list", "resources/list", "resources/templates/list", "prompts/list", "skills/list"} {
		if code, r := call(m, meta); code != 200 || r.Error != nil || r.Result["ttlMs"] == nil {
			t.Errorf("%s: %d %+v", m, code, r)
		}
	}
	if _, r := call("tools/call", meta+`,"name":"echo","arguments":{"text":"a<b"}`); r.Result["content"].([]any)[0].(map[string]any)["text"] != "a<b|me" {
		t.Errorf("echo: %+v", r)
	}
	if _, r := call("tools/call", meta+`,"name":"echo","arguments":{}`); r.Result["isError"] != true {
		t.Errorf("bad arguments: %+v", r)
	}
	if _, r := call("tools/call", meta+`,"name":"fail"`); r.Result["isError"] != true {
		t.Errorf("fail: %+v", r)
	}
	if _, r := call("tools/call", meta+`,"name":"panic"`); r.Error == nil || r.Error.Code != CodeInternal || strings.Contains(r.Error.Message, "secret") {
		t.Errorf("panic: %+v", r)
	}
	if _, r := call("tools/call", meta+`,"name":"job"`); r.Result["resultType"] != "complete" {
		t.Errorf("a client without tasks got one: %+v", r)
	}
	if _, r := call("tools/call", metaTasks+`,"name":"job"`); r.Result["resultType"] != "task" || r.Result["taskId"] != "t1" {
		t.Errorf("task: %+v", r)
	}
	if _, r := call("resources/read", meta+`,"uri":"x://a"`); r.Result["contents"].([]any)[0].(map[string]any)["text"] != "text of a" {
		t.Errorf("read: %+v", r)
	}
	if _, r := call("resources/read", meta+`,"uri":"skill://k/SKILL.md"`); !strings.HasPrefix(r.Result["contents"].([]any)[0].(map[string]any)["text"].(string), "---\nname: k\ndescription: \"says \\\"hi\\\"\"\n---") {
		t.Errorf("skill: %+v", r)
	}
	if _, r := call("skills/get", meta+`,"uri":"skill://k/SKILL.md"`); len(r.Result["skill"].(map[string]any)["resources"].([]any)) != 2 {
		t.Errorf("skills/get: %+v", r)
	}
	if _, r := call("prompts/get", meta+`,"name":"p","arguments":{"zone":"z"}`); !strings.Contains(string(encode(r.Result)), "look at z") {
		t.Errorf("prompt: %+v", r)
	}
	if _, r := call("completion/complete", meta+`,"ref":{"type":"ref/prompt","name":"p"},"argument":{"name":"zone","value":"AL"}`); !strings.Contains(string(encode(r.Result)), "alpha") {
		t.Errorf("completion: %+v", r)
	}
	for _, c := range []struct {
		method, params string
		status, code   int
	}{
		{"nope", meta, 404, CodeNoMethod},
		{"initialize", meta, 404, CodeNoMethod},
		{"resources/read", meta + `,"uri":"x://b"`, 200, CodeInvalidParams},
		{"tools/call", meta + `,"name":"nope"`, 200, CodeInvalidParams},
		{"prompts/get", meta + `,"name":"p"`, 200, CodeInvalidParams},
		{"tasks/get", meta + `,"taskId":"t1"`, 400, CodeCapability},
		{"tasks/get", metaTasks + `,"taskId":"t2"`, 200, CodeInvalidParams},
		{"tools/list", `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`, 400, CodeInvalidParams},
	} {
		if status, r := call(c.method, c.params); status != c.status || r.Error == nil || r.Error.Code != c.code || string(r.ID) != "7" {
			t.Errorf("%s %s: %d %+v", c.method, c.params, status, r.Error)
		}
	}
	if _, r := call("tasks/get", metaTasks+`,"taskId":"t1"`); r.Result["status"] != TaskWorking || r.Result["resultType"] != "complete" {
		t.Errorf("tasks/get: %+v", r)
	}
}

func TestHTTPHeaders(t *testing.T) {
	s, _, _ := newServer()
	h := newHTTP(s)
	ts := httptest.NewServer(h)
	defer ts.Close()
	list, echo := meta, meta+`,"name":"echo","arguments":{"text":"a"}`
	for name, c := range map[string]struct {
		method, params string
		change         func(*http.Request)
		status, code   int
	}{
		"no version":         {"tools/list", list, func(r *http.Request) { r.Header.Del("MCP-Protocol-Version") }, 400, CodeHeader},
		"other version":      {"tools/list", list, func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "2025-06-18") }, 400, CodeHeader},
		"no method":          {"tools/list", list, func(r *http.Request) { r.Header.Del("Mcp-Method") }, 400, CodeHeader},
		"other name":         {"tools/call", echo, func(r *http.Request) { r.Header.Set("Mcp-Name", "fail") }, 400, CodeHeader},
		"no name":            {"tools/call", echo, func(r *http.Request) { r.Header.Del("Mcp-Name") }, 400, CodeHeader},
		"encoded name":       {"tools/call", echo, func(r *http.Request) { r.Header.Set("Mcp-Name", "=?base64?ZWNobw==?=") }, 200, 0},
		"no meta":            {"tools/list", "", func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", Version) }, 400, CodeInvalidParams},
		"unknown, no meta":   {"tools/list", "", func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "1999-01-01") }, 400, CodeVersion},
		"evil origin":        {"tools/list", list, func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }, 403, 0},
		"null origin":        {"tools/list", list, func(r *http.Request) { r.Header.Set("Origin", "null") }, 403, 0},
		"good origin":        {"tools/list", list, func(r *http.Request) { r.Header.Set("Origin", "http://localhost:6274") }, 200, 0},
		"lookalike origin":   {"tools/list", list, func(r *http.Request) { r.Header.Set("Origin", "http://localhost.evil.example") }, 403, 0},
		"rebound host":       {"tools/list", list, func(r *http.Request) { r.Host = "evil.example" }, 403, 0},
		"GET":                {"tools/list", list, func(r *http.Request) { r.Method = "GET" }, 405, 0},
		"DELETE":             {"tools/list", list, func(r *http.Request) { r.Method = "DELETE" }, 405, 0},
		"form":               {"tools/list", list, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415, 0},
		"other path":         {"tools/list", list, func(r *http.Request) { r.URL.Path = "/" }, 404, 0},
		"version not spoken": {"tools/list", strings.Replace(list, Version, "2026-99-99", 1), func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "2026-99-99") }, 400, CodeVersion},
	} {
		r := request(t, ts.URL+"/mcp", c.method, c.params)
		c.change(r)
		status, out, _ := do(t, r)
		if got := out.Error; status != c.status || c.code != 0 && (got == nil || got.Code != c.code) {
			t.Errorf("%s: %d %+v", name, status, out)
		}
	}
	for body, code := range map[string]int{`{`: CodeParse, `[]`: CodeInvalidRequest, `{"id":1}`: CodeInvalidRequest, `{"jsonrpc":"2.0","id":{},"method":"x"}`: CodeInvalidRequest} {
		r := request(t, ts.URL+"/mcp", "x", "")
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		if status, out, _ := do(t, r); status != 400 || out.Error.Code != code {
			t.Errorf("%s: %d %+v", body, status, out)
		}
	}
	big := request(t, ts.URL+"/mcp", "tools/list", `"x":"`+strings.Repeat("a", 1<<17)+`"`)
	if status, _, _ := do(t, big); status != 413 {
		t.Errorf("large body: %d", status)
	}
	note := request(t, ts.URL+"/mcp", "x", "")
	body := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	note.Body, note.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	if status, _, _ := do(t, note); status != 202 {
		t.Errorf("notification: %d", status)
	}
}

// A small text must not become a large amount of memory, nor many large ones.
func TestLargeRequests(t *testing.T) {
	s, _, _ := newServer()
	h := newHTTP(s)
	h.MaxBody = 1 << 20
	ts := httptest.NewServer(h)
	defer ts.Close()
	why := ""
	send := func(params string) int {
		status, r, _ := do(t, request(t, ts.URL+"/mcp", "tools/call", params[1:len(params)-1]))
		if why = ""; r.Error != nil {
			why = r.Error.Message
		}
		return status
	}
	if got := send(`{"name":"echo","arguments":{"text":[0` + strings.Repeat(",0", maxValues) + `]}}`); got != http.StatusBadRequest || !strings.Contains(why, "values") {
		t.Errorf("too many values: %d, %s", got, why)
	}
	big := `{"name":"echo","arguments":{"text":"` + strings.Repeat(`,[{\"`, 100000) + `"}}`
	if got := send(big); got != http.StatusOK {
		t.Errorf("a long text: %d", got)
	}
	if n := h.large.Load(); n != 0 {
		t.Errorf("%d bytes are still held", n)
	}
	h.large.Store(4 * h.MaxBody)
	if got := send(big); got != http.StatusServiceUnavailable {
		t.Errorf("without room: %d", got)
	}
	if got := send(`{"name":"echo","arguments":{"text":"a"}}`); got != http.StatusOK {
		t.Errorf("a small request without room: %d", got)
	}
	for text, want := range map[string]int{`{}`: 2, `{"a":[1,2]}`: 4, `"a,\",["`: 1} {
		if got := values([]byte(text)); got != want {
			t.Errorf("values(%s) = %d", text, got)
		}
	}
}

func TestHTTPKey(t *testing.T) {
	s, _, _ := newServer()
	h := newHTTP(s)
	left := 1
	h.Authenticate = func(key string) *Principal {
		if key == "right" {
			return &Principal{Name: "a", Allows: func(tool string) bool { return tool == "echo" }}
		}
		return nil
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	try := func(auth, method, params string) (int, reply1, http.Header) {
		r := request(t, ts.URL+"/mcp", method, params)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		return do(t, r)
	}
	for _, auth := range []string{"", "Bearer", "Bearer ", "Bearer wrong", "Basic right", "right"} {
		if code, _, head := try(auth, "tools/list", meta); code != 401 || !strings.HasPrefix(head.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%q: %d", auth, code)
		}
	}
	if code, r, _ := try("bearer right", "tools/list", meta); code != 200 || len(r.Result["tools"].([]any)) != 1 {
		t.Errorf("right: %d %+v", code, r)
	}
	if _, r, _ := try("Bearer right", "tools/call", meta+`,"name":"fail"`); r.Error == nil {
		t.Error("a tool that is not allowed was run")
	}
	h.Admit = func(*Principal, *http.Request) bool { left--; return left >= 0 }
	if code, _, _ := try("Bearer right", "tools/list", meta); code != 200 {
		t.Errorf("first: %d", code)
	}
	if code, _, head := try("Bearer right", "tools/list", meta); code != 429 || head.Get("Retry-After") == "" {
		t.Errorf("second: %d", code)
	}
}

// events reads the messages of a stream.
func events(t *testing.T, body io.Reader) <-chan reply1 {
	out := make(chan reply1, 16)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(body)
		for sc.Scan() {
			if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok && data[0] == '{' {
				var r reply1
				if err := json.Unmarshal([]byte(data), &r); err != nil {
					t.Errorf("%v in %s", err, data)
				}
				out <- r
			}
		}
	}()
	return out
}

func next(t *testing.T, ch <-chan reply1) reply1 {
	t.Helper()
	select {
	case r, ok := <-ch:
		if !ok {
			t.Fatal("the stream ended")
		}
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came")
	}
	return reply1{}
}

func TestHTTPStream(t *testing.T) {
	s, _, stopped := newServer()
	ts := httptest.NewServer(newHTTP(s))
	defer ts.Close()
	withToken := strings.Replace(meta, `"_meta":{`, `"_meta":{"progressToken":"tok",`, 1)
	res, err := http.DefaultClient.Do(request(t, ts.URL+"/mcp", "tools/call", withToken+`,"name":"slow"`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.Header.Get("Content-Type") != "text/event-stream" || res.Header.Get("X-Accel-Buffering") != "no" {
		t.Errorf("head: %v", res.Header)
	}
	ch := events(t, res.Body)
	if a, b := next(t, ch), next(t, ch); a.Params["message"] != "one" || a.Params["progressToken"] != "tok" || b.Params["message"] != "three" {
		t.Errorf("progress: %+v %+v", a, b)
	}
	if r := next(t, ch); string(r.ID) != "7" || r.Result == nil {
		t.Errorf("result: %+v", r)
	}
	if _, more := <-ch; more {
		t.Error("the stream did not end with the result")
	}

	// Leaving stops the work of a modern request, and not that of an older one.
	for _, c := range []struct {
		params string
		stops  bool
	}{{meta + `,"name":"hang"`, true}, {`"name":"slow"`, false}} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		res, err := http.DefaultClient.Do(request(t, ts.URL+"/mcp", "tools/call", c.params).WithContext(ctx))
		if err == nil {
			_, _ = io.ReadAll(res.Body)
			res.Body.Close()
		}
		cancel()
		select {
		case <-stopped:
			if !c.stops {
				t.Error("an older request was stopped")
			}
		case <-time.After(500 * time.Millisecond):
			if c.stops {
				t.Error("the work went on")
			}
		}
	}
}

func TestSubscriptions(t *testing.T) {
	s, tasks, _ := newServer()
	ts := httptest.NewServer(newHTTP(s))
	defer ts.Close()
	res, err := http.DefaultClient.Do(request(t, ts.URL+"/mcp", "subscriptions/listen", metaTasks+`,"notifications":{"toolsListChanged":true,"resourceSubscriptions":["x://a","x://b"],"taskIds":["t1","t9"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	ch := events(t, res.Body)
	ack := next(t, ch)
	got := string(encode(ack.Params["notifications"]))
	if ack.Method != "notifications/subscriptions/acknowledged" || got != `{"resourceSubscriptions":["x://a"],"taskIds":["t1"]}` {
		t.Errorf("ack: %+v", ack)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		s.mu.Lock()
		n := len(s.subs)
		s.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
	}
	s.ResourceChanged("x://b")
	s.ResourceChanged("x://a")
	if r := next(t, ch); r.Method != "notifications/resources/updated" || r.Params["uri"] != "x://a" || r.Params["_meta"].(map[string]any)[metaSubscription] != 7.0 {
		t.Errorf("resource: %+v", r)
	}
	tasks.mu.Lock()
	tasks.task.Status, tasks.task.Result = TaskCompleted, &Result{Content: []Content{Text("done")}}
	tasks.mu.Unlock()
	s.TaskChanged("t1")
	if r := next(t, ch); r.Method != "notifications/tasks" || r.Params["status"] != TaskCompleted || r.Params["result"] == nil {
		t.Errorf("task: %+v", r)
	}
	s.Close()
	s.Close()
	if r := next(t, ch); r.Method != "notifications/cancelled" {
		t.Errorf("cancelled: %+v", r)
	}
	if r := next(t, ch); string(r.ID) != "7" || r.Result["resultType"] != "complete" {
		t.Errorf("end: %+v", r)
	}
	if code, r, _ := do(t, request(t, ts.URL+"/mcp", "subscriptions/listen", meta+`,"notifications":{"taskIds":["t1"]}`)); code != 400 || r.Error.Code != CodeCapability {
		t.Errorf("tasks without the capability: %d %+v", code, r)
	}
}

func TestLegacyHTTP(t *testing.T) {
	s, _, _ := newServer()
	ts := httptest.NewServer(newHTTP(s))
	defer ts.Close()
	call := func(method, params string) reply1 {
		_, r, _ := do(t, request(t, ts.URL+"/mcp", method, params))
		return r
	}
	for asked, want := range map[string]string{"2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", "2030-01-01": "2025-11-25", Version: "2025-11-25"} {
		if r := call("initialize", `"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"old"}`); r.Result["protocolVersion"] != want || r.Result["resultType"] != nil {
			t.Errorf("%s: %+v", asked, r)
		}
	}
	if r := call("ping", ""); r.Result == nil {
		t.Errorf("ping: %+v", r)
	}
	if r := call("tools/list", ""); len(r.Result["tools"].([]any)) != 6 || r.Result["ttlMs"] != nil {
		t.Errorf("list: %+v", r)
	}
	if r := call("resources/read", `"uri":"x://b"`); r.Error.Code != -32002 {
		t.Errorf("read: %+v", r)
	}
	if r := call("server/discover", ""); r.Error.Code != CodeNoMethod {
		t.Errorf("discover: %+v", r)
	}
}

func TestOldSSE(t *testing.T) {
	s, _, stopped := newServer()
	h := newHTTP(s)
	h.Authenticate = func(key string) *Principal { return &Principal{Name: key} }
	ts := httptest.NewServer(h)
	defer ts.Close()
	get, _ := http.NewRequest("GET", ts.URL+"/sse", nil)
	get.Header.Set("Authorization", "Bearer a")
	res, err := http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(res.Body)
	line1, _ := br.ReadString('\n')
	line2, _ := br.ReadString('\n')
	path, ok := strings.CutPrefix(strings.TrimSpace(line2), "data: ")
	if line1 != "event: endpoint\n" || !ok {
		t.Fatalf("%q %q", line1, line2)
	}
	ch := events(t, br)
	post := func(key, method, params string) int {
		r := request(t, ts.URL+path, method, params)
		r.Header.Set("Authorization", "Bearer "+key)
		code, _, _ := do(t, r)
		return code
	}
	if code := post("b", "ping", ""); code != 404 {
		t.Errorf("another key used the session: %d", code)
	}
	if code := post("a", "initialize", `"protocolVersion":"2024-11-05","clientInfo":{"name":"old","version":"1"}`); code != 202 {
		t.Errorf("initialize: %d", code)
	}
	if r := next(t, ch); r.Result["protocolVersion"] != "2024-11-05" {
		t.Errorf("%+v", r)
	}
	post("a", "tools/call", `"name":"echo","arguments":{"text":"x"}`)
	if r := next(t, ch); !strings.Contains(string(encode(r.Result)), "x|old") {
		t.Errorf("%+v", r)
	}
	post("a", "tools/call", `"name":"hang"`)
	time.Sleep(50 * time.Millisecond)
	res.Body.Close()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("the work went on after the client left")
	}
}

func TestStdio(t *testing.T) {
	s, _, stopped := newServer()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- s.Stdio(context.Background(), nil, inR, outW, 1<<16); outW.Close() }()
	ch := make(chan reply1, 16)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			var r reply1
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				t.Errorf("not JSON: %s", sc.Text())
			}
			ch <- r
		}
	}()
	say := func(line string) { _, _ = io.WriteString(inW, line+"\n") }
	say(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"cli","version":"1"}}}`)
	if r := next(t, ch); r.Result["protocolVersion"] != "2025-06-18" {
		t.Errorf("%+v", r)
	}
	say(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	say(`{"jsonrpc":"2.0","id":"e","method":"tools/call","params":{"name":"echo","arguments":{"text":"x"}}}`)
	if r := next(t, ch); string(r.ID) != `"e"` || !strings.Contains(string(encode(r.Result)), "x|cli") {
		t.Errorf("%+v", r)
	}
	say(`{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{` + meta + `}}`)
	if r := next(t, ch); r.Result["supportedVersions"] == nil {
		t.Errorf("%+v", r)
	}
	say(`nonsense`)
	if r := next(t, ch); r.Error == nil || r.Error.Code != CodeParse {
		t.Errorf("%+v", r)
	}
	say(`{"jsonrpc":"2.0","id":9,"result":{}}`) // ignored
	say(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hang"}}`)
	say(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	if r := next(t, ch); r.Error == nil || r.Error.Code != CodeInvalidRequest {
		t.Errorf("repeated id: %+v", r)
	}
	say(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}`)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("not cancelled")
	}
	say(`{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	if r := next(t, ch); string(r.ID) != "4" {
		t.Errorf("the cancelled request was answered: %+v", r)
	}
	inW.Close()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func TestSchema(t *testing.T) {
	s := Object(map[string]*Schema{
		"name": Str("a name"), "n": Int("a number", 1, 10).Def(3), "on": Bool("a switch"), "list": Strs("texts", 5),
		"kind": Enum("a kind", "a", "b").Def("a"),
	}, "name")
	for in, want := range map[string]string{
		`{"name":"x"}`:                         `{"kind":"a","n":3,"name":"x"}`,
		`{"name":"x","n":"7","on":"true"}`:     `{"kind":"a","n":7,"name":"x","on":true}`,
		`{"name":"x","list":"a, b"}`:           `{"kind":"a","list":["a","b"],"n":3,"name":"x"}`,
		`{"name":"x","list":["a"],"kind":"b"}`: `{"kind":"b","list":["a"],"n":3,"name":"x"}`,
		`{}`:                                   "error",
		`{"name":"x","n":11}`:                  "error",
		`{"name":"x","n":1.5}`:                 "error",
		`{"name":"x","kind":"c"}`:              "error",
		`{"name":"x","other":1}`:               "error",
		`{"name":{"a":1}}`:                     "error",
		`[]`:                                   "error",
	} {
		got, err := s.Check(json.RawMessage(in))
		out := "error"
		if err == nil {
			out = string(encode(got))
		}
		if out != want {
			t.Errorf("%s: %s (%v), want %s", in, out, err, want)
		}
	}
	if data, _ := json.Marshal(s); !bytes.Contains(data, []byte(`"additionalProperties":false`)) {
		t.Errorf("schema: %s", data)
	}
}

// A client may use an id again as soon as it reads the answer to it.
func TestIDIsFreeWhenTheAnswerLeaves(t *testing.T) {
	s, _, _ := newServer()
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	left, refused := 50, 0
	done := make(chan struct{})
	var c *conn
	c = &conn{server: s, write: func(v any) error {
		if r, ok := v.(response); ok && r.Error != nil {
			refused++
		}
		if left--; left > 0 {
			// The answer is with the client now, before write returns to who sent it.
			next := make(chan struct{})
			go func() { c.receive(context.Background(), []byte(ping)); close(next) }()
			select {
			case <-next:
			case <-time.After(50 * time.Millisecond): // it waits to refuse
			}
		} else if left == 0 {
			close(done)
		}
		return nil
	}}
	c.receive(context.Background(), []byte(ping))
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("answers are missing")
	}
	c.wait()
	if refused > 0 {
		t.Errorf("%d of 50 requests refused", refused)
	}
}
