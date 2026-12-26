// Package mcp is a server of the Model Context Protocol: JSON-RPC messages, tools,
// resources, prompts, skills, tasks and subscriptions, over Streamable HTTP, the
// older HTTP+SSE and stdio. It knows nothing about DNS.
//
// It speaks the revision 2026-07-28, in which each request carries its version and
// the capabilities of the client, and nothing depends on an earlier request. It
// also answers clients of the revisions before that, which start with initialize.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"
)

// Version is the revision of the specification that this package follows.
const Version = "2026-07-28"

// legacy are the revisions that start with an initialize request, newest first.
var legacy = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// Versions lists the revisions spoken here, newest first.
func Versions() []string { return append([]string{Version}, legacy...) }

func isLegacy(v string) bool {
	for _, l := range legacy {
		if l == v {
			return true
		}
	}
	return false
}

// Members of _meta, and the extensions.
const (
	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaClient       = "io.modelcontextprotocol/clientInfo"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServer       = "io.modelcontextprotocol/serverInfo"
	metaSubscription = "io.modelcontextprotocol/subscriptionId"

	extTasks  = "io.modelcontextprotocol/tasks"
	extSkills = "io.modelcontextprotocol/skills"
)

// Codes of errors: those of JSON-RPC and those that the specification adds.
const (
	CodeParse          = -32700
	CodeInvalidRequest = -32600
	CodeNoMethod       = -32601
	CodeInvalidParams  = -32602
	CodeInternal       = -32603
	CodeHeader         = -32020
	CodeCapability     = -32021
	CodeVersion        = -32022
)

// Error is an error of the protocol. What goes wrong inside a tool is not one: it
// goes in the result, where the model can read it.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`

	// bad is for a request that was refused before it was looked at: HTTP says 400.
	bad bool
}

func (e *Error) Error() string { return e.Message }

func errorf(code int, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

func refuse(code int, format string, a ...any) *Error {
	e := errorf(code, format, a...)
	e.bad = true
	return e
}

func unsupported(version string) *Error {
	return &Error{Code: CodeVersion, Message: "Unsupported protocol version", bad: true,
		Data: map[string]any{"supported": Versions(), "requested": clip(version)}}
}

// message is any JSON-RPC message that comes in.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	// A client may answer a server that asked it something. This one never asks.
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

// response is a JSON-RPC response.
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

type notification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// maxValues bounds the values of a message. Each takes far more memory than the two
// bytes that it may have in the text, so the size of the text is not enough.
const maxValues = 20000

// values counts the values in JSON, without decoding it.
func values(data []byte) int {
	n, quoted := 1, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ',' || c == '[' || c == '{'):
			n++
		}
	}
	return n
}

// parse reads one message. The error is ready to be sent.
func parse(data []byte) (*message, *Error) {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '[' {
		return nil, refuse(CodeInvalidRequest, "batches are not supported; send one message at a time")
	}
	if values(data) > maxValues {
		return nil, refuse(CodeInvalidRequest, fmt.Sprintf("the message has more than %d values", maxValues))
	}
	var m message
	if err := json.Unmarshal(data, &m); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) || len(data) == 0 {
			return nil, refuse(CodeParse, "the message is not valid JSON")
		}
		return nil, refuse(CodeInvalidRequest, "the message is not a JSON-RPC request")
	}
	if string(m.ID) == "null" {
		m.ID = nil
	}
	if m.JSONRPC != "2.0" || m.Method == "" {
		return &m, refuse(CodeInvalidRequest, `a request has "jsonrpc":"2.0" and a method`)
	}
	if m.ID != nil && m.ID[0] != '"' && (m.ID[0] != '-' && (m.ID[0] < '0' || m.ID[0] > '9')) {
		m.ID = nil
		return &m, refuse(CodeInvalidRequest, "the id must be a text or a number")
	}
	return &m, nil
}

// Info identifies a client or a server.
type Info struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	WebsiteURL  string `json:"websiteUrl,omitempty"`
}

// Principal is who makes a request, as known from its bearer key.
type Principal struct {
	Name string
	// Allows reports whether it may use a tool. Nil means every tool.
	Allows func(tool string) bool
	// Admin may see the work of the others.
	Admin bool
}

func (p *Principal) name() string {
	if p == nil {
		return ""
	}
	return p.Name
}

func (p *Principal) allows(tool string) bool { return p == nil || p.Allows == nil || p.Allows(tool) }

// Request is one request, as the handlers see it.
type Request struct {
	Principal *Principal
	Client    Info
	// Tasks says that the client understands a task in the place of a result.
	Tasks bool
	// Version is the revision that the request uses.
	Version string

	progress func(done, total float64, text string)
}

// Progress tells the client how a call is going, if it asked. done must grow; total
// is 0 when it is not known.
func (r *Request) Progress(done, total float64, text string) {
	if r != nil && r.progress != nil {
		r.progress(done, total, text)
	}
}

// Annotations are hints for the client about what a tool does.
type Annotations struct {
	Title       string `json:"title,omitempty"`
	ReadOnly    bool   `json:"readOnlyHint"`
	Destructive bool   `json:"destructiveHint"`
	Idempotent  bool   `json:"idempotentHint"`
	OpenWorld   bool   `json:"openWorldHint"`
}

// Tool is something that a model can do.
type Tool struct {
	Name        string       `json:"name"`
	Title       string       `json:"title,omitempty"`
	Description string       `json:"description"`
	Input       *Schema      `json:"inputSchema"`
	Output      *Schema      `json:"outputSchema,omitempty"`
	Annotations *Annotations `json:"annotations,omitempty"`

	// Call does the work. args were checked against Input. An error is told to the
	// model as the result of the call.
	Call func(ctx context.Context, r *Request, args map[string]any) (*Result, error) `json:"-"`
}

// Content is a part of a result: text, or a link to a resource.
type Content struct {
	Type        string `json:"type"`
	Text        string `json:"text,omitempty"`
	URI         string `json:"uri,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	MIME        string `json:"mimeType,omitempty"`
}

// Text is a content of plain text.
func Text(s string) Content { return Content{Type: "text", Text: s} }

// Result is the outcome of a tool.
type Result struct {
	Content    []Content `json:"content"`
	Structured any       `json:"structuredContent,omitempty"`
	IsError    bool      `json:"isError,omitempty"`

	// Task replaces the result when the work goes on in the background. It must
	// already be known to the Tasks of the server, and the client must accept it.
	Task *Task `json:"-"`
}

// Failure is the result that tells the model what went wrong.
func Failure(err error) *Result {
	return &Result{Content: []Content{Text(err.Error())}, IsError: true}
}

// States of a task.
const (
	TaskWorking   = "working"
	TaskCompleted = "completed"
	TaskFailed    = "failed"
	TaskCancelled = "cancelled"
)

// Task is work that goes on in the background (extension io.modelcontextprotocol/tasks).
type Task struct {
	ID       string    `json:"taskId"`
	Status   string    `json:"status"`
	Message  string    `json:"statusMessage,omitempty"`
	Created  time.Time `json:"createdAt"`
	Updated  time.Time `json:"lastUpdatedAt"`
	TTL      *int64    `json:"ttlMs"` // null: kept without limit
	Interval int64     `json:"pollIntervalMs,omitempty"`
	Result   *Result   `json:"result,omitempty"`
	Error    *Error    `json:"error,omitempty"`
}

// Tasks keeps the tasks of the server.
type Tasks interface {
	// Task returns a task, or nil when there is none that the principal may see.
	Task(p *Principal, id string) *Task
	// Cancel asks for the end of a task. ok is false when there is none.
	Cancel(p *Principal, id string) (ok bool)
}

// Resource is something that a client can read.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MIME        string `json:"mimeType,omitempty"`
	Size        int    `json:"size,omitempty"`
}

// Template is a family of resources.
type Template struct {
	URI         string `json:"uriTemplate"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MIME        string `json:"mimeType,omitempty"`
}

// Resources is what a server offers to be read.
type Resources interface {
	List(p *Principal) []Resource
	Templates() []Template
	// Read returns the text of a resource. ok is false when there is none that the
	// principal may see. fresh is for how long the text does not change.
	Read(ctx context.Context, p *Principal, uri string) (text, mime string, fresh time.Duration, ok bool)
}

// Argument is a value that a prompt asks for.
type Argument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	// Values are suggestions for completion.
	Values []string `json:"-"`
}

// Prompt is a message ready to start a kind of work.
type Prompt struct {
	Name        string     `json:"name"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Arguments   []Argument `json:"arguments,omitempty"`

	Text func(args map[string]string) string `json:"-"`
}

// Skill is a set of instructions with its files (extension io.modelcontextprotocol/skills).
// The URI of a file is skill://<name>/<path>, and SKILL.md is always one of them.
type Skill struct {
	Name        string
	Description string
	Files       map[string]string // by path
}

// Server answers the messages of the clients. Its fields must not change after the
// first message.
type Server struct {
	Info         Info
	Instructions string
	Tools        []*Tool // in the order in which they are listed
	Resources    Resources
	Prompts      []*Prompt
	Skills       []Skill
	Tasks        Tasks
	// ListTTL is for how long a client may keep the lists.
	ListTTL time.Duration
	// Log receives what the operator should know. It may be nil.
	Log func(format string, a ...any)

	mu   sync.Mutex
	subs map[*subscription]struct{}
	done chan struct{}
}

// Close ends the subscriptions, telling the clients that it was on purpose.
func (s *Server) Close() {
	done := s.closing()
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-done:
	default:
		close(done)
	}
}

func (s *Server) closing() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = make(chan struct{})
	}
	return s.done
}

func (s *Server) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log(format, a...)
	}
}

// caller is what a transport knows about a request.
type caller struct {
	principal *Principal
	// notify sends a notification that belongs to the request.
	notify func(method string, params any)
	// client is what a legacy client said in initialize, on transports that keep it.
	client Info
}

// envelope is the part of params that every method shares.
type envelope struct {
	Meta map[string]json.RawMessage `json:"_meta"`
}

type capabilities struct {
	Extensions map[string]json.RawMessage `json:"extensions"`
}

// modern reports whether the message uses the revision with metadata in each request.
func (m *message) modern() (version string, ok bool) {
	var e envelope
	if json.Unmarshal(m.Params, &e) != nil {
		return "", false
	}
	raw, ok := e.Meta[metaVersion]
	if !ok {
		return "", false
	}
	_ = json.Unmarshal(raw, &version)
	return version, !isLegacy(version)
}

// handle answers one request. A nil result means that there is nothing to send, as
// when the client gave up.
func (s *Server) handle(ctx context.Context, c caller, m *message) (result any, err *Error) {
	defer func() {
		if p := recover(); p != nil {
			s.logf("panic in %s: %v\n%s", m.Method, p, debug.Stack())
			result, err = nil, errorf(CodeInternal, "internal error")
		}
	}()
	var e envelope
	if len(m.Params) > 0 {
		if json.Unmarshal(m.Params, &e) != nil {
			return nil, errorf(CodeInvalidParams, "params must be an object")
		}
	}
	version, modern := m.modern()
	r := &Request{Principal: c.principal, Client: c.client, Version: version}
	if raw, ok := e.Meta[metaClient]; ok {
		_ = json.Unmarshal(raw, &r.Client)
	}
	if modern {
		if version != Version {
			return nil, unsupported(version)
		}
		raw, ok := e.Meta[metaCapabilities]
		var caps capabilities
		if !ok || json.Unmarshal(raw, &caps) != nil || string(raw) == "null" {
			return nil, refuse(CodeInvalidParams, "_meta needs %s, an object", metaCapabilities)
		}
		_, r.Tasks = caps.Extensions[extTasks]
	}
	r.progress = progress(e.Meta["progressToken"], c.notify)

	switch m.Method {
	case "tools/list":
		return s.cacheable(modern, map[string]any{"tools": s.toolsOf(r.Principal)}, s.ListTTL, true), nil
	case "tools/call":
		return s.call(ctx, r, m.Params, modern)
	case "resources/list":
		list := []Resource{}
		if s.Resources != nil {
			list = append(list, s.Resources.List(r.Principal)...)
		}
		return s.cacheable(modern, map[string]any{"resources": list}, 0, true), nil
	case "resources/templates/list":
		list := []Template{}
		if s.Resources != nil {
			list = append(list, s.Resources.Templates()...)
		}
		return s.cacheable(modern, map[string]any{"resourceTemplates": list}, s.ListTTL, false), nil
	case "resources/read":
		return s.read(ctx, r, m.Params, modern)
	case "prompts/list":
		list := append([]*Prompt{}, s.Prompts...)
		return s.cacheable(modern, map[string]any{"prompts": list}, s.ListTTL, false), nil
	case "prompts/get":
		return s.prompt(m.Params, modern)
	case "completion/complete":
		return s.complete(m.Params, modern)
	case "skills/list":
		entries := []map[string]any{}
		for i := range s.Skills {
			entries = append(entries, s.Skills[i].entry())
		}
		return s.cacheable(modern, map[string]any{"skills": entries}, s.ListTTL, false), nil
	case "skills/get":
		var p struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(m.Params, &p)
		for i := range s.Skills {
			if s.Skills[i].uri("SKILL.md") == p.URI {
				return s.cacheable(modern, map[string]any{"skill": s.Skills[i].entry()}, s.ListTTL, false), nil
			}
		}
		return nil, errorf(CodeInvalidParams, "Unknown skill: %s", clip(p.URI))
	}
	if modern {
		switch m.Method {
		case "server/discover":
			return s.cacheable(true, map[string]any{"supportedVersions": Versions(), "capabilities": s.capabilities(true),
				"instructions": s.Instructions}, s.ListTTL, false), nil
		case "tasks/get", "tasks/cancel", "tasks/update":
			return s.task(r, m)
		}
	} else {
		switch m.Method {
		case "initialize":
			return s.initialize(m.Params)
		case "ping":
			return map[string]any{}, nil
		}
	}
	return nil, errorf(CodeNoMethod, "Method not found: %s", clip(m.Method))
}

// cacheable finishes a result that the client may keep. private is for what may
// differ between principals.
func (s *Server) cacheable(modern bool, result map[string]any, ttl time.Duration, private bool) map[string]any {
	if modern {
		scope := "public"
		if private {
			scope = "private"
		}
		result["ttlMs"], result["cacheScope"] = ttl.Milliseconds(), scope
	}
	return s.finish(modern, result)
}

// finish adds what every result of the current revision has.
func (s *Server) finish(modern bool, result map[string]any) map[string]any {
	if modern {
		if _, ok := result["resultType"]; !ok {
			result["resultType"] = "complete"
		}
		meta, _ := result["_meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
		}
		meta[metaServer] = s.Info
		result["_meta"] = meta
	}
	return result
}

func (s *Server) capabilities(modern bool) map[string]any {
	caps := map[string]any{"tools": map[string]any{}}
	if s.Resources != nil || len(s.Skills) > 0 {
		caps["resources"] = map[string]any{"subscribe": modern}
	}
	if len(s.Prompts) > 0 {
		caps["prompts"] = map[string]any{}
		caps["completions"] = map[string]any{}
	}
	ext := map[string]any{}
	if s.Tasks != nil && modern {
		ext[extTasks] = map[string]any{}
	}
	if len(s.Skills) > 0 {
		ext[extSkills] = map[string]any{}
	}
	if len(ext) > 0 {
		caps["extensions"] = ext
	}
	return caps
}

func (s *Server) initialize(params json.RawMessage) (any, *Error) {
	var p struct {
		Version string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := legacy[0]
	if isLegacy(p.Version) {
		version = p.Version
	}
	return map[string]any{"protocolVersion": version, "capabilities": s.capabilities(false),
		"serverInfo": s.Info, "instructions": s.Instructions}, nil
}

func (s *Server) toolsOf(p *Principal) []*Tool {
	list := []*Tool{}
	for _, t := range s.Tools {
		if p.allows(t.Name) {
			list = append(list, t)
		}
	}
	return list
}

func (s *Server) call(ctx context.Context, r *Request, params json.RawMessage, modern bool) (any, *Error) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(params, &p) != nil || p.Name == "" {
		return nil, errorf(CodeInvalidParams, "tools/call needs the name of a tool")
	}
	var tool *Tool
	for _, t := range s.Tools {
		if t.Name == p.Name && r.Principal.allows(t.Name) {
			tool = t
		}
	}
	if tool == nil {
		return nil, errorf(CodeInvalidParams, "Unknown tool: %s", clip(p.Name))
	}
	var res *Result
	args, err := tool.Input.Check(p.Arguments)
	if err == nil {
		res, err = tool.Call(ctx, r, args)
	}
	if err != nil {
		res = Failure(err)
	}
	if ctx.Err() != nil {
		return nil, nil // the client gave up, and must not get an answer
	}
	if res.Task != nil && r.Tasks && modern {
		return s.finish(true, taskMap(res.Task, "task", false)), nil
	}
	return s.finish(modern, res.asMap()), nil
}

func (r *Result) asMap() map[string]any {
	out := map[string]any{"content": r.Content, "isError": r.IsError}
	if r.Content == nil {
		out["content"] = []Content{}
	}
	if r.Structured != nil {
		out["structuredContent"] = r.Structured
	}
	return out
}

// taskMap is a task as the extension writes it. The result is only sent to who asks
// for the task, not when it is created.
func taskMap(t *Task, resultType string, full bool) map[string]any {
	out := map[string]any{"taskId": t.ID, "status": t.Status, "createdAt": t.Created.UTC().Format(time.RFC3339),
		"lastUpdatedAt": t.Updated.UTC().Format(time.RFC3339), "ttlMs": t.TTL}
	if resultType != "" {
		out["resultType"] = resultType
	}
	if t.Message != "" {
		out["statusMessage"] = t.Message
	}
	if t.Interval > 0 {
		out["pollIntervalMs"] = t.Interval
	}
	if full && t.Status == TaskCompleted && t.Result != nil {
		out["result"] = t.Result.asMap()
	}
	if full && t.Status == TaskFailed {
		e := t.Error
		if e == nil {
			e = errorf(CodeInternal, "the task failed")
		}
		out["error"] = e
	}
	return out
}

func needTasks() *Error {
	return &Error{Code: CodeCapability, Message: "Missing required client capability", bad: true,
		Data: map[string]any{"requiredCapabilities": map[string]any{"extensions": map[string]any{extTasks: map[string]any{}}}}}
}

func (s *Server) task(r *Request, m *message) (any, *Error) {
	if s.Tasks == nil {
		return nil, errorf(CodeNoMethod, "Method not found: %s", m.Method)
	}
	if !r.Tasks {
		return nil, needTasks()
	}
	var p struct {
		ID string `json:"taskId"`
	}
	_ = json.Unmarshal(m.Params, &p)
	t := s.Tasks.Task(r.Principal, p.ID)
	if t == nil {
		return nil, errorf(CodeInvalidParams, "Unknown task: %s", clip(p.ID))
	}
	switch m.Method {
	case "tasks/get":
		return s.finish(true, taskMap(t, "complete", true)), nil
	case "tasks/cancel":
		s.Tasks.Cancel(r.Principal, p.ID)
	}
	// No task here asks for input, so there is nothing that tasks/update could answer.
	return s.finish(true, map[string]any{}), nil
}

func (s *Server) read(ctx context.Context, r *Request, params json.RawMessage, modern bool) (any, *Error) {
	var p struct {
		URI string `json:"uri"`
	}
	_ = json.Unmarshal(params, &p)
	found := func(text, mime string, ttl time.Duration, private bool) (any, *Error) {
		contents := []map[string]any{{"uri": p.URI, "mimeType": mime, "text": text}}
		return s.cacheable(modern, map[string]any{"contents": contents}, ttl, private), nil
	}
	for i := range s.Skills {
		if text, ok := s.Skills[i].file(p.URI); ok {
			return found(text, "text/markdown", s.ListTTL, false)
		}
	}
	if s.Resources != nil {
		if text, mime, ttl, ok := s.Resources.Read(ctx, r.Principal, p.URI); ok {
			return found(text, mime, ttl, true)
		}
	}
	code := CodeInvalidParams
	if !modern {
		code = -32002 // what these revisions use
	}
	return nil, &Error{Code: code, Message: "Resource not found", Data: map[string]any{"uri": clip(p.URI)}}
}

func (s *Server) prompt(params json.RawMessage, modern bool) (any, *Error) {
	var p struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if json.Unmarshal(params, &p) != nil {
		return nil, errorf(CodeInvalidParams, "the arguments of a prompt are texts")
	}
	for _, t := range s.Prompts {
		if t.Name != p.Name {
			continue
		}
		for _, a := range t.Arguments {
			if a.Required && p.Arguments[a.Name] == "" {
				return nil, errorf(CodeInvalidParams, "the argument %q is required", a.Name)
			}
			if len(p.Arguments[a.Name]) > 4096 {
				return nil, errorf(CodeInvalidParams, "the argument %q is too long", a.Name)
			}
		}
		return s.finish(modern, map[string]any{"description": t.Description,
			"messages": []map[string]any{{"role": "user", "content": Text(t.Text(p.Arguments))}}}), nil
	}
	return nil, errorf(CodeInvalidParams, "Unknown prompt: %s", clip(p.Name))
}

func (s *Server) complete(params json.RawMessage, modern bool) (any, *Error) {
	var p struct {
		Ref struct {
			Name string `json:"name"`
		} `json:"ref"`
		Argument struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"argument"`
	}
	_ = json.Unmarshal(params, &p)
	values := []string{}
	for _, t := range s.Prompts {
		for _, a := range t.Arguments {
			if t.Name != p.Ref.Name || a.Name != p.Argument.Name {
				continue
			}
			for _, v := range a.Values {
				if len(v) >= len(p.Argument.Value) && equalFold(v[:len(p.Argument.Value)], p.Argument.Value) {
					values = append(values, v)
				}
			}
		}
	}
	return s.finish(modern, map[string]any{"completion": map[string]any{"values": values, "total": len(values), "hasMore": false}}), nil
}

// progress returns the function that reports progress with a token, or nil.
func progress(token json.RawMessage, notify func(string, any)) func(float64, float64, string) {
	if len(token) == 0 || string(token) == "null" || notify == nil {
		return nil
	}
	var mu sync.Mutex
	last, sent := -1.0, time.Time{}
	return func(done, total float64, text string) {
		mu.Lock()
		defer mu.Unlock()
		if done <= last || time.Since(sent) < 200*time.Millisecond && done != total {
			return // it must grow, and must not flood the client
		}
		last, sent = done, time.Now()
		p := map[string]any{"progressToken": token, "progress": done}
		if total > 0 {
			p["total"] = total
		}
		if text != "" {
			p["message"] = text
		}
		notify("notifications/progress", p)
	}
}
