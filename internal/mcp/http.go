package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Ways to answer a request over HTTP.
const (
	RespondAuto = "auto" // JSON, or a stream when the work takes long or reports progress
	RespondJSON = "json"
	RespondSSE  = "sse"
)

const (
	keepAlive    = 15 * time.Second
	writeTimeout = 30 * time.Second
	maxSessions  = 128 // of the older HTTP+SSE
)

// HTTP serves the Streamable HTTP transport, and the older HTTP+SSE if asked.
type HTTP struct {
	Server *Server
	// Path is the endpoint, such as /mcp.
	Path string
	// Respond is RespondAuto, RespondJSON or RespondSSE.
	Respond string
	// StreamAfter is how long RespondAuto waits before it opens a stream.
	StreamAfter time.Duration
	// OldSSE adds GET /sse and POST /messages, the transport of 2024-11-05.
	OldSSE bool
	// Authenticate returns who has the bearer key of a request, or nil when nobody
	// does. A nil function leaves the server open.
	Authenticate func(key string) *Principal
	// Admit reports whether who makes this request may make it now.
	Admit func(p *Principal, r *http.Request) bool
	// Hosts are the names accepted in the Host field, without the port. Empty accepts
	// any. They keep a page on the web from reaching a local server by DNS rebinding.
	Hosts []string
	// Origins are the pages that may use the server from a browser. One without a port
	// accepts every port. "*" accepts all.
	Origins []string
	// MaxBody bounds the size of a request.
	MaxBody int64

	mu       sync.Mutex
	sessions map[string]*session
	large    atomic.Int64 // bytes of the large requests that are being handled
}

// smallBody always has room; the larger ones share four times MaxBody.
const smallBody = 64 << 10

// body reads a request. The bytes of a large one count against the common limit until
// done is called.
func (h *HTTP) body(w http.ResponseWriter, r *http.Request) (data []byte, done func(), err error) {
	held := int64(0)
	done = func() { h.large.Add(-held) }
	in := http.MaxBytesReader(w, r.Body, h.MaxBody)
	data, err = io.ReadAll(io.LimitReader(in, smallBody))
	for err == nil && len(data)%smallBody == 0 && len(data) > 0 {
		held += smallBody
		if h.large.Add(smallBody) > 4*h.MaxBody {
			return nil, done, errBusy
		}
		n := len(data)
		data = slices.Grow(data, smallBody)[:n+smallBody]
		var got int
		if got, err = io.ReadFull(in, data[n:]); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return data[:n+got], done, nil
		}
	}
	return data, done, err
}

var errBusy = errors.New("too many large requests at the same time")

// session is a client of the older HTTP+SSE.
type session struct {
	conn
	ctx context.Context
}

// ServeHTTP answers every path of the transports.
func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	stream, messages := h.OldSSE && path == "/sse", h.OldSSE && path == "/messages"
	if path != strings.TrimSuffix(h.Path, "/") && !stream && !messages {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.hostOK(r.Host) {
		plain(w, http.StatusForbidden, "this name is not served here; add it to the allowed hosts")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if !h.originOK(origin) {
			plain(w, http.StatusForbidden, "this origin is not allowed")
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, Retry-After")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	principal, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	method := http.MethodPost
	if stream {
		method = http.MethodGet
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		plain(w, http.StatusMethodNotAllowed, "use "+method)
		return
	}
	if h.Admit != nil && !h.Admit(principal, r) {
		w.Header().Set("Retry-After", "1")
		plain(w, http.StatusTooManyRequests, "too many requests; slow down")
		return
	}
	if stream {
		h.openSession(w, r, principal)
		return
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		plain(w, http.StatusUnsupportedMediaType, "send application/json")
		return
	}
	body, done, err := h.body(w, r)
	defer done()
	if errors.Is(err, errBusy) {
		w.Header().Set("Retry-After", "5")
		plain(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			plain(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a request may have at most %d bytes", h.MaxBody))
			return
		}
		plain(w, http.StatusBadRequest, "the request did not arrive whole")
		return
	}
	if messages {
		h.toSession(w, r, principal, body)
		return
	}
	h.post(w, r, principal, body)
}

func plain(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\n")
}

func (h *HTTP) hostOK(host string) bool {
	if len(h.Hosts) == 0 {
		return true
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.Trim(host, "[]")
	for _, a := range h.Hosts {
		if strings.EqualFold(strings.Trim(a, "[]"), host) {
			return true
		}
	}
	return false
}

func (h *HTTP) originOK(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	for _, a := range h.Origins {
		if a == "*" || strings.EqualFold(a, origin) || u.Host != "" && strings.EqualFold(a, u.Scheme+"://"+strings.TrimSuffix(u.Host, ":"+u.Port())) {
			return true
		}
	}
	return false
}

func (h *HTTP) authenticate(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	if h.Authenticate == nil {
		return nil, true
	}
	scheme, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	key = strings.TrimSpace(key)
	if strings.EqualFold(scheme, "Bearer") && key != "" {
		if p := h.Authenticate(key); p != nil {
			return p, true
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp", error="invalid_token"`)
	} else {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
	}
	plain(w, http.StatusUnauthorized, "a valid bearer key is needed")
	return nil, false
}

// post answers one message on the endpoint.
func (h *HTTP) post(w http.ResponseWriter, r *http.Request, p *Principal, body []byte) {
	m, err := parse(body)
	if err != nil {
		if m != nil && m.Method == "" && (m.Result != nil || m.Error != nil) {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var id json.RawMessage
		if m != nil {
			id = m.ID
		}
		reply(w, id, nil, err, true)
		return
	}
	version, modern := m.modern()
	if err := checkHeaders(r.Header, m, version, modern); err != nil {
		reply(w, m.ID, nil, err, true)
		return
	}
	if m.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ctx := r.Context()
	if !modern {
		// Before 2026-07-28, losing the connection did not mean giving up.
		ctx = context.WithoutCancel(ctx)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	st := &stream{w: w}
	defer st.close()
	if m.Method == "subscriptions/listen" {
		stop := st.beat(cancel)
		defer stop()
		if err := h.Server.listen(ctx, caller{principal: p}, m, func(v any) error { return st.send(v) }); err != nil {
			reply(w, m.ID, nil, err, true)
		}
		return
	}
	by := caller{principal: p}
	if h.Respond != RespondJSON {
		by.notify = func(method string, params any) { _ = st.send(notification{"2.0", method, params}) }
	}
	type outcome struct {
		result any
		err    *Error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := h.Server.handle(ctx, by, m)
		done <- outcome{result, err}
	}()
	var wait <-chan time.Time
	switch {
	case m.Method != "tools/call": // the rest is quick
	case h.Respond == RespondSSE:
		_ = st.open()
	case h.Respond == RespondAuto:
		t := time.NewTimer(h.StreamAfter)
		defer t.Stop()
		wait = t.C
	}
	stop := func() {}
	if h.Respond == RespondSSE && m.Method == "tools/call" {
		stop = st.beat(cancel)
	}
	defer func() { stop() }()
	gone := r.Context().Done()
	for {
		select {
		case <-wait:
			wait = nil
			_ = st.open()
			stop = st.beat(cancel)
		case <-gone:
			if modern {
				return // cancel runs on the way out, and stops the work
			}
			gone = nil
			st.close()
		case o := <-done:
			if o.result == nil && o.err == nil {
				return
			}
			if st.finish(response{"2.0", m.ID, o.result, o.err}) {
				return
			}
			reply(w, m.ID, o.result, o.err, modern)
			return
		}
	}
}

// reply sends one response as JSON, with the status that goes with the error.
func reply(w http.ResponseWriter, id json.RawMessage, result any, err *Error, modern bool) {
	status := http.StatusOK
	switch {
	case err == nil:
	case err.bad:
		status = http.StatusBadRequest
	case modern && err.Code == CodeNoMethod:
		status = http.StatusNotFound
	}
	data := encode(response{"2.0", id, result, err})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		b.Reset()
		_ = enc.Encode(response{JSONRPC: "2.0", Error: errorf(CodeInternal, "the result could not be written")})
	}
	return bytes.TrimSpace(b.Bytes())
}

// checkHeaders compares the fields of the request with its body, since something on
// the way may have decided by the former.
func checkHeaders(head http.Header, m *message, version string, modern bool) *Error {
	given := head.Get("MCP-Protocol-Version")
	if !modern {
		switch {
		case version != "" && given != "" && given != version:
			return refuse(CodeHeader, "Header mismatch: MCP-Protocol-Version is %q and the body says %q", clip(given), clip(version))
		case given == Version && m.ID != nil:
			return refuse(CodeInvalidParams, "the revision %s needs _meta with %s and %s in each request", Version, metaVersion, metaCapabilities)
		case given != "" && !isLegacy(given) && given != Version:
			return unsupported(given)
		}
		return nil
	}
	if given != version {
		return refuse(CodeHeader, "Header mismatch: MCP-Protocol-Version is %q and the body says %q", clip(given), clip(version))
	}
	if version != Version {
		return unsupported(version)
	}
	if got := head.Get("Mcp-Method"); got != m.Method {
		return refuse(CodeHeader, "Header mismatch: Mcp-Method is %q and the body says %q", clip(got), clip(m.Method))
	}
	var p struct {
		Name   string `json:"name"`
		URI    string `json:"uri"`
		TaskID string `json:"taskId"`
	}
	_ = json.Unmarshal(m.Params, &p)
	var want string
	switch m.Method {
	case "tools/call", "prompts/get":
		want = p.Name
	case "resources/read", "skills/get":
		want = p.URI
	case "tasks/get", "tasks/update", "tasks/cancel":
		want = p.TaskID
	default:
		return nil
	}
	got, ok := decodeHeader(head.Get("Mcp-Name"))
	if m.Method == "skills/get" && head.Get("Mcp-Name") == "" {
		return nil // the extension does not ask for it
	}
	if !ok || got != want || head.Get("Mcp-Name") == "" {
		return refuse(CodeHeader, "Header mismatch: Mcp-Name is %q and the body says %q", clip(got), clip(want))
	}
	return nil
}

// decodeHeader undoes the encoding of a value that does not fit in a field.
func decodeHeader(v string) (string, bool) {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v, true
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	if !ok {
		return v, true
	}
	b, err := base64.StdEncoding.DecodeString(inner)
	return string(b), err == nil
}

// stream writes server-sent events. The head is only written with the first of them,
// so that a quick answer can still be plain JSON.
type stream struct {
	w      http.ResponseWriter
	mu     sync.Mutex
	opened bool
	closed bool
}

var errClosed = errors.New("the stream is closed")

func (s *stream) open() error { return s.put(nil) }

func (s *stream) send(v any) error {
	return s.put([]byte("event: message\ndata: " + string(encode(v)) + "\n\n"))
}

func (s *stream) put(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putLocked(data)
}

func (s *stream) putLocked(data []byte) error {
	if s.closed {
		return errClosed
	}
	rc := http.NewResponseController(s.w)
	_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
	if !s.opened {
		s.opened = true
		s.w.Header().Set("Content-Type", "text/event-stream")
		s.w.Header().Set("X-Accel-Buffering", "no")
		s.w.WriteHeader(http.StatusOK)
	}
	if _, err := s.w.Write(data); err != nil {
		s.closed = true
		return err
	}
	if err := rc.Flush(); err != nil {
		s.closed = true
		return err
	}
	return nil
}

// finish sends the last message. It reports false when no stream was opened, and then
// none will be.
func (s *stream) finish(v any) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opened && !s.closed {
		_ = s.putLocked([]byte("event: message\ndata: " + string(encode(v)) + "\n\n"))
	}
	s.closed = true
	return s.opened
}

func (s *stream) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// beat writes a comment now and then, so that nothing on the way closes a quiet
// stream. It calls lost when the client is gone. The function returned ends it.
func (s *stream) beat(lost func()) func() {
	end := make(chan struct{})
	go func() {
		t := time.NewTicker(keepAlive)
		defer t.Stop()
		for {
			select {
			case <-end:
				return
			case <-t.C:
				if s.put([]byte(": keep-alive\n\n")) != nil {
					lost()
					return
				}
			}
		}
	}()
	return sync.OnceFunc(func() { close(end) })
}

// openSession serves the stream of the older transport.
func (h *HTTP) openSession(w http.ResponseWriter, r *http.Request, p *Principal) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		plain(w, http.StatusInternalServerError, "no random numbers")
		return
	}
	id := hex.EncodeToString(raw)
	st := &stream{w: w}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	s := &session{ctx: ctx}
	s.server, s.principal, s.write = h.Server, p, st.send
	h.mu.Lock()
	if len(h.sessions) >= maxSessions {
		h.mu.Unlock()
		plain(w, http.StatusServiceUnavailable, "too many sessions open")
		return
	}
	if h.sessions == nil {
		h.sessions = map[string]*session{}
	}
	h.sessions[id] = s
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.sessions, id)
		h.mu.Unlock()
		cancel()
		st.close()
		s.wait()
	}()
	if st.put([]byte("event: endpoint\ndata: /messages?sessionId="+id+"\n\n")) != nil {
		return
	}
	defer st.beat(cancel)()
	select {
	case <-ctx.Done():
	case <-h.Server.closing():
	}
}

// toSession hands a message to the session it names, which must be of the same key.
func (h *HTTP) toSession(w http.ResponseWriter, r *http.Request, p *Principal, body []byte) {
	h.mu.Lock()
	s := h.sessions[r.URL.Query().Get("sessionId")]
	h.mu.Unlock()
	if s == nil || s.principal.name() != p.name() {
		plain(w, http.StatusNotFound, "there is no such session")
		return
	}
	s.receive(s.ctx, body)
	w.WriteHeader(http.StatusAccepted)
}
