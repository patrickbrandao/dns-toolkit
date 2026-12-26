package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// maxRunning bounds the requests that one connection may have under way.
const maxRunning = 32

// conn is a channel on which many requests share one stream: stdio, and the older
// HTTP+SSE.
type conn struct {
	server    *Server
	principal *Principal
	write     func(any) error

	mu      sync.Mutex
	client  Info
	running map[string]context.CancelFunc
	closed  bool
	wg      sync.WaitGroup
	out     sync.Mutex
}

func (c *conn) send(v any) error {
	c.out.Lock()
	defer c.out.Unlock()
	return c.write(v)
}

// receive takes one message. The answers are sent as they get ready.
func (c *conn) receive(ctx context.Context, data []byte) {
	m, err := parse(data)
	if err != nil {
		if m != nil && m.Method == "" && (m.Result != nil || m.Error != nil) {
			return // an answer, to a question that was not asked
		}
		r := response{JSONRPC: "2.0", Error: err}
		if m != nil {
			r.ID = m.ID
		}
		_ = c.send(r)
		return
	}
	if m.ID == nil {
		if m.Method == "notifications/cancelled" {
			var p struct {
				ID json.RawMessage `json:"requestId"`
			}
			_ = json.Unmarshal(m.Params, &p)
			c.mu.Lock()
			cancel := c.running[string(p.ID)]
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		}
		return
	}
	if m.Method == "initialize" {
		var p struct {
			Client Info `json:"clientInfo"`
		}
		_ = json.Unmarshal(m.Params, &p)
		c.mu.Lock()
		c.client = p.Client
		c.mu.Unlock()
	}
	ctx, cancel := context.WithCancel(ctx)
	id := string(m.ID)
	c.mu.Lock()
	_, repeated := c.running[id]
	full := len(c.running) >= maxRunning
	if c.closed {
		c.mu.Unlock()
		cancel()
		return
	}
	if !repeated && !full {
		c.wg.Add(1)
		if c.running == nil {
			c.running = map[string]context.CancelFunc{}
		}
		c.running[id] = cancel
	}
	client := c.client
	c.mu.Unlock()
	if repeated || full {
		cancel()
		why := refuse(CodeInvalidRequest, "a request with this id is under way")
		if full {
			why = errorf(CodeInternal, "there are %d requests under way; wait for one to end", maxRunning)
		}
		_ = c.send(response{JSONRPC: "2.0", ID: m.ID, Error: why})
		return
	}
	go func() {
		defer c.wg.Done()
		// The id is free before the answer leaves: the client may use it again as soon as it
		// reads the answer. Only once, not to free the id of the request that comes next.
		release := sync.OnceFunc(func() {
			cancel()
			c.mu.Lock()
			delete(c.running, id)
			c.mu.Unlock()
		})
		defer release()
		by := caller{principal: c.principal, client: client, notify: func(method string, params any) {
			if ctx.Err() == nil {
				_ = c.send(notification{"2.0", method, params})
			}
		}}
		if m.Method == "subscriptions/listen" {
			if err := c.server.listen(ctx, by, m, c.send); err != nil {
				release()
				_ = c.send(response{JSONRPC: "2.0", ID: m.ID, Error: err})
			}
			return
		}
		result, err := c.server.handle(ctx, by, m)
		if ctx.Err() != nil || result == nil && err == nil {
			return
		}
		release()
		_ = c.send(response{"2.0", m.ID, result, err})
	}()
}

// wait takes no more requests, and returns when those under way end.
func (c *conn) wait() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.wg.Wait()
}

// Stdio serves one client on a pair of streams, with one message on each line, until
// in ends or ctx does.
func (s *Server) Stdio(ctx context.Context, p *Principal, in io.Reader, out io.Writer, maxBody int) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	enc := json.NewEncoder(out) // it ends each message with a newline and writes none inside
	enc.SetEscapeHTML(false)
	c := &conn{server: s, principal: p, write: func(v any) error { return enc.Encode(v) }}
	lines, failed := make(chan []byte), make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(in)
		sc.Buffer(nil, maxBody)
		for sc.Scan() {
			if len(sc.Bytes()) == 0 {
				continue
			}
			select {
			case lines <- append([]byte(nil), sc.Bytes()...):
			case <-ctx.Done():
				return
			}
		}
		failed <- sc.Err()
	}()
	for {
		select {
		case <-ctx.Done():
			s.Close()
			c.wait()
			return nil
		case line := <-lines:
			c.receive(ctx, line)
		case err := <-failed:
			cancel() // the client is gone, and nothing it asked is of use to anyone
			c.wait()
			if errors.Is(err, bufio.ErrTooLong) {
				return errors.New("a message is larger than the limit")
			}
			return err
		}
	}
}
