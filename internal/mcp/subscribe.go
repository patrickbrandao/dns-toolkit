package mcp

import (
	"context"
	"encoding/json"
	"slices"
)

// Limits of the subscriptions: what one may ask for, and how many may be open for a
// principal and in all.
const (
	maxFilter    = 100
	maxOwnSubs   = 32
	maxTotalSubs = 512
)

// subscription is an open subscriptions/listen request.
type subscription struct {
	id        json.RawMessage
	principal *Principal
	uris      []string
	tasks     []string
	events    chan notification
}

// ResourceChanged tells the subscribers that a resource has other text now.
func (s *Server) ResourceChanged(uri string) {
	s.publish(func(sub *subscription) *notification {
		if !slices.Contains(sub.uris, uri) {
			return nil
		}
		return &notification{Method: "notifications/resources/updated", Params: map[string]any{"uri": uri}}
	})
}

// TaskChanged tells the subscribers the state of a task.
func (s *Server) TaskChanged(id string) {
	s.publish(func(sub *subscription) *notification {
		if s.Tasks == nil || !slices.Contains(sub.tasks, id) {
			return nil
		}
		t := s.Tasks.Task(sub.principal, id)
		if t == nil {
			return nil
		}
		return &notification{Method: "notifications/tasks", Params: taskMap(t, "", true)}
	})
}

func (s *Server) publish(make func(*subscription) *notification) {
	s.mu.Lock()
	subs := []*subscription{}
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()
	for _, sub := range subs {
		n := make(sub)
		if n == nil {
			continue
		}
		n.Params.(map[string]any)["_meta"] = map[string]any{metaSubscription: sub.id}
		select {
		case sub.events <- *n:
		default: // a client that does not read loses events; it can still ask
		}
	}
}

// listen serves a subscriptions/listen request until ctx ends. send writes one
// message, and its error ends the subscription.
func (s *Server) listen(ctx context.Context, c caller, m *message, send func(any) error) *Error {
	var p struct {
		Meta          map[string]json.RawMessage `json:"_meta"`
		Notifications struct {
			URIs  []string `json:"resourceSubscriptions"`
			Tasks []string `json:"taskIds"`
		} `json:"notifications"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		return errorf(CodeInvalidParams, "subscriptions/listen needs an object with the notifications")
	}
	f := p.Notifications
	if len(f.URIs)+len(f.Tasks) > maxFilter {
		return errorf(CodeInvalidParams, "a subscription may have at most %d resources and tasks", maxFilter)
	}
	version, modern := m.modern()
	if !modern || version != Version {
		return unsupported(version)
	}
	var caps capabilities
	if raw, ok := p.Meta[metaCapabilities]; !ok || json.Unmarshal(raw, &caps) != nil {
		return refuse(CodeInvalidParams, "_meta needs %s, an object", metaCapabilities)
	}
	if _, ok := caps.Extensions[extTasks]; len(f.Tasks) > 0 && !ok {
		return needTasks()
	}
	sub := &subscription{id: m.ID, principal: c.principal, events: make(chan notification, 64)}
	accepted := map[string]any{}
	for _, uri := range f.URIs {
		if s.Resources == nil {
			break
		}
		if _, _, _, ok := s.Resources.Read(ctx, c.principal, uri); ok {
			sub.uris = append(sub.uris, uri)
		}
	}
	for _, id := range f.Tasks {
		if s.Tasks != nil && s.Tasks.Task(c.principal, id) != nil {
			sub.tasks = append(sub.tasks, id)
		}
	}
	if len(sub.uris) > 0 {
		accepted["resourceSubscriptions"] = sub.uris
	}
	if len(sub.tasks) > 0 {
		accepted["taskIds"] = sub.tasks
	}
	if !s.room(c.principal) {
		return errorf(CodeInternal, "there are too many subscriptions open; close one")
	}
	meta := map[string]any{metaSubscription: m.ID}
	// The acknowledgement comes first, so nothing is published before it is sent.
	if send(notification{"2.0", "notifications/subscriptions/acknowledged", map[string]any{"_meta": meta, "notifications": accepted}}) != nil {
		return nil
	}
	s.mu.Lock()
	if s.subs == nil {
		s.subs = map[*subscription]struct{}{}
	}
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, sub)
		s.mu.Unlock()
	}()
	done := s.closing()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-done:
			if send(notification{"2.0", "notifications/cancelled", map[string]any{"_meta": meta, "requestId": m.ID, "reason": "the server is shutting down"}}) == nil {
				_ = send(response{JSONRPC: "2.0", ID: m.ID, Result: s.finish(true, map[string]any{"_meta": map[string]any{metaSubscription: m.ID}})})
			}
			return nil
		case n := <-sub.events:
			n.JSONRPC = "2.0"
			if send(n) != nil {
				return nil
			}
		}
	}
}

func (s *Server) room(p *Principal) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	own := 0
	for sub := range s.subs {
		if sub.principal.name() == p.name() {
			own++
		}
	}
	return own < maxOwnSubs && len(s.subs) < maxTotalSubs
}
