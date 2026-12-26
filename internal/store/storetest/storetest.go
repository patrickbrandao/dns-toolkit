// Package storetest checks that an implementation of store.Store behaves as the
// others do.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"dnstoolkit/internal/store"
)

// Run tests an empty store.
func Run(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ids := func(f store.Filter) string {
		t.Helper()
		list, err := s.List(ctx, f)
		must(err)
		out := []string{}
		for _, e := range list {
			if e.Result != nil {
				t.Errorf("%s: a list has the result", e.ID)
			}
			out = append(out, e.ID)
		}
		return strings.Join(out, " ")
	}
	base := time.Date(2026, 1, 2, 3, 4, 5, 678000000, time.UTC)
	for i, e := range []store.Entry{
		{ID: "a", Owner: "x", Client: "192.0.2.1", Peer: "10.0.0.1", Tool: "query", Target: "Example.com", State: store.Completed, Result: json.RawMessage(`{"n":1}`)},
		{ID: "b", Owner: "x", Tool: "monitor", Target: "100%_net", State: store.Working, Job: true, Resume: true},
		{ID: "c", Owner: "", Tool: "query", Target: "example.org", State: store.Failed, Problem: true, Summary: "it's bad"},
	} {
		e.Args = json.RawMessage(`{"a":"b"}`)
		e.Created = base.Add(time.Duration(i) * time.Hour)
		e.Updated = e.Created
		must(s.Put(ctx, e))
	}
	got, err := s.Get(ctx, "a")
	must(err)
	if got == nil || string(got.Result) != `{"n":1}` || string(got.Args) != `{"a":"b"}` || !got.Created.Equal(base) || got.Owner != "x" || got.Client != "192.0.2.1" || got.Peer != "10.0.0.1" || got.Target != "Example.com" {
		t.Errorf("Get = %+v", got)
	}
	if got, err := s.Get(ctx, "nope"); got != nil || err != nil {
		t.Errorf("Get of nothing = %v, %v", got, err)
	}
	for _, c := range []struct {
		f    store.Filter
		want string
	}{
		{store.Filter{Anyone: true}, "c b a"},
		{store.Filter{Owner: "x"}, "b a"},
		{store.Filter{}, "c"},
		{store.Filter{Anyone: true, Tool: "query"}, "c a"},
		{store.Filter{Anyone: true, Target: "EXAMPLE"}, "c a"},
		{store.Filter{Anyone: true, Target: "%_"}, "b"},
		{store.Filter{Anyone: true, Target: "' OR 1=1 --"}, ""},
		{store.Filter{Anyone: true, State: store.Working}, "b"},
		{store.Filter{Anyone: true, Jobs: true}, "b"},
		{store.Filter{Anyone: true, Resume: true}, "b"},
		{store.Filter{Anyone: true, Limit: 2}, "c b"},
		{store.Filter{Anyone: true, Before: base.Add(2 * time.Hour)}, "b a"},
	} {
		if got := ids(c.f); got != c.want {
			t.Errorf("List(%+v) = %q, want %q", c.f, got, c.want)
		}
	}

	// Replacing keeps the place and the events.
	for i := 1; i <= 5; i++ {
		seq, err := s.AddEvent(ctx, "b", json.RawMessage(fmt.Sprintf(`{"i":%d}`, i)), 3)
		must(err)
		if seq != int64(i) {
			t.Errorf("event %d has the number %d", i, seq)
		}
	}
	b, err := s.Get(ctx, "b")
	must(err)
	b.State, b.Summary = store.Cancelled, "stopped"
	must(s.Put(ctx, *b))
	if got := ids(store.Filter{Anyone: true}); got != "c b a" {
		t.Errorf("after replacing: %q", got)
	}
	events, err := s.Events(ctx, "b", 0, 10)
	must(err)
	if len(events) != 3 || events[0].Seq != 3 || string(events[2].Data) != `{"i":5}` || time.Since(events[0].Time) > time.Minute {
		t.Errorf("events: %+v", events)
	}
	if events, err = s.Events(ctx, "b", 3, 1); err != nil || len(events) != 1 || events[0].Seq != 4 {
		t.Errorf("events after 3: %+v, %v", events, err)
	}
	if _, err := s.AddEvent(ctx, "nope", json.RawMessage(`{}`), 3); !errors.Is(err, store.ErrNone) {
		t.Errorf("event of nothing: %v", err)
	}

	// What goes on is never pruned.
	must(s.Put(ctx, store.Entry{ID: "w", State: store.Working, Created: base, Updated: base}))
	if n, err := s.Prune(ctx, base.Add(90*time.Minute), 100, 1<<20); n != 2 || err != nil {
		t.Errorf("Prune = %d, %v", n, err)
	}
	if got := ids(store.Filter{Anyone: true}); got != "w c" {
		t.Errorf("after pruning by age: %q", got)
	}
	if events, _ := s.Events(ctx, "b", 0, 10); len(events) != 0 {
		t.Error("the events of a pruned entry stayed")
	}
	for i := 0; i < 4; i++ {
		must(s.Put(ctx, store.Entry{ID: fmt.Sprint("n", i), State: store.Completed, Created: base, Updated: base.Add(24 * time.Hour)}))
	}
	if _, err := s.Prune(ctx, time.Time{}, 3, 1<<20); err != nil {
		t.Error(err)
	}
	if got := ids(store.Filter{Anyone: true}); got != "n3 n2 w" {
		t.Errorf("after pruning by number: %q", got)
	}
	must(s.Delete(ctx, "n3"))
	must(s.Delete(ctx, "n3"))
	if got := ids(store.Filter{Anyone: true}); got != "n2 w" {
		t.Errorf("after Delete: %q", got)
	}
	for i := 0; i < 5; i++ {
		must(s.Put(ctx, store.Entry{ID: fmt.Sprint("b", i), State: store.Completed, Created: base, Updated: base, Result: json.RawMessage(`"` + strings.Repeat("x", 998) + `"`)}))
	}
	if _, err := s.Prune(ctx, time.Time{}, 100, 2500); err != nil {
		t.Error(err)
	}
	if got := ids(store.Filter{Anyone: true}); got != "b4 b3 w" {
		t.Errorf("after pruning by size: %q", got)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if err := s.Put(ctx, store.Entry{ID: fmt.Sprint(i, "-", j), State: store.Completed, Created: base, Updated: base}); err != nil {
					t.Error(err)
				}
				if _, err := s.AddEvent(ctx, "w", json.RawMessage(`{}`), 5); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if events, _ := s.Events(ctx, "w", 0, 100); len(events) != 5 || events[4].Seq != 80 {
		t.Errorf("events after a race: %+v", events)
	}
}
