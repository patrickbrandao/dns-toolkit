package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"dnstoolkit/internal/store"
	"dnstoolkit/internal/store/storetest"
)

func TestMemory(t *testing.T) { storetest.Run(t, store.NewMemory(1000, 1<<20)) }

func TestMemoryIsBounded(t *testing.T) {
	ctx := context.Background()
	m := store.NewMemory(10, 1000)
	for i := 0; i < 50; i++ {
		_ = m.Put(ctx, store.Entry{ID: fmt.Sprint(i), State: store.Completed, Result: make(json.RawMessage, 300)})
	}
	list, _ := m.List(ctx, store.Filter{Anyone: true})
	if len(list) != 3 || list[0].ID != "49" {
		t.Errorf("%d entries stay, the newest is %s", len(list), list[0].ID)
	}
	// One that is larger than everything stays, since it is the newest.
	_ = m.Put(ctx, store.Entry{ID: "big", State: store.Completed, Result: make(json.RawMessage, 5000)})
	if list, _ = m.List(ctx, store.Filter{Anyone: true}); len(list) != 1 || list[0].ID != "big" {
		t.Errorf("after a big one: %+v", list)
	}
}
