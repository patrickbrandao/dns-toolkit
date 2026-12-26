package dnsmcp

import (
	"container/list"
	"context"
	"encoding/json"
	"sync"
	"time"

	"dnstoolkit/internal/valkey"
)

// Limits of the cache in memory.
const (
	cacheEntries = 2000
	cacheBytes   = 64 << 20
)

// cache keeps results for a short time: in Valkey, if there is one, and always in
// memory, which is what stays when Valkey fails.
type cache struct {
	remote *valkey.Client
	log    func(string, ...any)

	mu      sync.Mutex
	items   map[string]*list.Element
	order   list.List // the most recent in front
	bytes   int
	failing bool
	hits    int
	misses  int
}

type item struct {
	key  string
	data []byte
	ends time.Time
}

func newCache(address string, log func(string, ...any)) (*cache, error) {
	c := &cache{items: map[string]*list.Element{}, log: log}
	if address == "" {
		return c, nil
	}
	var err error
	if c.remote, err = valkey.New(address, 2*time.Second); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c.note(c.remote.Ping(ctx))
	return c, nil
}

// note says in the log when Valkey stops working, and when it works again.
func (c *cache) note(err error) {
	c.mu.Lock()
	changed := c.failing != (err != nil)
	c.failing = err != nil
	c.mu.Unlock()
	if changed && err != nil {
		c.log("the cache goes on in memory: %v", err)
	} else if changed {
		c.log("valkey works again")
	}
}

func (c *cache) get(ctx context.Context, key string) *outcome {
	data := c.local(key)
	if data == nil && c.remote != nil {
		var err error
		data, _, err = c.remote.Get(ctx, key)
		if ctx.Err() == nil {
			c.note(err)
		}
	}
	var o outcome
	ok := data != nil && json.Unmarshal(data, &o) == nil
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ok {
		c.misses++
		return nil
	}
	c.hits++
	return &o
}

func (c *cache) local(key string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.items[key]
	if e == nil {
		return nil
	}
	if i := e.Value.(*item); time.Now().Before(i.ends) {
		c.order.MoveToFront(e)
		return i.data
	}
	c.drop(e)
	return nil
}

func (c *cache) drop(e *list.Element) {
	i := e.Value.(*item)
	c.order.Remove(e)
	delete(c.items, i.key)
	c.bytes -= len(i.data)
}

func (c *cache) set(ctx context.Context, key string, o *outcome, ttl time.Duration) {
	data, err := json.Marshal(o)
	if err != nil || len(data) > cacheBytes/8 {
		return
	}
	c.mu.Lock()
	if e := c.items[key]; e != nil {
		c.drop(e)
	}
	c.items[key] = c.order.PushFront(&item{key, data, time.Now().Add(ttl)})
	c.bytes += len(data)
	for len(c.items) > cacheEntries || c.bytes > cacheBytes {
		c.drop(c.order.Back())
	}
	c.mu.Unlock()
	if c.remote != nil {
		c.note(c.remote.Set(ctx, key, data, ttl))
	}
}

// state describes the cache for server_status.
func (c *cache) state() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]any{"kind": "memory", "entries": len(c.items), "hits": c.hits, "misses": c.misses}
	if c.remote != nil {
		out["kind"], out["server"], out["working"] = "valkey", c.remote.Addr(), !c.failing
	}
	return out
}

func (c *cache) close() {
	if c.remote != nil {
		c.remote.Close()
	}
}
