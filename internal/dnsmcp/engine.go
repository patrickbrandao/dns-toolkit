package dnsmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/realip"
	"dnstoolkit/internal/store"
	"dnstoolkit/internal/version"
)

// tool is one of the tools, with what the engine needs to run it.
type tool struct {
	name, title, desc string
	group             string
	in                map[string]*mcp.Schema
	required          []string

	target  string        // the argument that says what the call is about
	ttl     time.Duration // for how long the result may be used again; 0 is never
	max     time.Duration // the longest that it may take
	long    bool          // it may take more than a client waits
	forever bool          // it only ends when it is cancelled
	light   bool          // it only looks at what the server has: no slot, no history
	writes  bool          // it changes something outside
	local   bool          // it does not reach the network

	run func(c *call) (map[string]any, error)
}

// call is a tool at work.
type call struct {
	ctx  context.Context
	s    *Server
	tool *tool
	args map[string]any
	who  *mcp.Principal
	job  *job // nil for a light tool
	dir  string
}

// job is a call under way. Every call that is not light is one, but only those that
// take long go on without who asked.
type job struct {
	id      string
	owner   string
	from    realip.Client
	tool    *tool
	args    map[string]any
	created time.Time
	cancel  context.CancelFunc
	done    chan struct{}

	saving sync.Mutex // held while the store gets the job, so that the last state wins

	mu        sync.Mutex
	kept      bool // it is in the store, as background work
	cancelled bool
	progress  string
	updated   time.Time
	events    int64
	outcome   *outcome
}

// outcome is a complete result, as the store and the cache keep it.
type outcome struct {
	ID      string         `json:"id"`
	Tool    string         `json:"tool"`
	Created time.Time      `json:"created"`
	TookMS  int64          `json:"took_ms"`
	Failure string         `json:"failure,omitempty"`
	Data    map[string]any `json:"data,omitempty"`

	cached bool
	state  string
}

// clientKey finds in the context of a request who made it.
type clientKey struct{}

// Server runs the tools.
type Server struct {
	cfg   Config
	store store.Store
	cache *cache
	mcp   *mcp.Server
	tools []*tool
	log   func(format string, a ...any)

	ctx   context.Context // of the jobs
	stop  context.CancelFunc
	wg    sync.WaitGroup
	slots chan struct{}
	begun time.Time

	mu   sync.Mutex
	jobs map[string]*job
	rate map[string]*bucket

	// What was written to the history since it was last cleaned.
	written, writes atomic.Int64
	clean           chan struct{}
}

// New prepares a server. st may be nil, for one in memory.
func New(cfg Config, st store.Store, log func(string, ...any)) (*Server, error) {
	if st == nil {
		st = store.NewMemory(cfg.History.Max, 128<<20)
	}
	ca, err := newCache(cfg.Valkey, log)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, store: st, cache: ca, log: log, slots: make(chan struct{}, cfg.Limits.Calls),
		jobs: map[string]*job{}, rate: map[string]*bucket{}, begun: time.Now(), clean: make(chan struct{}, 1)}
	s.ctx, s.stop = context.WithCancel(context.Background())
	for _, t := range catalog() {
		if s.enabled(t) {
			s.tools = append(s.tools, t)
		}
	}
	s.mcp = &mcp.Server{
		Info: mcp.Info{Name: "dns-mcp", Title: "DNS Toolkit", Version: version.Version,
			Description: "DNS engineering tools: delegation, DNSSEC, compliance, propagation, mail, captures and more",
			WebsiteURL:  "https://github.com/patrickbrandao/dns-toolkit"},
		Instructions: s.instructions(), Resources: resources{s}, Prompts: prompts(), Skills: skills(), Tasks: tasks{s},
		ListTTL: time.Hour, Log: log,
	}
	for _, t := range s.tools {
		s.mcp.Tools = append(s.mcp.Tools, s.describe(t))
	}
	s.recover()
	s.wg.Add(1)
	go s.prune()
	return s, nil
}

// Close stops the work and waits for it.
func (s *Server) Close() {
	s.mcp.Close()
	s.stop()
	s.wg.Wait()
	s.cache.close()
	if err := s.store.Close(); err != nil {
		s.log("closing the database: %v", err)
	}
}

// enabled reports whether the operator lets a tool run.
func (s *Server) enabled(t *tool) bool {
	has := func(list []string) bool { return slices.Contains(list, t.group) || slices.Contains(list, t.name) }
	if has(s.cfg.Tools.Disable) {
		return false
	}
	if t.name == "dns_atlas" && s.cfg.AtlasKey == "" && os.Getenv(atlasVar) == "" {
		return false
	}
	return !offByDefault[t.group] || has(s.cfg.Tools.Enable)
}

// describe turns a tool into what the protocol lists.
func (s *Server) describe(t *tool) *mcp.Tool {
	in := map[string]*mcp.Schema{}
	for k, v := range t.in {
		in[k] = v
	}
	if !t.light {
		in["detail"] = mcp.Enum("summary: problems and totals; full: everything found", "summary", "full").Def("summary")
		if t.ttl > 0 {
			in["fresh"] = mcp.Bool("ignore the cached result and measure again")
		}
		if t.long {
			in["background"] = mcp.Bool("return a job_id at once instead of waiting; read it with dns_job_get")
		}
	}
	return &mcp.Tool{Name: t.name, Title: t.title, Description: t.desc, Input: mcp.Object(in, t.required...),
		Annotations: &mcp.Annotations{Title: t.title, ReadOnly: !t.writes, Destructive: t.writes, Idempotent: !t.writes && !t.long, OpenWorld: !t.local},
		Call: func(ctx context.Context, r *mcp.Request, args map[string]any) (*mcp.Result, error) {
			return s.call(ctx, r, t, args)
		}}
}

func ownerOf(p *mcp.Principal) string {
	if p == nil {
		return ""
	}
	return p.Name
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err) // without random numbers nothing here is safe
	}
	return hex.EncodeToString(b)
}

func flag(args map[string]any, name string) bool {
	v, _ := args[name].(bool)
	delete(args, name)
	return v
}

// call runs a tool for a client.
func (s *Server) call(ctx context.Context, r *mcp.Request, t *tool, args map[string]any) (*mcp.Result, error) {
	if t.light {
		data, err := t.run(&call{ctx: ctx, s: s, tool: t, args: args, who: r.Principal})
		if err != nil {
			return nil, err
		}
		return s.pack(data), nil
	}
	fresh, background := flag(args, "fresh"), flag(args, "background")
	detail, _ := args["detail"].(string)
	delete(args, "detail")
	key := ""
	if t.ttl > 0 {
		// The owner is in the key: that another one asked about a name is not told.
		raw, _ := json.Marshal([]any{version.Version, ownerOf(r.Principal), t.name, args})
		sum := sha256.Sum256(raw)
		key = "dns-mcp:" + hex.EncodeToString(sum[:])
		if o := s.cache.get(ctx, key); o != nil && !fresh {
			o.cached = true
			return s.render(o, detail), nil
		}
	}
	from, _ := ctx.Value(clientKey{}).(realip.Client)
	j, err := s.start(r.Principal, from, t, args, newID(), key)
	if err != nil {
		return nil, err
	}
	wait := time.Duration(s.cfg.Limits.Wait)
	switch {
	case background, t.forever:
		wait = 0
	case r.Tasks:
		wait = min(wait, 10*time.Second)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-j.done:
			return s.render(j.outcome, detail), nil
		case <-ctx.Done():
			j.mu.Lock() // who asked is gone, and was not told about a job
			j.cancelled = true
			j.mu.Unlock()
			j.cancel()
			return nil, ctx.Err()
		case <-tick.C:
			j.mu.Lock()
			text := j.progress
			j.mu.Unlock()
			if text == "" {
				text = t.name + " is running"
			}
			r.Progress(time.Since(j.created).Seconds(), 0, text)
		case <-timer.C:
			if err := s.keep(j); err != nil {
				j.mu.Lock()
				j.cancelled = true
				j.mu.Unlock()
				j.cancel()
				return nil, err
			}
			res := s.pack(s.jobInfo(j))
			if r.Tasks {
				res.Task = tasks{s}.Task(r.Principal, j.id)
			}
			return res, nil
		}
	}
}

// start puts a tool to work.
func (s *Server) start(who *mcp.Principal, from realip.Client, t *tool, args map[string]any, id, key string) (*job, error) {
	limit := t.max
	if limit == 0 {
		limit = 2 * time.Minute
	}
	ctx, cancel := context.WithCancel(s.ctx)
	if !t.forever {
		ctx, cancel = context.WithTimeout(s.ctx, limit)
	}
	j := &job{id: id, owner: ownerOf(who), from: from, tool: t, args: args, created: time.Now(), updated: time.Now(), cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	mine := 0
	for _, o := range s.jobs {
		if o.owner == j.owner {
			mine++
		}
	}
	// Those waiting for a slot count too, so that one key cannot fill the memory.
	if s.ctx.Err() != nil || mine >= s.cfg.Limits.Jobs+s.cfg.Limits.Calls {
		s.mu.Unlock()
		cancel()
		return nil, errors.New("there are too many calls under way; wait for one to end, or cancel a job with dns_job_cancel")
	}
	s.jobs[id] = j
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer cancel()
		if !t.forever {
			select {
			case s.slots <- struct{}{}:
				defer func() { <-s.slots }()
			case <-ctx.Done():
			}
		}
		data, err := s.work(ctx, j, who)
		s.finish(ctx, j, key, data, err)
	}()
	return j, nil
}

func (s *Server) work(ctx context.Context, j *job, who *mcp.Principal) (data map[string]any, err error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	c := &call{ctx: ctx, s: s, tool: j.tool, args: j.args, who: who, job: j}
	defer func() {
		if p := recover(); p != nil {
			s.log("panic in %s: %v\n%s", j.tool.name, p, debug.Stack())
			data, err = nil, errors.New("internal error in the tool; the operator can see it in the log")
		}
		if c.dir != "" {
			if e := os.RemoveAll(c.dir); e != nil {
				s.log("%v", e)
			}
		}
	}()
	return j.tool.run(c)
}

// finish keeps the result of a job.
func (s *Server) finish(ctx context.Context, j *job, key string, data map[string]any, err error) {
	o := &outcome{ID: j.id, Tool: j.tool.name, Created: j.created.UTC(), TookMS: time.Since(j.created).Milliseconds(), Data: data, state: store.Completed}
	j.mu.Lock()
	cancelled := j.cancelled
	j.mu.Unlock()
	switch {
	case cancelled:
		o.state = store.Cancelled
		if data == nil {
			o.Failure = "it was cancelled"
		}
	case s.ctx.Err() != nil:
		o.state = store.Interrupted
		o.Failure = "the server stopped before the work ended"
	case err == nil:
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		o.state = store.Failed
		o.Failure = fmt.Sprintf("it took more than %s, the limit of this tool; ask for less at a time", time.Since(j.created).Round(time.Second))
	default:
		o.state = store.Failed
		o.Failure = err.Error()
	}
	// Even when the server is stopping: this is what the next one starts from.
	save, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	if key != "" && o.state == store.Completed {
		s.cache.set(save, key, o, j.tool.ttl)
	}
	j.saving.Lock()
	s.put(save, j, o)
	j.mu.Lock()
	j.outcome = o
	kept := j.kept
	j.mu.Unlock()
	j.saving.Unlock()
	close(j.done)
	s.mu.Lock()
	delete(s.jobs, j.id)
	s.mu.Unlock()
	if kept {
		s.changed(j.id)
	}
}

// put writes a job to the store: as working without an outcome, or with its result.
func (s *Server) put(ctx context.Context, j *job, o *outcome) {
	j.mu.Lock()
	kept := j.kept
	j.mu.Unlock()
	state, resume := store.Working, j.tool.forever
	if o != nil {
		state, resume = o.state, o.state == store.Interrupted && kept && j.tool.forever
	}
	e := s.entry(j, state, resume)
	if o != nil {
		e.Problem, e.Summary = verdict(o)
		e.Result, _ = json.Marshal(o)
	}
	if err := s.store.Put(ctx, e); err != nil {
		s.log("keeping %s: %v", j.tool.name, err)
	}
	// Many calls, or a few with large results, do not wait for the hour.
	if h := s.cfg.History; s.written.Add(int64(len(e.Result)+len(e.Args))) > h.Bytes/16 || s.writes.Add(1) > int64(min(200, 1+h.Max/10)) {
		select {
		case s.clean <- struct{}{}:
		default:
		}
	}
}

func (s *Server) changed(id string) {
	s.mcp.TaskChanged(id)
	s.mcp.ResourceChanged(resultURI + id)
}

func (s *Server) entry(j *job, state string, resume bool) store.Entry {
	raw, _ := json.Marshal(short(j.args, resume || j.tool.forever))
	target, _ := j.args[j.tool.target].(string)
	if list, ok := j.args[j.tool.target].([]any); ok {
		words := []string{}
		for _, v := range list {
			words = append(words, fmt.Sprint(v))
		}
		target = strings.Join(words, " ")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return store.Entry{ID: j.id, Owner: j.owner, Client: j.from.IP, Peer: j.from.Peer, Tool: j.tool.name, Target: clip(target, 300), Args: raw, State: state,
		Job: j.kept, Resume: resume, Created: j.created, Updated: time.Now()}
}

// short copies arguments without the long texts, such as a zone, which the history
// does not need.
func short(args map[string]any, whole bool) map[string]any {
	out := map[string]any{}
	for k, v := range args {
		if t, ok := v.(string); ok && !whole && len(t) > 2000 {
			v = clip(t, 200) + fmt.Sprintf(" (%d bytes)", len(t))
		}
		out[k] = v
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// keep turns a call into background work, which goes on without who asked.
func (s *Server) keep(j *job) error {
	s.mu.Lock()
	n := 0
	for _, o := range s.jobs {
		o.mu.Lock()
		if o.kept && o.owner == j.owner {
			n++
		}
		o.mu.Unlock()
	}
	if n >= s.cfg.Limits.Jobs {
		s.mu.Unlock()
		return fmt.Errorf("you have %d jobs in the background, the limit; cancel one with dns_job_cancel or wait", n)
	}
	j.mu.Lock()
	j.kept = true
	j.mu.Unlock()
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	j.saving.Lock()
	defer j.saving.Unlock()
	j.mu.Lock()
	o := j.outcome // it may have ended just now
	j.mu.Unlock()
	s.put(ctx, j, o)
	return nil
}

// event keeps a piece of the result of a job that goes on for long.
func (c *call) event(data json.RawMessage) {
	seq, err := c.s.store.AddEvent(c.ctx, c.job.id, data, maxEvents)
	if err != nil {
		if c.ctx.Err() == nil {
			c.s.log("keeping an event: %v", err)
		}
		return
	}
	c.job.mu.Lock()
	c.job.events, c.job.updated = seq, time.Now()
	c.job.mu.Unlock()
	c.s.changed(c.job.id)
}

const maxEvents = 5000

// say tells how the work is going.
func (c *call) say(format string, a ...any) {
	if c.job != nil {
		c.job.mu.Lock()
		c.job.progress = fmt.Sprintf(format, a...)
		c.job.mu.Unlock()
	}
}

// find returns a job under way that the principal may see.
func (s *Server) find(p *mcp.Principal, id string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.jobs[id]; j != nil && maySee(p, j.owner) {
		return j
	}
	return nil
}

func maySee(p *mcp.Principal, owner string) bool { return ownerOf(p) == owner || p != nil && p.Admin }

// saved returns an entry of the store that the principal may see.
func (s *Server) saved(ctx context.Context, p *mcp.Principal, id string) (*store.Entry, error) {
	e, err := s.store.Get(ctx, id)
	if err != nil {
		s.log("reading the database: %v", err)
		return nil, errors.New("the database failed; the operator can see why in the log")
	}
	if e == nil || !maySee(p, e.Owner) {
		return nil, fmt.Errorf("there is no job or result %q; dns_history_list shows those kept", clip(id, 40))
	}
	return e, nil
}

func (s *Server) cancelJob(p *mcp.Principal, id string) bool {
	j := s.find(p, id)
	if j == nil {
		return false
	}
	j.mu.Lock()
	j.cancelled = true
	j.mu.Unlock()
	j.cancel()
	return true
}

// recover deals with what was going on when the server ended: what watches starts
// again, and the rest is marked, since its client may still ask about it.
func (s *Server) recover() {
	ctx := context.Background()
	list, err := s.store.List(ctx, store.Filter{Anyone: true, Resume: true})
	if err == nil {
		var more []store.Entry
		more, err = s.store.List(ctx, store.Filter{Anyone: true, State: store.Working})
		for _, e := range more {
			if !e.Resume {
				list = append(list, e)
			}
		}
	}
	if err != nil {
		s.log("reading the jobs: %v", err)
		return
	}
	for _, e := range list {
		who, ok := s.principal(e.Owner)
		var t *tool
		for _, o := range s.tools {
			if o.name == e.Tool {
				t = o
			}
		}
		var args map[string]any
		if e.Resume && ok && t != nil && (who == nil || who.Allows == nil || who.Allows(t.name)) && json.Unmarshal(e.Args, &args) == nil {
			if args, err = s.describe(t).Input.Check(e.Args); err == nil {
				delete(args, "detail")
				if j, err := s.start(who, realip.Client{IP: e.Client, Peer: e.Peer}, t, args, e.ID, ""); err == nil {
					_ = s.keep(j)
					s.log("job %s (%s) starts again", e.ID, e.Tool)
					continue
				}
			}
		}
		e.State, e.Resume, e.Updated = store.Interrupted, false, time.Now()
		e.Summary = "the server stopped before the work ended"
		if err := s.store.Put(ctx, e); err != nil {
			s.log("%v", err)
		}
	}
}

// prune forgets old results now and then.
func (s *Server) prune() {
	defer s.wg.Done()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.written.Store(0)
		s.writes.Store(0)
		h := s.cfg.History
		if _, err := s.store.Prune(s.ctx, time.Now().AddDate(0, 0, -h.Days), h.Max, h.Bytes); err != nil && s.ctx.Err() == nil {
			s.log("cleaning the history: %v", err)
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.clean:
		case <-t.C:
		}
	}
}

// principal returns the key with a name. ok is false when it is not there any more.
func (s *Server) principal(name string) (p *mcp.Principal, ok bool) {
	if len(s.cfg.Keys) == 0 {
		return nil, name == ""
	}
	for i := range s.cfg.Keys {
		if s.cfg.Keys[i].Name == name {
			return s.cfg.Keys[i].principal(), true
		}
	}
	return nil, false
}

func (k *Key) principal() *mcp.Principal {
	p := &mcp.Principal{Name: k.Name, Admin: k.Admin}
	if len(k.Tools) > 0 {
		p.Allows = func(name string) bool {
			return slices.Contains(k.Tools, name) || slices.Contains(k.Tools, groupOf[name]) || slices.Contains(k.Tools, "all") || groupOf[name] == "jobs"
		}
	}
	return p
}

// authenticate finds who has a key, in the same time whether it is right or not.
func (s *Server) authenticate(key string) *mcp.Principal {
	sum := sha256.Sum256([]byte(key))
	var found *Key
	for i := range s.cfg.Keys {
		if subtle.ConstantTimeCompare(sum[:], s.cfg.Keys[i].sum[:]) == 1 {
			found = &s.cfg.Keys[i]
		}
	}
	if found == nil {
		return nil
	}
	return found.principal()
}

// bucket limits the requests of a key.
type bucket struct {
	left float64
	at   time.Time
}

const maxBuckets = 10000

// admit counts the requests of each key or, without keys, of each address.
func (s *Server) admit(p *mcp.Principal, r *http.Request) bool {
	if s.cfg.Limits.Rate == 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	full := float64(s.cfg.Limits.Rate)
	who := ownerOf(p)
	if from, _ := r.Context().Value(clientKey{}).(realip.Client); p == nil {
		who = "address " + from.IP
	}
	b := s.rate[who]
	if b == nil {
		if len(s.rate) >= maxBuckets { // those of a minute ago are full again, as if they were new
			for k, o := range s.rate {
				if time.Since(o.at) > time.Minute {
					delete(s.rate, k)
				}
			}
			if len(s.rate) >= maxBuckets {
				return false
			}
		}
		b = &bucket{full, time.Now()}
		s.rate[who] = b
	}
	now := time.Now()
	b.left = min(full, b.left+now.Sub(b.at).Minutes()*full)
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// tasks gives the jobs to the clients that know the tasks of the protocol.
type tasks struct{ s *Server }

func (t tasks) Task(p *mcp.Principal, id string) *mcp.Task {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ttl := (time.Duration(t.s.cfg.History.Days) * 24 * time.Hour).Milliseconds()
	if j := t.s.find(p, id); j != nil {
		j.mu.Lock()
		defer j.mu.Unlock()
		if !j.kept {
			return nil
		}
		if j.outcome == nil {
			return &mcp.Task{ID: id, Status: mcp.TaskWorking, Message: j.progress, Created: j.created, Updated: j.updated, TTL: &ttl, Interval: 3000}
		}
	}
	e, err := t.s.saved(ctx, p, id)
	if err != nil || !e.Job {
		return nil
	}
	k := &mcp.Task{ID: id, Status: mcp.TaskCompleted, Message: e.Summary, Created: e.Created, Updated: e.Updated, TTL: &ttl}
	switch e.State {
	case store.Working:
		k.Status = mcp.TaskWorking
	case store.Cancelled:
		k.Status = mcp.TaskCancelled
	case store.Interrupted:
		k.Status = mcp.TaskFailed
		k.Error = &mcp.Error{Code: mcp.CodeInternal, Message: e.Summary}
	default: // a tool that failed is still a call that was answered
		if o := decode(e); o != nil {
			k.Result = t.s.render(o, "summary")
		}
	}
	return k
}

func (t tasks) Cancel(p *mcp.Principal, id string) bool { return t.s.cancelJob(p, id) }

func decode(e *store.Entry) *outcome {
	var o outcome
	if len(e.Result) == 0 || json.Unmarshal(e.Result, &o) != nil {
		return nil
	}
	return &o
}

// jobInfo describes a job under way.
func (s *Server) jobInfo(j *job) map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	next := "call dns_job_get with this job_id and wait_seconds 45; it answers as soon as the job ends"
	if j.tool.forever {
		next = "it goes on until dns_job_cancel; read what it saw with dns_job_get"
	}
	out := map[string]any{"job_id": j.id, "tool": j.tool.name, "state": store.Working, "running_for_s": int(time.Since(j.created).Seconds()), "next": next}
	if j.progress != "" {
		out["progress"] = j.progress
	}
	if j.events > 0 {
		out["events"] = j.events
	}
	return out
}
