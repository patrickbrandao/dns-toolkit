// Package exposure finds DNS servers that can be used to amplify attacks: the
// ones that resolve names for anyone (RFC 5358), and the ones whose answers over
// UDP are much larger than the questions. Everything is measured with ordinary
// queries, sent from this computer's own address.
package exposure

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
)

// Limits of a scan. It is meant for the networks of one operator, not for the
// Internet.
const (
	MaxTargets  = 1024 // addresses, as in an IPv4 /22
	MaxRate     = 200  // queries per second, to all the addresses together
	MaxParallel = 64   // addresses at the same time
	MaxZones    = 10
	MaxRetries  = 5
)

// Defaults of a scan.
const (
	DefaultName   = "example.com"
	DefaultFactor = 10
)

// State is the conclusion about a service of an address.
type State string

const (
	StateOpenResolver State = "open-resolver" // resolves names for whoever asks
	StateAmplifier    State = "amplifier"     // does not, but has large answers
	StateMDNS         State = "mdns-exposed"  // multicast DNS answers direct questions
	StateProtected    State = "protected"     // answers, with nothing to exploit
	StateInconclusive State = "inconclusive"
	StateClosed       State = "closed"    // the port is closed
	StateSilent       State = "no-answer" // nothing there, or a filter
)

// Config is what to scan and how.
type Config struct {
	Targets   []netip.Addr
	Port      int
	Name      string   // a name that the servers do not serve, to test recursion
	Zones     []string // zones that they may serve, to measure their answers
	MinFactor float64  // from which an answer counts as amplification
	MDNS      bool     // also ask MDNSPort for the list of services
	MDNSPort  int
	Timeout   time.Duration
	Retries   int
	Rate      int // queries per second
	Parallel  int
}

// Validate checks the limits.
func (c Config) Validate() error {
	switch {
	case len(c.Targets) == 0:
		return errors.New("there is no address to scan")
	case len(c.Targets) > MaxTargets:
		return fmt.Errorf("%d addresses are too many: the limit is %d in each run", len(c.Targets), MaxTargets)
	case c.Port < 1 || c.Port > 65535 || c.MDNS && (c.MDNSPort < 1 || c.MDNSPort > 65535):
		return errors.New("a port must be between 1 and 65535")
	case c.Timeout <= 0 || c.Timeout > time.Minute:
		return errors.New("the timeout must be positive and at most 1m")
	case c.Retries < 0 || c.Retries > MaxRetries:
		return fmt.Errorf("the retries must be between 0 and %d", MaxRetries)
	case c.Rate < 1 || c.Rate > MaxRate:
		return fmt.Errorf("the rate must be between 1 and %d queries per second", MaxRate)
	case c.Parallel < 1 || c.Parallel > MaxParallel:
		return fmt.Errorf("between 1 and %d addresses can be asked at the same time", MaxParallel)
	case !(c.MinFactor > 1) || math.IsInf(c.MinFactor, 1): // also refuses NaN
		return errors.New("the factor must be a finite number greater than 1")
	case len(c.Zones) > MaxZones:
		return fmt.Errorf("%d zones are too many: the limit is %d", len(c.Zones), MaxZones)
	}
	return nil
}

// ParseTargets reads addresses and networks, and returns each address once, in
// order. Names are not accepted, so that what is scanned is always explicit.
func ParseTargets(items []string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range items {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("%q is not an address or a network such as 192.0.2.0/24; names are not accepted", s)
			}
			a = a.Unmap()
			out = append(out, a)
			if err := usable(a); err != nil {
				return nil, err
			}
			continue
		}
		p = p.Masked()
		// Compared before listing: an IPv6 network could not be listed.
		if host := p.Addr().BitLen() - p.Bits(); host > 30 || 1<<host > MaxTargets {
			return nil, fmt.Errorf("%s is too large: the limit is %d addresses in each run", s, MaxTargets)
		}
		if err := usable(p.Addr()); err != nil {
			return nil, err
		}
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			out = append(out, a.Unmap())
		}
		if len(out) > 100*MaxTargets {
			break // too many, whatever the repetitions
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}

func usable(a netip.Addr) error {
	if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("%s is not the address of a server", a)
	}
	return nil
}

// Finding is the conclusion about one service of one address.
type Finding struct {
	Address string        `json:"address"`
	Port    int           `json:"port"`
	Service string        `json:"service"` // dns or mdns
	Status  report.Status `json:"status"`
	State   State         `json:"state"`
	Detail  string        `json:"detail"`
	Factor  float64       `json:"max_factor"`        // the highest measured
	Largest string        `json:"largest,omitempty"` // the question of that answer
	Probes  []Probe       `json:"probes,omitempty"`
	Check   []string      `json:"check,omitempty"` // commands that repeat the finding
}

// Vulnerable reports whether the service can be used to amplify attacks.
func (f Finding) Vulnerable() bool { return f.Status == report.StatusFail }

// Silent reports whether nothing answered.
func (f Finding) Silent() bool { return f.State == StateSilent || f.State == StateClosed }

// Result is the outcome of a scan. Findings has one entry for each service of
// each address that was asked, in the order of the addresses.
type Result struct {
	Addresses   int       `json:"addresses"`
	Queries     int       `json:"queries"` // sent, with the repeated ones
	Vulnerable  int       `json:"vulnerable"`
	Protected   int       `json:"protected"`
	Warnings    int       `json:"warnings"` // inconclusive, or multicast DNS on a private network
	Silent      int       `json:"silent"`
	Interrupted bool      `json:"interrupted,omitempty"`
	Findings    []Finding `json:"results"`
}

// Scan asks every address until it ends or ctx is cancelled.
func Scan(ctx context.Context, cfg Config) (Result, error) {
	if err := cfg.Validate(); err != nil {
		return Result{}, err
	}
	var sent atomic.Int64
	pace := pacer{gap: time.Second / time.Duration(cfg.Rate)}
	prober := func(a netip.Addr, port int) *Prober {
		return &Prober{Client: client.Client{Server: a.String(), Port: port, Timeout: cfg.Timeout}, Retries: cfg.Retries,
			Wait: func(ctx context.Context) error {
				if err := pace.wait(ctx); err != nil {
					return err
				}
				sent.Add(1)
				return nil
			}}
	}
	perTarget := make([][]Finding, len(cfg.Targets))
	pool.Run(len(cfg.Targets), cfg.Parallel, func(i int) {
		a := cfg.Targets[i]
		found := []Finding{scanDNS(ctx, prober(a, cfg.Port), cfg)}
		if cfg.MDNS && ctx.Err() == nil {
			found = append(found, scanMDNS(ctx, prober(a, cfg.MDNSPort), a))
		}
		if ctx.Err() == nil { // otherwise the questions were cut short
			perTarget[i] = found
		}
	})
	res := Result{Addresses: len(cfg.Targets), Queries: int(sent.Load()), Interrupted: ctx.Err() != nil, Findings: []Finding{}}
	for _, found := range perTarget {
		for _, f := range found {
			switch {
			case f.Vulnerable():
				res.Vulnerable++
			case f.Silent():
				res.Silent++
			case f.State == StateProtected:
				res.Protected++
			default:
				res.Warnings++
			}
			res.Findings = append(res.Findings, f)
		}
	}
	return res, nil
}

// pacer spreads the queries of all the addresses in time.
type pacer struct {
	mu   sync.Mutex
	gap  time.Duration
	next time.Time
}

func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	at := p.next
	p.next = at.Add(p.gap)
	p.mu.Unlock()
	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func scanDNS(ctx context.Context, p *Prober, cfg Config) Finding {
	f := Finding{Address: p.Client.Server, Port: p.Client.Port, Service: "dns"}
	ask := func(name string, typ uint16, edns bool) Probe {
		x := p.Ask(ctx, name, typ, edns)
		f.Probes = append(f.Probes, x)
		return x
	}
	// large returns the answer without EDNS when that is the only one there is.
	large := func(name string, typ uint16) Probe {
		xs := p.AskLarge(ctx, name, typ)
		f.Probes = append(f.Probes, xs...)
		return xs[len(xs)-1]
	}
	first := ask(cfg.Name, dnsmsg.TypeA, false)
	rec, detail := first.Recursion()
	proof := first
	if rec == Silent {
		if _, known := noAnswer(first.err); !known {
			f.Status, f.State, f.Detail = report.StatusWarn, StateInconclusive, "could not ask: "+first.Error
			return f
		}
	}
	zones := cfg.Zones
	switch rec {
	case Authoritative:
		zones = append([]string{cfg.Name}, zones...)
	case Open, Unclear:
		// Names of others: an answer without AA comes from recursion too. The
		// root is signed, and its keys are in the cache of every resolver.
		for _, q := range []dnsmsg.Question{{Name: ".", Type: dnsmsg.TypeDNSKEY}, {Name: cfg.Name, Type: dnsmsg.TypeANY}, {Name: cfg.Name, Type: dnsmsg.TypeTXT}} {
			x := large(q.Name, q.Type)
			if r, d := x.Recursion(); r == Open && rec != Open {
				rec, detail, proof = r, d, x
			}
		}
	}
	if rec != Silent {
		large(".", dnsmsg.TypeNS) // some servers send the list of the root servers to anyone
	}
	var lost []Probe // about the zones, without answer: a large one may be lost on the way
	for i, z := range zones {
		if slices.ContainsFunc(zones[:i], func(s string) bool { return dnsmsg.EqualName(s, z) }) {
			continue
		}
		for _, typ := range []uint16{dnsmsg.TypeANY, dnsmsg.TypeDNSKEY, dnsmsg.TypeTXT} {
			if x := large(z, typ); !x.Answered() {
				lost = append(lost, x)
			}
		}
	}

	largest := Largest(f.Probes)
	if largest == nil {
		f.State, _ = noAnswer(first.err)
		f.Status, f.Detail = report.StatusSkip, "no answer"
		if f.State == StateClosed {
			f.Detail = "the port is closed"
		}
		return f
	}
	f.Factor, f.Largest = largest.Factor, largest.Question
	dig := func(x Probe) { f.Check = append(f.Check, x.Dig(f.Address, f.Port)) }
	if rec == Silent {
		detail = "it did not answer for " + dnsmsg.Dotted(cfg.Name)
	}
	switch {
	case rec == Open:
		f.Status, f.State, f.Detail = report.StatusFail, StateOpenResolver, detail
		dig(proof)
		if largest.Question != proof.Question {
			dig(*largest)
		}
	case largest.Factor >= cfg.MinFactor:
		f.Status, f.State = report.StatusFail, StateAmplifier
		f.Detail = "its answers are much larger than the questions; about recursion: " + detail
		dig(*largest)
	case rec == Unclear || rec == Authoritative:
		f.Status, f.State, f.Detail = report.StatusWarn, StateInconclusive, detail
		dig(first)
	case len(lost) > 0:
		f.Status, f.State = report.StatusWarn, StateInconclusive
		f.Detail = fmt.Sprintf("not measured: %d question(s) about the zones got no answer, such as %s; a large answer may be lost on the way; about recursion: %s",
			len(lost), lost[0].Question, detail)
		dig(lost[0])
	default:
		f.Status, f.State, f.Detail = report.StatusPass, StateProtected, detail
		if rec == Silent {
			f.Detail = "it only answers for its zones"
		}
	}
	return f
}

func scanMDNS(ctx context.Context, p *Prober, a netip.Addr) Finding {
	x := p.AskMDNS(ctx)
	f := Finding{Address: p.Client.Server, Port: p.Client.Port, Service: "mdns", Probes: []Probe{x}}
	if !x.Answered() {
		state, known := noAnswer(x.err)
		switch {
		case !known:
			f.Status, f.State, f.Detail = report.StatusWarn, StateInconclusive, "could not ask: "+x.Error
		case state == StateClosed:
			f.Status, f.State, f.Detail = report.StatusSkip, state, "the port is closed"
		default:
			f.Status, f.State, f.Detail = report.StatusSkip, state, "no answer"
		}
		return f
	}
	f.Factor, f.Largest = x.Factor, x.Question
	f.Check = []string{x.Dig(f.Address, f.Port)}
	if x.Error != "" {
		f.Status, f.State, f.Detail = report.StatusWarn, StateInconclusive, "something else answers there: "+x.Error
		return f
	}
	f.Status, f.State, f.Detail = report.StatusFail, StateMDNS, "multicast DNS answers questions from outside its link"
	if bench.IsLocal(a) {
		f.Status, f.Detail = report.StatusWarn, "multicast DNS answers direct questions; it must not be reachable from other networks"
	}
	if s := x.services(); s != "" {
		f.Detail += "; it lists " + s
	}
	return f
}

// CleanLines removes comments, spaces and empty lines from a list of targets.
func CleanLines(lines []string) []string {
	var out []string
	for _, l := range lines {
		l, _, _ = strings.Cut(l, "#")
		out = append(out, strings.Fields(l)...)
	}
	return out
}
