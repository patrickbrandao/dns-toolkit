package burn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/tsig"
)

// Wave shapes modulate the sending rate over time to test dynamic resolver
// defenses (RRL, dynamic block rules, burst buffers, cache eviction).
const (
	WaveFlat     = "flat"
	WaveRamp     = "ramp"
	WaveBurst    = "burst"
	WaveSine     = "sine"
	WaveSawtooth = "sawtooth"
)

// Waves is the list of supported traffic wave shapes.
var Waves = []string{WaveFlat, WaveRamp, WaveBurst, WaveSine, WaveSawtooth}

// Config configures a dns-resolver-burn run.
type Config struct {
	Server    answer.Server
	Plan      *Plan
	QPS       int           // 0 = unlimited / max speed
	StartQPS  int           // starting rate for -wave ramp (0 = 10% of QPS)
	Duration  time.Duration // 0 allowed when Count > 0 or Forever
	Count     uint64        // 0 = unlimited by count
	Forever   bool          // run until ctx cancelled
	Workers   int           // default runtime.NumCPU()
	Sockets   int           // UDP sockets per worker, default 1
	SocketBuf int           // optional SO_SNDBUF / SO_RCVBUF in bytes
	InFlight  int           // pending UDP queries, default 4096
	NoRecv    bool          // fire-and-forget UDP mode (no response reads)
	Seed      int64         // 0 = cryptographic random seed

	Wave       string
	WavePeriod time.Duration // cycle period for burst/sine/sawtooth

	Interval       time.Duration // live telemetry interval (0 = off)
	CanaryInterval time.Duration // independent health probe interval (0 = off)
	CanaryName     string        // domain to probe for canary

	// Auto-stop circuit-breakers (0 = disabled).
	StopOnLoss     float64       // stop when loss % > threshold
	StopOnServfail float64       // stop when (SERVFAIL+REFUSED)/answered % > threshold
	StopOnLatency  time.Duration // stop when p99 or canary latency > threshold

	// OnInterval is called on each Interval tick when set.
	OnInterval func(Snapshot)
}

// Validate checks configuration invariants before sending any packets.
func (c *Config) Validate() error {
	if c.Plan == nil {
		return errors.New("missing workload plan")
	}
	if c.QPS < 0 {
		return errors.New("-qps cannot be negative (use 0 for unlimited)")
	}
	if c.StartQPS < 0 {
		return errors.New("-start-qps cannot be negative")
	}
	if c.Duration < 0 {
		return errors.New("-duration cannot be negative")
	}
	if c.Forever && c.Count > 0 {
		return errors.New("-forever and -count cannot be combined")
	}
	if !c.Forever && c.Count == 0 && c.Duration == 0 {
		return errors.New("specify -duration, -count or -forever")
	}
	if c.Workers <= 0 {
		c.Workers = runtime.NumCPU()
		if c.Workers < 1 {
			c.Workers = 1
		}
	}
	if c.Workers > MaxWorkers {
		return fmt.Errorf("-workers must be between 1 and %d", MaxWorkers)
	}
	if c.Sockets <= 0 {
		c.Sockets = 1
	}
	if c.Sockets > MaxSockets {
		return fmt.Errorf("-sockets must be between 1 and %d", MaxSockets)
	}
	if c.SocketBuf < 0 {
		return errors.New("-socket-buf cannot be negative")
	}
	if c.InFlight <= 0 {
		c.InFlight = defaultInFlight
	}
	if c.NoRecv && c.Server.Transport != "udp" {
		return errors.New("-no-recv (fire-and-forget) is only supported over UDP")
	}
	if c.Wave == "" {
		c.Wave = WaveFlat
	}
	switch c.Wave {
	case WaveFlat, WaveRamp, WaveBurst, WaveSine, WaveSawtooth:
	default:
		return fmt.Errorf("unknown -wave %q (available: %s)", c.Wave, strings.Join(Waves, ", "))
	}
	if c.Wave != WaveFlat && c.QPS == 0 {
		return fmt.Errorf("-wave %s requires a finite -qps > 0", c.Wave)
	}
	if c.WavePeriod <= 0 {
		c.WavePeriod = 5 * time.Second
	}
	if c.Interval < 0 {
		return errors.New("-interval cannot be negative")
	}
	if c.CanaryInterval < 0 {
		return errors.New("-canary cannot be negative")
	}
	if !(c.StopOnLoss >= 0 && c.StopOnLoss <= 100) { // also refuses NaN
		return errors.New("-stop-on-loss must be between 0 and 100")
	}
	if !(c.StopOnServfail >= 0 && c.StopOnServfail <= 100) {
		return errors.New("-stop-on-servfail must be between 0 and 100")
	}
	if c.StopOnLatency < 0 {
		return errors.New("-stop-on-latency cannot be negative")
	}
	if c.NoRecv && (c.StopOnLoss > 0 || c.StopOnServfail > 0) {
		return errors.New("-stop-on-loss and -stop-on-servfail need the answers, which -no-recv does not read; use -canary with -stop-on-latency")
	}
	if c.NoRecv && c.StopOnLatency > 0 && c.CanaryInterval == 0 {
		return errors.New("-stop-on-latency needs -canary with -no-recv")
	}
	if t := c.Server.Client.Timeout; c.StopOnLatency > t && t > 0 && c.Server.Transport == "udp" {
		return fmt.Errorf("-stop-on-latency %s would not be reached: after -timeout (%s) an answer counts as lost", c.StopOnLatency, t)
	}
	if c.CanaryName != "" {
		name, err := dnsmsg.SanitizeName(c.CanaryName)
		if err != nil {
			return fmt.Errorf("invalid -canary-name %q: %w", c.CanaryName, err)
		}
		c.CanaryName = name
	}
	return nil
}

// Snapshot is one live telemetry sample emitted every Config.Interval.
type Snapshot struct {
	ElapsedSec   float64           `json:"elapsed_s"`
	TargetQPS    float64           `json:"target_qps,omitempty"`
	Sent         uint64            `json:"sent"`
	Answered     uint64            `json:"answered"`
	Timeouts     uint64            `json:"timeouts"`
	NetErrors    uint64            `json:"network_errors"`
	Invalid      uint64            `json:"invalid_responses"`
	Truncated    uint64            `json:"truncated"`
	SentQPS      float64           `json:"sent_qps"`
	AnsweredQPS  float64           `json:"answered_qps"`
	LossPercent  float64           `json:"loss_percent"`
	TXMbps       float64           `json:"tx_mbps"`
	RXMbps       float64           `json:"rx_mbps"`
	AmpRatio     float64           `json:"amp_ratio,omitempty"`
	Latency      Latency           `json:"latency_ms,omitempty"`
	Rcodes       map[string]uint64 `json:"rcodes,omitempty"`
	CanaryLatMS  float64           `json:"canary_last_ms,omitempty"`
	CanaryRcode  string            `json:"canary_last_rcode,omitempty"`
	CanaryFailed uint64            `json:"canary_failed,omitempty"`
	AllocMB      float64           `json:"client_alloc_mb"`
	Goroutines   int               `json:"client_goroutines"`
	NoRecv       bool              `json:"no_recv,omitempty"`

	loss         float64 // not rounded
	canaryMissed int     // probes in a row without an answer
}

// CanarySummary summarizes the independent health probe run during the burn.
type CanarySummary struct {
	Name      string            `json:"name"`
	Probes    uint64            `json:"probes"`
	Answered  uint64            `json:"answered"`
	Failed    uint64            `json:"failed"`
	Rcodes    map[string]uint64 `json:"rcodes,omitempty"`
	Latency   Latency           `json:"latency_ms,omitempty"`
	LastRcode string            `json:"last_rcode,omitempty"`
	LastError string            `json:"last_error,omitempty"`
}

// ClientStats reports the resource footprint of dns-resolver-burn itself.
type ClientStats struct {
	Workers    int     `json:"workers"`
	Sockets    int     `json:"sockets"`
	PeakAlloc  float64 `json:"peak_alloc_mb"`
	SysMB      float64 `json:"sys_mb"`
	Goroutines int     `json:"goroutines"`
}

// Result is the complete outcome of a dns-resolver-burn run.
type Result struct {
	Server        string            `json:"server"`
	Transport     string            `json:"transport"`
	NoRecv        bool              `json:"no_recv,omitempty"`
	TargetQPS     int               `json:"target_qps"` // 0 = unlimited
	Seconds       float64           `json:"seconds"`
	Interrupted   bool              `json:"interrupted,omitempty"`
	StopReason    string            `json:"stop_reason,omitempty"`
	Sent          uint64            `json:"sent"`
	Answered      uint64            `json:"answered"`
	Timeouts      uint64            `json:"timeouts"`
	NetErrors     uint64            `json:"network_errors"`
	Invalid       uint64            `json:"invalid_responses"`
	Truncated     uint64            `json:"truncated"`
	LateResponses uint64            `json:"late_responses,omitempty"`
	Evicted       uint64            `json:"evicted,omitempty"` // timeouts counted before -timeout, for lack of room in the pending table
	SentQPS       float64           `json:"sent_qps"`
	AnsweredQPS   float64           `json:"answered_qps"`
	LossPercent   float64           `json:"loss_percent"`
	TXBytes       uint64            `json:"tx_bytes"`
	RXBytes       uint64            `json:"rx_bytes"`
	TXMbps        float64           `json:"tx_mbps"`
	RXMbps        float64           `json:"rx_mbps"`
	AmpRatio      float64           `json:"amp_ratio,omitempty"`
	Rcodes        map[string]uint64 `json:"rcodes,omitempty"`
	ByType        map[string]uint64 `json:"by_type,omitempty"`
	Latency       Latency           `json:"latency_ms,omitempty"`
	Canary        *CanarySummary    `json:"canary,omitempty"`
	Client        ClientStats       `json:"client"`
	LastError     string            `json:"last_error,omitempty"`
	Notes         []string          `json:"notes,omitempty"`
}

// Pin resolves the target server once (honoring -4/-6), checks whether any
// resolved IP is outside private networks, and fixes the address of srv.Client
// to the validated one so every packet goes only to the checked target.
func Pin(ctx context.Context, srv *answer.Server, timeout time.Duration) (outside netip.Addr, err error) {
	host := srv.Client.Server
	if srv.Transport == "doh" {
		u, err := url.Parse(srv.Client.DoHURL)
		if err != nil || u.Hostname() == "" {
			return outside, fmt.Errorf("invalid DoH URL %q", srv.Client.DoHURL)
		}
		host = u.Hostname()
	}
	var addrs []netip.Addr
	if addr, perr := netip.ParseAddr(host); perr == nil {
		if srv.Client.Family == "4" && !addr.Unmap().Is4() {
			return outside, fmt.Errorf("%s is not an IPv4 address (-4)", host)
		}
		if srv.Client.Family == "6" && !addr.Unmap().Is6() {
			return outside, fmt.Errorf("%s is not an IPv6 address (-6)", host)
		}
		addrs = append(addrs, addr)
	} else {
		network := "ip"
		if srv.Client.Family == "4" {
			network = "ip4"
		} else if srv.Client.Family == "6" {
			network = "ip6"
		}
		lctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
		defer cancel()
		if addrs, err = net.DefaultResolver.LookupNetIP(lctx, network, host); err != nil {
			return outside, fmt.Errorf("cannot resolve %s: %w", host, err)
		}
	}
	if len(addrs) == 0 {
		return outside, fmt.Errorf("%s has no address", host)
	}
	for _, a := range addrs {
		if !bench.IsLocal(a) {
			outside = a.Unmap()
		}
	}
	// Another lookup could give an address that was not checked.
	addr := addrs[0].Unmap().String()
	if srv.Transport == "doh" {
		srv.Client.DoHAddr = addr
		return outside, nil
	}
	if srv.Client.TLSServerName == "" {
		srv.Client.TLSServerName = host
	}
	srv.Client.Server = addr
	return outside, nil
}

// rateAt returns the instantaneous total target QPS at elapsed time.
func (c *Config) rateAt(elapsed time.Duration) float64 {
	if c.QPS <= 0 {
		return 0
	}
	maxRate := float64(c.QPS)
	switch c.Wave {
	case WaveRamp:
		startRate := float64(c.StartQPS)
		if startRate <= 0 {
			startRate = math.Max(1, maxRate*0.10)
		}
		span := c.Duration
		if span <= 0 {
			span = c.WavePeriod
		}
		frac := elapsed.Seconds() / span.Seconds()
		if frac < 0 {
			frac = 0
		}
		if frac > 1 {
			frac = 1
		}
		return startRate + (maxRate-startRate)*frac
	case WaveBurst:
		period := c.WavePeriod.Seconds()
		phase := math.Mod(elapsed.Seconds(), period) / period
		if phase < 0.5 {
			return maxRate
		}
		return math.Max(1, maxRate*0.10)
	case WaveSine:
		period := c.WavePeriod.Seconds()
		// Oscillates smoothly between 20% and 100% of QPS.
		s := 0.5 * (1 + math.Sin(2*math.Pi*elapsed.Seconds()/period-math.Pi/2))
		return math.Max(1, maxRate*(0.20+0.80*s))
	case WaveSawtooth:
		period := c.WavePeriod.Seconds()
		phase := math.Mod(elapsed.Seconds(), period) / period
		return math.Max(1, maxRate*(0.10+0.90*phase))
	default:
		return maxRate
	}
}

// per-worker padded counters to avoid false sharing across CPU cores.
type workerCounters struct {
	sent      atomic.Uint64
	answered  atomic.Uint64
	timeouts  atomic.Uint64
	netErrors atomic.Uint64
	invalid   atomic.Uint64
	truncated atomic.Uint64
	late      atomic.Uint64
	evicted   atomic.Uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64

	// Common RCODEs (0..23) in flat lock-free array; rare RCODEs go to overflow map.
	rcodes [24]atomic.Uint64

	// Common QTYPEs tracked lock-free; rare QTYPEs in overflow map.
	typeMu   sync.Mutex
	byType   map[uint16]uint64
	rareRC   map[int]uint64
	lastErr  string
	histMu   sync.Mutex
	hist     Histogram
	interval Histogram // reset each interval snapshot for window percentiles
	_        [64]byte  // cache-line padding
}

func (wc *workerCounters) addRcode(rc int) {
	if rc >= 0 && rc < len(wc.rcodes) {
		wc.rcodes[rc].Add(1)
		return
	}
	wc.typeMu.Lock()
	if wc.rareRC == nil {
		wc.rareRC = make(map[int]uint64)
	}
	wc.rareRC[rc]++
	wc.typeMu.Unlock()
}

func (wc *workerCounters) setErr(err error) {
	if err == nil {
		return
	}
	msg := client.DescribeErr(err)
	wc.typeMu.Lock()
	wc.lastErr = msg
	wc.typeMu.Unlock()
}

func (wc *workerCounters) recordLatency(lat time.Duration) {
	wc.histMu.Lock()
	wc.hist.Add(lat)
	wc.interval.Add(lat)
	wc.histMu.Unlock()
}

// udpSocket is one persistent connected UDP socket with its lock-free O(1) pending table.
type udpSocket struct {
	conn     *net.UDPConn
	salt     uint16
	seq      uint32
	slotMask uint32
	slots    []atomic.Uint64 // packed: (uint64(txID)<<48) | sentTick100ns
	wc       *workerCounters
}

const tickUnit = 100 * time.Nanosecond
const tickMask48 = (uint64(1) << 48) - 1

func nowTicks(start time.Time) uint64 {
	t := uint64(time.Since(start) / tickUnit)
	if t == 0 {
		t = 1 // 0 is reserved for empty slot
	}
	return t & tickMask48
}

// parseFastResponse inspects a DNS response with zero heap allocations.
// Returns extended RCODE, TC bit, and whether the packet is structurally valid.
func parseFastResponse(resp []byte) (rcode int, tc bool, ok bool) {
	n := len(resp)
	if n < 12 {
		return 0, false, false
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&dnsmsg.FlagQR == 0 {
		return 0, false, false
	}
	tc = flags&dnsmsg.FlagTC != 0
	rcode = int(flags & 0x0F)
	arcount := int(binary.BigEndian.Uint16(resp[10:12]))
	if arcount == 0 {
		return rcode, tc, true
	}
	// Walk sections without allocating to find OPT (type 41) for extended RCODE.
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	ns := int(binary.BigEndian.Uint16(resp[8:10]))
	off := 12
	for i := 0; i < qd; i++ {
		next, ok := skipName(resp, off)
		if !ok || next+4 > n {
			return rcode, tc, true // header valid even if truncated
		}
		off = next + 4
	}
	skipRRs := func(count int) bool {
		for i := 0; i < count; i++ {
			next, ok := skipName(resp, off)
			if !ok || next+10 > n {
				return false
			}
			rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
			if next+10+rdlen > n {
				return false
			}
			off = next + 10 + rdlen
		}
		return true
	}
	if !skipRRs(an) || !skipRRs(ns) {
		return rcode, tc, true
	}
	for i := 0; i < arcount; i++ {
		next, ok := skipName(resp, off)
		if !ok || next+10 > n {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[next : next+2])
		if rrType == dnsmsg.TypeOPT {
			ext := int(resp[next+4]) << 4
			rcode |= ext
			break
		}
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		if next+10+rdlen > n {
			break
		}
		off = next + 10 + rdlen
	}
	return rcode, tc, true
}

func skipName(msg []byte, off int) (int, bool) {
	n := len(msg)
	for jumps := 0; jumps < 128; jumps++ {
		if off >= n {
			return 0, false
		}
		b := msg[off]
		if b == 0 {
			return off + 1, true
		}
		if b&0xC0 == 0xC0 {
			if off+2 > n {
				return 0, false
			}
			return off + 2, true
		}
		if b&0xC0 != 0 {
			return 0, false
		}
		off += 1 + int(b)
	}
	return 0, false
}

// Run executes the configured DNS stress workload until Duration, Count, an
// auto-stop condition, or ctx cancellation.
func Run(ctx context.Context, cfg Config) (Result, error) {
	if err := cfg.Validate(); err != nil {
		return Result{}, err
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var stopReason atomic.Value // string
	triggerStop := func(reason string) {
		if stopReason.CompareAndSwap(nil, reason) {
			cancelRun()
		}
	}

	if !cfg.Forever && cfg.Duration > 0 {
		timer := time.AfterFunc(cfg.Duration, cancelRun)
		defer timer.Stop()
	}

	// Shared atomic counter for exact -count across all workers.
	var remaining atomic.Int64
	if cfg.Count > 0 {
		remaining.Store(int64(cfg.Count))
	}

	// Derive base seed so each container gets unique entropy unless -seed is set.
	baseSeed := uint64(cfg.Seed)
	if baseSeed == 0 {
		seedGen := newFastRNG(0)
		baseSeed = seedGen.next()
	}

	start := time.Now()
	counters := make([]*workerCounters, cfg.Workers)
	for i := range counters {
		counters[i] = &workerCounters{byType: make(map[uint16]uint64, 16)}
	}

	// Start independent canary probe if configured.
	var canary *canaryRunner
	if cfg.CanaryInterval > 0 {
		cname := cfg.CanaryName
		if cname == "" && len(cfg.Plan.Entries) > 0 {
			cname = cfg.Plan.Entries[0].Name
		}
		canary = startCanary(runCtx, cfg.Server, cname, !cfg.Plan.NoEDNS, cfg.CanaryInterval)
	}

	// Track peak client RAM during the run.
	var peakAlloc uint64
	sampleMem := func() (allocMB, sysMB float64) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		for {
			cur := atomic.LoadUint64(&peakAlloc)
			if ms.Alloc <= cur || atomic.CompareAndSwapUint64(&peakAlloc, cur, ms.Alloc) {
				break
			}
		}
		return float64(ms.Alloc) / (1024 * 1024), float64(ms.Sys) / (1024 * 1024)
	}
	sampleMem()

	// Start live telemetry & auto-stop monitor if Interval or any StopOn* is set.
	var monitorWG sync.WaitGroup
	breakers := cfg.StopOnLoss > 0 || cfg.StopOnServfail > 0 || cfg.StopOnLatency > 0
	if cfg.Interval > 0 || breakers {
		// The breakers are looked at often, however long the interval is.
		monitorPeriod, ticksPerReport := cfg.Interval, 1
		if monitorPeriod <= 0 {
			monitorPeriod = breakerPeriod
		} else if breakers && monitorPeriod > breakerPeriod {
			ticksPerReport = int((monitorPeriod + breakerPeriod - 1) / breakerPeriod)
			monitorPeriod /= time.Duration(ticksPerReport)
		}
		monitorWG.Add(1)
		go func() {
			defer monitorWG.Done()
			ticker := time.NewTicker(monitorPeriod)
			defer ticker.Stop()
			win := &window{since: start}
			past := recent{{at: start}}
			quiet := silence{at: start, wait: cfg.lossDelay()}
			for tick := 1; ; tick++ {
				select {
				case <-runCtx.Done():
					return
				case now := <-ticker.C:
					snap := collectSnapshot(counters, canary, cfg, start, now, win, sampleMem)
					if tick%ticksPerReport == 0 {
						if cfg.Interval > 0 && cfg.OnInterval != nil {
							cfg.OnInterval(snap)
						}
						*win = window{since: now, sent: snap.Sent, answered: snap.Answered, tx: win.lastTX, rx: win.lastRX}
					}
					// Evaluate circuit-breakers after at least a small sample.
					// Both the whole run and its last seconds count: after hours
					// without a fault, the former hardly changes.
					done := snap.Answered + snap.Timeouts + snap.NetErrors + snap.Invalid
					bad := snap.Rcodes["SERVFAIL"] + snap.Rcodes["REFUSED"]
					sums := totals{at: now, done: done, answered: snap.Answered, bad: bad}
					last := past.add(sums)
					lost, silent := quiet.add(sums)
					if cfg.StopOnLoss > 0 && !cfg.NoRecv && snap.Sent >= 20 && done >= 20 {
						if snap.loss > cfg.StopOnLoss {
							triggerStop(fmt.Sprintf("loss %.2f%% exceeded -stop-on-loss %.2f%%", snap.LossPercent, cfg.StopOnLoss))
							return
						}
						if pct := percent(last.done-last.answered, last.done); pct > cfg.StopOnLoss {
							triggerStop(fmt.Sprintf("recent loss %.2f%% exceeded -stop-on-loss %.2f%%", pct, cfg.StopOnLoss))
							return
						}
					}
					if cfg.StopOnServfail > 0 && !cfg.NoRecv && snap.Answered >= 20 {
						pct := float64(bad) * 100 / float64(snap.Answered)
						if pct > cfg.StopOnServfail {
							triggerStop(fmt.Sprintf("SERVFAIL+REFUSED %.2f%% exceeded -stop-on-servfail %.2f%%", pct, cfg.StopOnServfail))
							return
						}
						if pct := percent(last.bad, last.answered); pct > cfg.StopOnServfail {
							triggerStop(fmt.Sprintf("recent SERVFAIL+REFUSED %.2f%% exceeded -stop-on-servfail %.2f%%", pct, cfg.StopOnServfail))
							return
						}
					}
					if cfg.StopOnLatency > 0 {
						limitMS := float64(cfg.StopOnLatency) / float64(time.Millisecond)
						if !cfg.NoRecv && snap.Latency.P99 > limitMS && snap.Answered >= 10 {
							triggerStop(fmt.Sprintf("p99 latency %.2f ms exceeded -stop-on-latency %s", snap.Latency.P99, cfg.StopOnLatency))
							return
						}
						// Lost queries have no latency, so a server that stops
						// answering would not look slow.
						if !cfg.NoRecv && lost >= breakerSample && silent > cfg.StopOnLatency {
							triggerStop(fmt.Sprintf("the last %d queries had no valid answer, with -stop-on-latency %s", lost, cfg.StopOnLatency))
							return
						}
						if canary != nil && snap.CanaryLatMS > limitMS {
							triggerStop(fmt.Sprintf("canary latency %.2f ms exceeded -stop-on-latency %s", snap.CanaryLatMS, cfg.StopOnLatency))
							return
						}
						if canary != nil && snap.canaryMissed >= canaryMisses {
							triggerStop(fmt.Sprintf("%d canary probes in a row had no answer, with -stop-on-latency %s", snap.canaryMissed, cfg.StopOnLatency))
							return
						}
					}
				}
			}
		}()
	}

	// Execute transport-specific high-efficiency engine.
	var sendElapsed time.Duration
	var runErr error
	if cfg.PersistentUDP() {
		sendElapsed, runErr = runUDP(runCtx, ctx, cfg, start, baseSeed, &remaining, counters)
	} else {
		sendElapsed, runErr = runGeneric(runCtx, cfg, start, baseSeed, &remaining, counters)
	}

	cancelRun()
	monitorWG.Wait()
	var canarySum *CanarySummary
	if canary != nil {
		canarySum = canary.stop()
	}

	if runErr != nil {
		return Result{}, runErr
	}

	_, sysMB := sampleMem()
	peakMB := float64(atomic.LoadUint64(&peakAlloc)) / (1024 * 1024)

	res := finalizeResult(cfg, counters, canarySum, sendElapsed, ctx.Err() != nil, stopReason.Load(), peakMB, sysMB)
	return res, nil
}

const defaultInFlight = 4096

// PersistentUDP reports whether the queries go through -sockets for each worker.
// Otherwise each worker has one exchange at a time: over a connection, or because
// signed answers need the MAC of the query.
func (c *Config) PersistentUDP() bool {
	return c.Server.Transport == "udp" && (c.Plan.Key == nil || c.NoRecv)
}

// unused lists the flags that were given and do nothing without PersistentUDP.
func (c *Config) unused() (flags []string) {
	if c.PersistentUDP() {
		return nil
	}
	if c.Sockets > 1 {
		flags = append(flags, "-sockets")
	}
	if c.SocketBuf > 0 {
		flags = append(flags, "-socket-buf")
	}
	if c.InFlight != defaultInFlight {
		flags = append(flags, "-in-flight")
	}
	return flags
}

// runUDP runs the zero-allocation persistent multi-socket UDP engine.
func runUDP(ctx, parentCtx context.Context, cfg Config, start time.Time, baseSeed uint64, remaining *atomic.Int64, counters []*workerCounters) (time.Duration, error) {
	c := cfg.Server.Client
	addrStr := net.JoinHostPort(c.Server, fmt.Sprint(portOrDefault(c.Port, 53)))
	network := "udp" + c.Family
	raddr, err := net.ResolveUDPAddr(network, addrStr)
	if err != nil {
		return 0, err
	}
	var laddr *net.UDPAddr
	if c.Source.IsValid() {
		laddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Source, 0))
	}

	totalSockets := cfg.Workers * cfg.Sockets
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	perSocket := cfg.InFlight / max(1, totalSockets) * 2
	if cfg.QPS > 0 {
		// Room for every query still within the timeout, plus some slack.
		need := 1.25 * float64(cfg.QPS) * timeout.Seconds() / float64(totalSockets)
		perSocket = max(perSocket, int(math.Min(need, 65536)))
	}
	slotSize := nextPow2(max(1024, min(65536, perSocket)))
	slotMask := uint32(slotSize - 1)
	timeoutTicks := uint64(timeout / tickUnit)
	if timeoutTicks == 0 {
		timeoutTicks = 1
	}

	// Open all persistent sockets upfront so errors fail fast before burning.
	workerSockets := make([][]*udpSocket, cfg.Workers)
	allSockets := make([]*udpSocket, 0, totalSockets)
	closeAll := func() {
		for _, s := range allSockets {
			_ = s.conn.Close()
		}
	}
	rng := newFastRNG(baseSeed ^ 0xa5a5a5a55a5a5a5a)
	for w := 0; w < cfg.Workers; w++ {
		workerSockets[w] = make([]*udpSocket, cfg.Sockets)
		for k := 0; k < cfg.Sockets; k++ {
			dialer := net.Dialer{Control: client.Control}
			if laddr != nil {
				dialer.LocalAddr = laddr
			}
			c, err := dialer.Dial(network, raddr.String())
			if err != nil {
				closeAll()
				return 0, err
			}
			conn := c.(*net.UDPConn)
			if cfg.SocketBuf > 0 {
				_ = conn.SetWriteBuffer(cfg.SocketBuf)
				_ = conn.SetReadBuffer(cfg.SocketBuf)
			}
			us := &udpSocket{
				conn:     conn,
				salt:     uint16(rng.next()),
				slotMask: slotMask,
				wc:       counters[w],
			}
			if !cfg.NoRecv {
				us.slots = make([]atomic.Uint64, slotSize)
			}
			workerSockets[w][k] = us
			allSockets = append(allSockets, us)
		}
	}

	var readerWG sync.WaitGroup
	var reaperStop, reaperDone chan struct{}
	if !cfg.NoRecv {
		// One lightweight reader goroutine per persistent socket.
		for _, us := range allSockets {
			us := us
			readerWG.Add(1)
			go func() {
				defer readerWG.Done()
				buf := make([]byte, 65535)
				failures := 0 // in a row
				for {
					n, err := us.conn.Read(buf)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							return
						}
						// An ICMP error, such as port unreachable while the server
						// restarts, is reported once and the socket still works. The
						// query it refers to is counted as a timeout.
						us.wc.setErr(err)
						if failures++; failures > 100 {
							time.Sleep(time.Millisecond)
						}
						continue
					}
					failures = 0
					us.wc.rxBytes.Add(uint64(n))
					if n < 12 {
						us.wc.invalid.Add(1)
						continue
					}
					respID := binary.BigEndian.Uint16(buf[0:2])
					idx := uint32(respID^us.salt) & us.slotMask
					val := us.slots[idx].Load()
					if val == 0 || uint16(val>>48) != respID {
						us.wc.late.Add(1)
						continue
					}
					if !us.slots[idx].CompareAndSwap(val, 0) {
						us.wc.late.Add(1)
						continue
					}
					sentT := val & tickMask48
					nowT := nowTicks(start)
					var lat time.Duration
					if nowT >= sentT {
						lat = time.Duration(nowT-sentT) * tickUnit
					}
					rc, tc, ok := parseFastResponse(buf[:n])
					if !ok {
						us.wc.invalid.Add(1)
						continue
					}
					us.wc.answered.Add(1)
					us.wc.addRcode(rc)
					if tc {
						us.wc.truncated.Add(1)
					}
					us.wc.recordLatency(lat)
				}
			}()
		}

		// Background reaper marks timed-out pending slots promptly.
		reaperStop = make(chan struct{})
		reaperDone = make(chan struct{})
		go func() {
			defer close(reaperDone)
			period := min(100*time.Millisecond, max(10*time.Millisecond, timeout/4))
			ticker := time.NewTicker(period)
			defer ticker.Stop()
			for {
				select {
				case <-reaperStop:
					return
				case <-ticker.C:
					nowT := nowTicks(start)
					for _, us := range allSockets {
						for i := range us.slots {
							val := us.slots[i].Load()
							if val == 0 {
								continue
							}
							sentT := val & tickMask48
							if nowT > sentT && nowT-sentT > timeoutTicks {
								if us.slots[i].CompareAndSwap(val, 0) {
									us.wc.timeouts.Add(1)
								}
							}
						}
					}
				}
			}
		}()
	}

	// Launch sender workers.
	var senderWG sync.WaitGroup
	batchSize := int64(1)
	if cfg.Count > uint64(cfg.Workers)*32 {
		batchSize = min(64, int64(cfg.Count)/int64(cfg.Workers*8))
		if batchSize < 1 {
			batchSize = 1
		}
	}

	for w := 0; w < cfg.Workers; w++ {
		w := w
		senderWG.Add(1)
		go func() {
			defer senderWG.Done()
			gen := newWorkerGen(cfg.Plan, baseSeed+uint64(w+1)*0x9e3779b97f4a7c15, w, cfg.Workers)
			wc := counters[w]
			socks := workerSockets[w]
			buf := make([]byte, 0, 512+cfg.Plan.PayloadPad+128)
			localTypes := make(map[uint16]uint64, 16)
			defer func() {
				wc.typeMu.Lock()
				for k, v := range localTypes {
					wc.byType[k] += v
				}
				wc.typeMu.Unlock()
			}()

			var quota int64
			takeOne := func() bool {
				if cfg.Count == 0 {
					return true
				}
				if quota > 0 {
					quota--
					return true
				}
				for {
					rem := remaining.Load()
					if rem <= 0 {
						return false
					}
					take := min(batchSize, rem)
					if remaining.CompareAndSwap(rem, rem-take) {
						quota = take - 1
						return true
					}
				}
			}

			// Drift-free pacing state (only used when QPS > 0).
			var paceTimer *time.Timer
			nextSend := start
			if cfg.QPS > 0 {
				paceTimer = time.NewTimer(0)
				<-paceTimer.C
				defer paceTimer.Stop()
				if cfg.Workers > 1 {
					r0 := cfg.rateAt(0)
					if r0 > 0 {
						stagger := time.Duration(float64(time.Second) * float64(w) / r0)
						nextSend = start.Add(stagger)
					}
				}
			}

			sockIdx := 0
			var iter uint64
			for {
				if (cfg.QPS > 0 || iter&63 == 0) && ctx.Err() != nil {
					return
				}
				if !takeOne() {
					return
				}

				// Rate pacing when QPS > 0.
				if cfg.QPS > 0 {
					now := time.Now()
					if d := nextSend.Sub(now); d > 0 {
						if d > 200*time.Microsecond {
							paceTimer.Reset(d)
							select {
							case <-paceTimer.C:
							case <-ctx.Done():
								return
							}
						} else {
							for time.Now().Before(nextSend) {
								runtime.Gosched()
							}
						}
					}
					rate := cfg.rateAt(time.Since(start)) / float64(cfg.Workers)
					if rate < 0.001 {
						rate = 0.001
					}
					step := time.Duration(float64(time.Second) / rate)
					nextSend = nextSend.Add(step)
					if lag := time.Since(nextSend); lag > 100*time.Millisecond {
						nextSend = time.Now()
					}
				}

				us := socks[sockIdx]
				sockIdx++
				if sockIdx >= len(socks) {
					sockIdx = 0
				}

				var txID uint16
				var slotIdx uint32
				var slotVal uint64
				if !cfg.NoRecv {
					seq := us.seq
					us.seq++
					txID = uint16(seq) ^ us.salt
					slotIdx = seq & us.slotMask
					slotVal = (uint64(txID) << 48) | nowTicks(start)
					if prev := us.slots[slotIdx].Swap(slotVal); prev != 0 {
						wc.timeouts.Add(1)
						if slotVal&tickMask48-prev&tickMask48 <= timeoutTicks {
							wc.evicted.Add(1)
						}
					}
				} else {
					us.seq++
					txID = uint16(us.seq) ^ us.salt
				}

				pkt, qtype, _ := gen.nextPacket(buf[:0], txID)
				n, werr := us.conn.Write(pkt)
				wc.sent.Add(1)
				localTypes[qtype]++
				if werr != nil {
					if !cfg.NoRecv {
						us.slots[slotIdx].CompareAndSwap(slotVal, 0)
					}
					wc.netErrors.Add(1)
					wc.setErr(werr)
				} else {
					wc.txBytes.Add(uint64(n))
				}
				iter++
			}
		}()
	}

	senderWG.Wait()
	sendElapsed := time.Since(start)

	if !cfg.NoRecv {
		// Wait for in-flight UDP answers up to Timeout (exit early when drained;
		// cap drain to 200ms on Ctrl-C so interruption feels immediate).
		drainWindow := timeout
		if parentCtx.Err() != nil && drainWindow > 200*time.Millisecond {
			drainWindow = 200 * time.Millisecond
		}
		drainDeadline := time.Now().Add(drainWindow)
		for time.Now().Before(drainDeadline) {
			pending := 0
			for _, us := range allSockets {
				for i := range us.slots {
					if us.slots[i].Load() != 0 {
						pending++
					}
				}
			}
			if pending == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		close(reaperStop)
		closeAll()
		readerWG.Wait()
		<-reaperDone
		// Reap any remaining unanswered slots as timeouts.
		for _, us := range allSockets {
			for i := range us.slots {
				if us.slots[i].Swap(0) != 0 {
					us.wc.timeouts.Add(1)
				}
			}
		}
	} else {
		closeAll()
	}

	return sendElapsed, nil
}

// runGeneric runs pooled TCP, DoT, DoH, or TSIG-signed UDP exchanges. It always
// waits for the answers.
func runGeneric(ctx context.Context, cfg Config, start time.Time, baseSeed uint64, remaining *atomic.Int64, counters []*workerCounters) (time.Duration, error) {
	c := cfg.Server.Client
	var stopDoH func()
	if cfg.Server.Transport == "doh" {
		stopDoH = c.KeepDoHAlive(cfg.Workers)
		defer stopDoH()
	}

	var wg sync.WaitGroup
	for w := 0; w < cfg.Workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			gen := newWorkerGen(cfg.Plan, baseSeed+uint64(w+1)*0x9e3779b97f4a7c15, w, cfg.Workers)
			wc := counters[w]
			buf := make([]byte, 0, 512+cfg.Plan.PayloadPad+128)
			localTypes := make(map[uint16]uint64, 16)
			defer func() {
				wc.typeMu.Lock()
				for k, v := range localTypes {
					wc.byType[k] += v
				}
				wc.typeMu.Unlock()
			}()

			var tcpConn *client.TCPConn
			defer func() {
				if tcpConn != nil {
					_ = tcpConn.Close()
				}
			}()

			exchange := func(pkt []byte) ([]byte, time.Duration, error) {
				switch cfg.Server.Transport {
				case "tcp":
					t0 := time.Now()
					reused := tcpConn != nil
					if tcpConn == nil {
						var err error
						if tcpConn, _, err = c.DialTCP(); err != nil {
							return nil, time.Since(t0), err
						}
					}
					resp, err := tcpConn.Exchange(pkt)
					if err != nil && reused && !client.IsTimeout(err) {
						_ = tcpConn.Close()
						tcpConn = nil
						if tcpConn, _, err = c.DialTCP(); err != nil {
							return nil, time.Since(t0), err
						}
						resp, err = tcpConn.Exchange(pkt)
					}
					if err != nil {
						_ = tcpConn.Close()
						tcpConn = nil
					}
					return resp, time.Since(t0), err
				case "dot":
					t0 := time.Now()
					reused := tcpConn != nil
					if tcpConn == nil {
						var err error
						if tcpConn, err = c.DialTLS(); err != nil {
							return nil, time.Since(t0), err
						}
					}
					resp, err := tcpConn.Exchange(pkt)
					if err != nil && reused && !client.IsTimeout(err) {
						_ = tcpConn.Close()
						tcpConn = nil
						if tcpConn, err = c.DialTLS(); err != nil {
							return nil, time.Since(t0), err
						}
						resp, err = tcpConn.Exchange(pkt)
					}
					if err != nil {
						_ = tcpConn.Close()
						tcpConn = nil
					}
					return resp, time.Since(t0), err
				case "doh":
					res, err := c.QueryDoHPost(pkt)
					if res == nil {
						return nil, 0, err
					}
					return res.Response, res.Latency, err
				default:
					return c.QueryUDP(pkt)
				}
			}

			nextSend := start
			var seq uint16
			for {
				if ctx.Err() != nil {
					return
				}
				if cfg.Count > 0 {
					if remaining.Add(-1) < 0 {
						return
					}
				}
				if cfg.QPS > 0 {
					if d := time.Until(nextSend); d > 0 {
						timer := time.NewTimer(d)
						select {
						case <-timer.C:
						case <-ctx.Done():
							timer.Stop()
							return
						}
					}
					rate := cfg.rateAt(time.Since(start)) / float64(cfg.Workers)
					if rate < 0.001 {
						rate = 0.001
					}
					nextSend = nextSend.Add(time.Duration(float64(time.Second) / rate))
					if time.Since(nextSend) > 100*time.Millisecond {
						nextSend = time.Now()
					}
				}

				seq++
				pkt, qtype, mac := gen.nextPacket(buf[:0], seq)
				wantID := binary.BigEndian.Uint16(pkt[0:2])
				wc.sent.Add(1)
				wc.txBytes.Add(uint64(len(pkt)))
				localTypes[qtype]++

				resp, lat, err := exchange(pkt)
				if err != nil {
					if client.IsTimeout(err) {
						wc.timeouts.Add(1)
					} else {
						wc.netErrors.Add(1)
					}
					wc.setErr(err)
					continue
				}
				wc.rxBytes.Add(uint64(len(resp)))

				if cfg.Plan.Key != nil {
					m, uerr := dnsmsg.Unpack(resp)
					if uerr != nil || m.ID != wantID || !m.QR() {
						wc.invalid.Add(1)
						continue
					}
					if verr := tsig.NewVerifier(cfg.Plan.Key, mac).Check(m, time.Now()); verr != nil && !(errors.Is(verr, tsig.ErrUnsigned) && m.ExtRcode() != 0) {
						wc.invalid.Add(1)
						wc.setErr(verr)
						continue
					}
					wc.answered.Add(1)
					wc.addRcode(m.ExtRcode())
					if m.TC() {
						wc.truncated.Add(1)
					}
					wc.recordLatency(lat)
					continue
				}

				if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != wantID {
					wc.invalid.Add(1)
					continue
				}
				rc, tc, ok := parseFastResponse(resp)
				if !ok {
					wc.invalid.Add(1)
					continue
				}
				wc.answered.Add(1)
				wc.addRcode(rc)
				if tc {
					wc.truncated.Add(1)
				}
				wc.recordLatency(lat)
			}
		}()
	}

	wg.Wait()
	return time.Since(start), nil
}

// canaryRunner sends one standard query per interval to measure real resolver
// health and latency even during fire-and-forget (-no-recv) burns.
type canaryRunner struct {
	name   string
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu        sync.Mutex
	probes    uint64
	answered  uint64
	failed    uint64
	missed    int // failed in a row
	rcodes    map[string]uint64
	hist      Histogram
	lastLatMS float64
	lastRcode string
	lastError string
}

// The probe has a client of its own, which keeps to the address that was checked:
// it does not follow redirects.
func startCanary(ctx context.Context, srv answer.Server, name string, edns bool, interval time.Duration) *canaryRunner {
	cctx, cancel := context.WithCancel(ctx)
	cr := &canaryRunner{
		name:   name,
		cancel: cancel,
		rcodes: make(map[string]uint64),
	}
	spec := client.QuerySpec{Name: name, Type: dnsmsg.TypeA, RD: srv.Recursive, EDNS: edns}
	c := srv.Client
	stopDoH := func() {}
	if srv.Transport == "doh" {
		stopDoH = c.KeepDoHAlive(1)
	}
	cr.wg.Add(1)
	go func() {
		defer cr.wg.Done()
		defer stopDoH()
		probe := func() {
			m, lat, err := c.Exchange(srv.Transport, spec)
			cr.mu.Lock()
			defer cr.mu.Unlock()
			cr.probes++
			if err != nil {
				cr.failed++
				cr.missed++
				cr.lastError = client.DescribeErr(err)
				cr.lastRcode = "ERR"
				cr.lastLatMS = report.Millis(lat)
				return
			}
			cr.answered++
			cr.missed = 0
			rc := m.ExtendedRcodeName()
			cr.rcodes[rc]++
			cr.lastRcode = rc
			cr.lastLatMS = report.Millis(lat)
			cr.hist.Add(lat)
		}
		probe()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-cctx.Done():
				return
			case <-ticker.C:
				probe()
			}
		}
	}()
	return cr
}

func (cr *canaryRunner) snapshot() (latMS float64, rcode string, failed uint64, missed int) {
	cr.mu.Lock()
	defer cr.mu.Unlock()
	return cr.lastLatMS, cr.lastRcode, cr.failed, cr.missed
}

func (cr *canaryRunner) stop() *CanarySummary {
	cr.cancel()
	cr.wg.Wait()
	cr.mu.Lock()
	defer cr.mu.Unlock()
	rc := make(map[string]uint64, len(cr.rcodes))
	for k, v := range cr.rcodes {
		rc[k] = v
	}
	return &CanarySummary{
		Name:      cr.name,
		Probes:    cr.probes,
		Answered:  cr.answered,
		Failed:    cr.failed,
		Rcodes:    rc,
		Latency:   cr.hist.Summary(),
		LastRcode: cr.lastRcode,
		LastError: cr.lastError,
	}
}

// breakerPeriod is how often the breakers are looked at.
const breakerPeriod = 250 * time.Millisecond

// canaryMisses is how many failed canary probes in a row end the run.
const canaryMisses = 2

// breakerSample is how many queries are enough to judge.
const breakerSample = 20

// breakerWindow is how far back the breakers look, besides the whole run. It
// grows until it has breakerSample queries. Only tests change it.
var breakerWindow = 10 * time.Second

// totals are the counters that the breakers compare.
type totals struct {
	at                  time.Time
	done, answered, bad uint64
}

// recent has the totals of the last breakerWindow.
type recent []totals

// add appends t and returns what was counted since the oldest totals kept.
func (r *recent) add(t totals) totals {
	list := append(*r, t)
	for len(list) > 1 && t.at.Sub(list[1].at) >= breakerWindow && t.done-list[1].done >= breakerSample {
		list = list[1:]
	}
	*r = list
	first := list[0]
	return totals{at: first.at, done: t.done - first.done, answered: t.answered - first.answered, bad: t.bad - first.bad}
}

// silence follows how long, and for how many queries, there has been no answer.
type silence struct {
	at             time.Time // the last look that found new answers
	settled        time.Time // from then on, what is lost was sent after at
	answered, done uint64
	wait           time.Duration
}

// add returns how many queries sent since the last answer were lost, and how long
// ago that answer was. A query counts as lost only after a while, so those lost right
// after an answer may have been sent before it: they are a partial loss, as at the end
// of a burst.
func (s *silence) add(t totals) (lost uint64, quiet time.Duration) {
	if t.answered > s.answered {
		s.at, s.settled, s.answered = t.at, t.at.Add(s.wait), t.answered
	}
	if !t.at.After(s.settled) {
		s.done = t.done
	}
	return t.done - s.done, t.at.Sub(s.at)
}

// lossDelay is how long a query without an answer may take to count as lost.
func (c *Config) lossDelay() time.Duration {
	d := c.Server.Client.Timeout
	if d <= 0 {
		d = 2 * time.Second
	}
	if !c.PersistentUDP() {
		d *= 2 // to connect, and to exchange
	}
	return d + breakerPeriod
}

// percent is 0 when whole is too small to judge.
func percent(part, whole uint64) float64 {
	if whole < breakerSample {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

// window is what was counted up to the last report, and what came since then.
type window struct {
	since          time.Time
	sent, answered uint64
	tx, rx         uint64
	lastTX, lastRX uint64 // of the last snapshot
	hist           Histogram
}

func collectSnapshot(
	counters []*workerCounters,
	canary *canaryRunner,
	cfg Config,
	start, now time.Time,
	win *window,
	sampleMem func() (float64, float64),
) Snapshot {
	var sent, ans, to, netErr, inv, trunc, tx, rx uint64
	rcodes := make(map[string]uint64)
	dt := max(now.Sub(win.since).Seconds(), 0.001)

	for _, wc := range counters {
		sent += wc.sent.Load()
		ans += wc.answered.Load()
		to += wc.timeouts.Load()
		netErr += wc.netErrors.Load()
		inv += wc.invalid.Load()
		trunc += wc.truncated.Load()
		tx += wc.txBytes.Load()
		rx += wc.rxBytes.Load()
		for rc := range wc.rcodes {
			if n := wc.rcodes[rc].Load(); n > 0 {
				rcodes[dnsmsg.RcodeName(rc)] += n
			}
		}
		wc.histMu.Lock()
		win.hist.Merge(&wc.interval)
		wc.interval.Reset()
		wc.histMu.Unlock()
	}

	dSent, dAns, dTX, dRX := sent-win.sent, ans-win.answered, tx-win.tx, rx-win.rx
	win.lastTX, win.lastRX = tx, rx

	var loss float64
	if !cfg.NoRecv && sent > 0 {
		completed := ans + to + netErr + inv
		if completed > 0 {
			loss = float64(completed-ans) * 100 / float64(completed)
		}
	}
	txMbps := round2(float64(dTX) * 8 / (dt * 1_000_000))
	rxMbps := round2(float64(dRX) * 8 / (dt * 1_000_000))
	var amp float64
	if !cfg.NoRecv && dTX > 0 && dRX > 0 {
		amp = round2(float64(dRX) / float64(dTX))
	}

	allocMB, _ := sampleMem()
	snap := Snapshot{
		ElapsedSec:  round2(now.Sub(start).Seconds()),
		TargetQPS:   round1(cfg.rateAt(now.Sub(start))),
		Sent:        sent,
		Answered:    ans,
		Timeouts:    to,
		NetErrors:   netErr,
		Invalid:     inv,
		Truncated:   trunc,
		SentQPS:     round1(float64(dSent) / dt),
		AnsweredQPS: round1(float64(dAns) / dt),
		LossPercent: round2(loss),
		loss:        loss,
		TXMbps:      txMbps,
		RXMbps:      rxMbps,
		AmpRatio:    amp,
		Latency:     win.hist.Summary(),
		Rcodes:      rcodes,
		AllocMB:     round2(allocMB),
		Goroutines:  runtime.NumGoroutine(),
		NoRecv:      cfg.NoRecv,
	}
	if canary != nil {
		snap.CanaryLatMS, snap.CanaryRcode, snap.CanaryFailed, snap.canaryMissed = canary.snapshot()
	}
	return snap
}

// Loss is the percentage of queries without a valid answer. LossPercent is the
// same, rounded: it is for showing, not for comparing.
func (r Result) Loss() float64 {
	if r.Sent == 0 {
		return 0
	}
	return float64(r.Sent-r.Answered) * 100 / float64(r.Sent)
}

func finalizeResult(
	cfg Config,
	counters []*workerCounters,
	canary *CanarySummary,
	elapsed time.Duration,
	interrupted bool,
	stopReasonAny any,
	peakAllocMB, sysMB float64,
) Result {
	res := Result{
		Server:      cfg.Server.String(),
		Transport:   cfg.Server.Transport,
		NoRecv:      cfg.NoRecv,
		TargetQPS:   cfg.QPS,
		Seconds:     float64(elapsed.Milliseconds()) / 1000,
		Interrupted: interrupted,
		Rcodes:      make(map[string]uint64),
		ByType:      make(map[string]uint64),
		Canary:      canary,
		Client: ClientStats{
			Workers:    cfg.Workers,
			Sockets:    cfg.Workers * cfg.Sockets,
			PeakAlloc:  round2(peakAllocMB),
			SysMB:      round2(sysMB),
			Goroutines: runtime.NumGoroutine(),
		},
	}
	if !cfg.PersistentUDP() {
		res.Client.Sockets = cfg.Workers
	}
	if s, ok := stopReasonAny.(string); ok && s != "" {
		res.StopReason = s
	}

	var totalHist Histogram
	for _, wc := range counters {
		res.Sent += wc.sent.Load()
		res.Answered += wc.answered.Load()
		res.Timeouts += wc.timeouts.Load()
		res.NetErrors += wc.netErrors.Load()
		res.Invalid += wc.invalid.Load()
		res.Truncated += wc.truncated.Load()
		res.LateResponses += wc.late.Load()
		res.Evicted += wc.evicted.Load()
		res.TXBytes += wc.txBytes.Load()
		res.RXBytes += wc.rxBytes.Load()

		for rc := range wc.rcodes {
			if n := wc.rcodes[rc].Load(); n > 0 {
				res.Rcodes[dnsmsg.RcodeName(rc)] += n
			}
		}
		wc.typeMu.Lock()
		for rc, n := range wc.rareRC {
			res.Rcodes[dnsmsg.RcodeName(rc)] += n
		}
		for t, n := range wc.byType {
			res.ByType[dnsmsg.TypeName(t)] += n
		}
		if wc.lastErr != "" {
			res.LastError = wc.lastErr
		}
		wc.typeMu.Unlock()

		wc.histMu.Lock()
		totalHist.Merge(&wc.hist)
		wc.histMu.Unlock()
	}

	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	res.SentQPS = round1(float64(res.Sent) / secs)
	res.TXMbps = round2(float64(res.TXBytes) * 8 / (secs * 1_000_000))
	if !cfg.NoRecv {
		res.AnsweredQPS = round1(float64(res.Answered) / secs)
		res.RXMbps = round2(float64(res.RXBytes) * 8 / (secs * 1_000_000))
		if res.Sent > 0 {
			res.LossPercent = round2(res.Loss())
		}
		if res.TXBytes > 0 && res.RXBytes > 0 {
			res.AmpRatio = round2(float64(res.RXBytes) / float64(res.TXBytes))
		}
		res.Latency = totalHist.Summary()
	} else {
		res.Rcodes = nil
	}

	res.Notes = buildNotes(cfg, res)
	return res
}

func buildNotes(cfg Config, r Result) []string {
	var notes []string
	if r.NoRecv {
		if r.Canary != nil {
			notes = append(notes, "fire-and-forget mode (-no-recv): responses were not read; resolver health was monitored via -canary")
		} else {
			notes = append(notes, "fire-and-forget mode (-no-recv): responses were not read; use -canary to monitor resolver latency and health under load")
		}
	}
	if !r.NoRecv && !r.Interrupted && r.StopReason == "" && cfg.QPS > 0 && cfg.Wave == WaveFlat && r.SentQPS < 0.90*float64(cfg.QPS) {
		more := "-workers"
		if cfg.PersistentUDP() {
			more = "-workers/-sockets"
		}
		notes = append(notes, fmt.Sprintf("this client reached %.1f/s of target %d/s; increase %s or run multiple containers with -shard", r.SentQPS, cfg.QPS, more))
	}
	if flags := cfg.unused(); len(flags) > 0 {
		notes = append(notes, strings.Join(flags, ", ")+" had no effect: only for UDP without TSIG, or with -no-recv; here each worker makes one query at a time")
	}
	if r.Truncated > 0 {
		notes = append(notes, fmt.Sprintf("%d truncated UDP responses (TC=1); resolver may be applying RRL slip or answers exceed EDNS size", r.Truncated))
	}
	if r.Evicted > 0 {
		notes = append(notes, fmt.Sprintf("%d queries were counted as timeouts before -timeout because the pending table was full, so loss is overstated and latency understated; raise -in-flight or -sockets, or lower -qps", r.Evicted))
	}
	if !r.NoRecv && r.Answered > 0 {
		if refused := r.Rcodes["REFUSED"]; refused > 0 && float64(refused)*100/float64(r.Answered) >= 5 {
			notes = append(notes, fmt.Sprintf("high REFUSED rate (%d): ACL or rate-limiting protection likely active", refused))
		}
		if sf := r.Rcodes["SERVFAIL"]; sf > 0 && float64(sf)*100/float64(r.Answered) >= 5 {
			notes = append(notes, fmt.Sprintf("high SERVFAIL rate (%d): resolver upstream saturation, DNSSEC failure, or resource exhaustion", sf))
		}
	}
	if r.AmpRatio >= 5 {
		notes = append(notes, fmt.Sprintf("measured amplification ratio %.2fx (RX %.2f Mbps vs TX %.2f Mbps): consider RRL and limiting UDP size to 1232", r.AmpRatio, r.RXMbps, r.TXMbps))
	}
	return notes
}

func portOrDefault(p, def int) int {
	if p == 0 {
		return def
	}
	return p
}

func nextPow2(n int) int {
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }
func round2(f float64) float64 { return math.Round(f*100) / 100 }

// SortedCounts formats a map[string]uint64 sorted by descending count then name.
func SortedCounts(m map[string]uint64) string {
	type kv struct {
		k string
		v uint64
	}
	list := make([]kv, 0, len(m))
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	parts := make([]string, len(list))
	for i, x := range list {
		parts[i] = fmt.Sprintf("%s %d", x.k, x.v)
	}
	return strings.Join(parts, ", ")
}
