// Package burn implements a low-CPU, low-memory, high-throughput DNS stress
// generator designed to test recursive resolvers under extreme workloads and
// validate DoS/rate-limiting protections.
package burn

import (
	"math"
	"math/bits"
	"time"

	"dnstoolkit/internal/report"
)

// Latency summarizes valid answer round-trip times, in milliseconds.
// Percentiles are accurate to about 2%.
type Latency struct {
	Min    float64 `json:"min"`
	Avg    float64 `json:"avg"`
	P50    float64 `json:"p50"`
	P95    float64 `json:"p95"`
	P99    float64 `json:"p99"`
	Max    float64 `json:"max"`
	StdDev float64 `json:"stddev"`
}

const subBuckets = 64

// Histogram counts latencies in logarithmic buckets with fixed memory and
// zero heap allocations per sample. Each worker maintains its own Histogram
// without lock contention; snapshots merge them.
type Histogram struct {
	counts   [64 * subBuckets]uint64
	n        uint64
	sumNs    uint64
	squares  float64 // of milliseconds
	min, max time.Duration
}

func bucket(us uint64) int {
	if us < subBuckets {
		return int(us)
	}
	shift := bits.Len64(us) - 7 // keeps 7 significant bits, the first always 1
	idx := (shift+1)*subBuckets + int(us>>shift) - subBuckets
	if idx >= len(Histogram{}.counts) {
		return len(Histogram{}.counts) - 1
	}
	return idx
}

func upper(i int) uint64 {
	if i < subBuckets {
		return uint64(i)
	}
	shift := i/subBuckets - 1
	return (uint64(i%subBuckets+subBuckets)+1)<<shift - 1
}

// Add records a single latency observation.
func (h *Histogram) Add(d time.Duration) {
	if d < 0 {
		d = 0
	}
	h.counts[bucket(uint64(d.Microseconds()))]++
	if h.n == 0 || d < h.min {
		h.min = d
	}
	if d > h.max {
		h.max = d
	}
	h.n++
	h.sumNs += uint64(d.Nanoseconds())
	m := float64(d) / float64(time.Millisecond)
	h.squares += m * m
}

// Merge folds src into h.
func (h *Histogram) Merge(src *Histogram) {
	if src == nil || src.n == 0 {
		return
	}
	if h.n == 0 || src.min < h.min {
		h.min = src.min
	}
	if src.max > h.max {
		h.max = src.max
	}
	h.n += src.n
	h.sumNs += src.sumNs
	h.squares += src.squares
	for i, c := range src.counts {
		if c != 0 {
			h.counts[i] += c
		}
	}
}

// Reset zeroes the histogram without reallocating.
func (h *Histogram) Reset() {
	*h = Histogram{}
}

// Count returns the number of recorded samples.
func (h *Histogram) Count() uint64 { return h.n }

func (h *Histogram) stddev() float64 {
	if h.n == 0 {
		return 0
	}
	avg := (float64(h.sumNs) / float64(time.Millisecond)) / float64(h.n)
	return math.Round(1000*math.Sqrt(math.Max(0, h.squares/float64(h.n)-avg*avg))) / 1000
}

func (h *Histogram) percentile(p uint64) float64 {
	rank := (h.n*p + 99) / 100
	var seen uint64
	for i, c := range h.counts {
		if c == 0 {
			continue
		}
		seen += c
		if seen >= rank {
			v := time.Duration(upper(i)) * time.Microsecond
			if v > h.max {
				v = h.max
			}
			return report.Millis(v)
		}
	}
	return 0
}

// Summary returns the aggregate latency percentiles in milliseconds.
func (h *Histogram) Summary() Latency {
	if h.n == 0 {
		return Latency{}
	}
	avg := time.Duration(h.sumNs / h.n)
	return Latency{
		Min:    report.Millis(h.min),
		Avg:    report.Millis(avg),
		P50:    h.percentile(50),
		P95:    h.percentile(95),
		P99:    h.percentile(99),
		Max:    report.Millis(h.max),
		StdDev: h.stddev(),
	}
}
