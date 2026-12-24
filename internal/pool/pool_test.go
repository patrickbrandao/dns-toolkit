package pool

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	var running, peak, sum int64
	Run(20, 3, func(i int) {
		n := atomic.AddInt64(&running, 1)
		for p := atomic.LoadInt64(&peak); n > p && !atomic.CompareAndSwapInt64(&peak, p, n); p = atomic.LoadInt64(&peak) {
		}
		time.Sleep(time.Millisecond)
		atomic.AddInt64(&sum, int64(i))
		atomic.AddInt64(&running, -1)
	})
	if sum != 190 || peak > 3 {
		t.Errorf("sum %d, peak %d", sum, peak)
	}
	Run(0, 1, func(int) { t.Error("called without jobs") })
}
