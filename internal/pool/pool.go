// Package pool runs a known number of jobs with bounded concurrency.
package pool

import "sync"

// Run calls f(0) to f(n-1), at most limit at the same time, and returns when
// all of them have finished.
func Run(n, limit int, f func(int)) {
	slots := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		slots <- struct{}{}
		go func(i int) {
			defer func() { <-slots; wg.Done() }()
			f(i)
		}(i)
	}
	wg.Wait()
}
