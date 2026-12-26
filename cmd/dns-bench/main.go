// Command dns-bench sends DNS queries at a fixed rate and reports how the
// server answered: rate, loss, response codes and latency percentiles.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsbench"
)

func main() { os.Exit(dnsbench.Main(os.Args[1:])) }
