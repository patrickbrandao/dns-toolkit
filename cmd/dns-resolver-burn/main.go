// Command dns-resolver-burn is a low-CPU, low-memory, high-throughput DNS
// stress generator for hardening recursive resolvers against DoS, CPU/RAM
// exhaustion, cache flooding and bandwidth amplification.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsresolverburn"
)

func main() { os.Exit(dnsresolverburn.Main(os.Args[1:])) }
