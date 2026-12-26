// Command dns-validate proves DNS answers with DNSSEC, following the chain of
// trust from the root's keys by itself.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsvalidate"
)

func main() { os.Exit(dnsvalidate.Main(os.Args[1:])) }
