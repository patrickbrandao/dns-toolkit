// Command dns-keys checks the DNSSEC keys of a zone against its parent, a
// trust anchor and key files, and computes DS records and NSEC3 hashes.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnskeys"
)

func main() { os.Exit(dnskeys.Main(os.Args[1:])) }
