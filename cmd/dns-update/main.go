// Command dns-update sends dynamic updates to an authoritative server, or
// tests whether and how the server accepts them.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsupdate"
)

func main() { os.Exit(dnsupdate.Main(os.Args[1:])) }
