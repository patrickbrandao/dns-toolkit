// Command dns-delegation checks how a zone is delegated: parent, glue, every
// nameserver, consistency between them and the DNSSEC link to the parent.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsdelegation"
)

func main() { os.Exit(dnsdelegation.Main(os.Args[1:])) }
