// Command dns-compare shows the differences between what DNS servers answer,
// or between a server now and a snapshot saved before a change.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnscompare"
)

func main() { os.Exit(dnscompare.Main(os.Args[1:])) }
