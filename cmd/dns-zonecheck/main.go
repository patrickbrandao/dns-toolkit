// Command dns-zonecheck checks a whole zone, from a file or by transfer: its
// syntax, its data and its DNSSEC signatures.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnszonecheck"
)

func main() { os.Exit(dnszonecheck.Main(os.Args[1:])) }
