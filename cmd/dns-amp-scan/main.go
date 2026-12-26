// Command dns-amp-scan finds the DNS servers of a network that can be used to
// amplify attacks: open resolvers and servers with very large answers.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsampscan"
)

func main() { os.Exit(dnsampscan.Main(os.Args[1:])) }
