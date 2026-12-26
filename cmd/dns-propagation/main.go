// Command dns-propagation shows which public resolvers already have the
// current answer for a name, and can wait until all of them do.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnspropagation"
)

func main() { os.Exit(dnspropagation.Main(os.Args[1:])) }
