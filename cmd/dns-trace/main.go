// Command dns-trace follows a name from the root servers to the servers that
// answer for it, asking every server on the way.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnstrace"
)

func main() { os.Exit(dnstrace.Main(os.Args[1:])) }
