// Command dns-capture counts and lists the DNS messages of captured traffic.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnscapture"
)

func main() { os.Exit(dnscapture.Main(os.Args[1:])) }
