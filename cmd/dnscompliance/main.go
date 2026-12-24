// Command dnscompliance is a compatibility alias for "dns-toolkit check".
package main

import (
	"os"

	"dnstoolkit/internal/cli"
)

func main() { os.Exit(cli.Check("dnscompliance", os.Args[1:])) }
