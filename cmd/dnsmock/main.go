// Command dnsmock is a compatibility alias for "dns-toolkit mock".
package main

import (
	"os"

	"dnstoolkit/internal/cli"
)

func main() { os.Exit(cli.Mock("dnsmock", os.Args[1:])) }
