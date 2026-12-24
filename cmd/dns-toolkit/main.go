// Command dns-toolkit groups the DNS testing tools under one binary.
package main

import (
	"os"

	"dnstoolkit/internal/cli"
)

func main() { os.Exit(cli.Main("dns-toolkit", os.Args[1:])) }
