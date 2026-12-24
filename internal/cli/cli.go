// Package cli implements the toolkit's command line: the subcommand
// dispatcher and one file per subcommand. Every subcommand has the signature
// func(prog string, args []string) int and returns the process exit code.
package cli

import (
	"fmt"
	"io"
	"os"

	"dnstoolkit/internal/version"
)

type command struct {
	name    string
	summary string
	run     func(prog string, args []string) int
}

var commands = []command{
	{"check", "test a DNS server for RFC compliance", Check},
	{"mock", "run a local DNS server with a fixture zone", Mock},
}

// Main dispatches args to a subcommand. Exit code 2 means a usage error.
func Main(prog string, args []string) int {
	if len(args) == 0 {
		usage(os.Stderr, prog)
		return 2
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		usage(os.Stdout, prog)
		return 0
	case "version", "-version", "--version":
		fmt.Printf("%s %s\n", prog, version.Version)
		return 0
	}
	for _, c := range commands {
		if c.name == args[0] {
			return c.run(prog+" "+c.name, args[1:])
		}
	}
	fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", args[0])
	usage(os.Stderr, prog)
	return 2
}

func usage(w io.Writer, prog string) {
	fmt.Fprintf(w, "%s %s — DNS testing toolkit\n\nUsage:\n  %s <command> [flags] [args]\n\nCommands:\n",
		prog, version.Version, prog)
	for _, c := range commands {
		fmt.Fprintf(w, "  %-8s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(w, "\nRun \"%s <command> -h\" for the flags of a command.\n", prog)
}
