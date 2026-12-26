// Command dns-mcp gives the whole toolkit to an AI agent, as a server of the Model
// Context Protocol.
//
// It is a module of its own because SQLite is the only thing in the project that
// does not come with Go (docs/DECISIONS.md, DEC-010). Everything else is in
// internal/dnsmcp.
package main

import (
	"os"

	"dnstoolkit/internal/dnsmcp"
)

func main() { os.Exit(dnsmcp.Main(os.Args, openSQLite)) }
