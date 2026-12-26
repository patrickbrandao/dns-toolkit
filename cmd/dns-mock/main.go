// Command dns-mock runs a local DNS server (UDP/TCP/DoT/DoH) with a small
// fixture zone. It lets you exercise the other tools without internet access.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsmock"
)

func main() { os.Exit(dnsmock.Main(os.Args[1:])) }
