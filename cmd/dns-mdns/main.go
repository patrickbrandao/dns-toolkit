// Command dns-mdns asks the local network with multicast DNS and discovers the
// services that it announces.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsmdns"
)

func main() { os.Exit(dnsmdns.Main(os.Args[1:])) }
