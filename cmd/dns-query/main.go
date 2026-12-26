// Command dns-query asks a DNS server and shows the whole answer, with control
// over the header, EDNS, TSIG and the transport.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsquery"
)

func main() { os.Exit(dnsquery.Main(os.Args[1:])) }
