// Command dns-compliance tests a DNS server against mandatory and recommended
// DNS RFC behaviour over UDP, TCP, DNS-over-TLS and DNS-over-HTTPS.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnscompliance"
)

func main() { os.Exit(dnscompliance.Main(os.Args[1:])) }
