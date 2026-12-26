// Command dns-monitor watches recursive and authoritative DNS servers, once or
// continuously, and reports failures and recoveries to stdout, a JSON Lines
// file, syslog and webhooks.
package main

import (
	"os"

	"dnstoolkit/internal/programs/dnsmonitor"
)

func main() { os.Exit(dnsmonitor.Main(os.Args[1:])) }
