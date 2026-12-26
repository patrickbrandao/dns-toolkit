// Package dnsupdate is the program dns-update. It is a package so that dns-mcp can run it too.
package dnsupdate

import (
	"fmt"
	"io"
	"os"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/update"
	"dnstoolkit/internal/version"
)

const prog = "dns-update"

const usage = `
  %s [flags] <server> <zone>                 is an update accepted? changes nothing
  %s [flags] -test <server> <zone>           adds, looks up and removes a TXT record
  %s [flags] -add <record> <server> <zone>   and -delete, -require, -file

  The server is host[:port], tcp://host or dot://host. Names are written whole.

Examples:
  %s 192.0.2.53 example.com
  %s -test -tsig-file key.conf 192.0.2.53 example.com
  %s -add "www.example.com 300 A 192.0.2.80" -require "!www.example.com A" 192.0.2.53 example.com
  %s -delete "old.example.com" 192.0.2.53 example.com
  %s -file changes.txt 192.0.2.53 example.com       # nsupdate's prereq, update and send
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

type outcome struct {
	Message   int     `json:"message"`
	Changes   int     `json:"changes"`
	Rcode     string  `json:"rcode,omitempty"`
	Error     string  `json:"error,omitempty"`
	LatencyMS float64 `json:"latency_ms"`
}

// run returns 0 when the updates were accepted, 1 when they were not, and 2 on
// usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "dynamic DNS updates", usage, stdout, stderr)
	a.StrictFlag()
	conn := a.ConnFlags(3 * time.Second)
	a.KeyFlags(conn)
	var adds, deletes, requires cli.List
	a.Var(&adds, "add", `record to add: "name [ttl] TYPE data"; may be repeated`)
	a.Var(&deletes, "delete", `what to remove: "name [TYPE [data]]"; may be repeated`)
	a.Var(&requires, "require", `what must exist for the update to happen: "name [TYPE [data]]", or must not: "!name [TYPE]"; may be repeated`)
	var (
		file = a.String("file", "", `file with the update commands of nsupdate ("-" = stdin)`)
		ttl  = a.Uint("ttl", 300, "TTL of the records given without one")
		test = a.Bool("test", false, "test the server by adding and removing a TXT record with a random name")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	if a.NArg() != 2 {
		return a.Fail("need a server and a zone (see -h)")
	}
	srv, err := conn.Server(a.Arg(0))
	if err != nil {
		return a.Fail("%v", err)
	}
	if srv.Transport == "doh" {
		return a.Fail("updates over DoH are not supported")
	}
	zone, err := dnsmsg.SanitizeName(a.Arg(1))
	if err != nil {
		return a.Fail("invalid zone %q: %v", a.Arg(1), err)
	}
	zone = dnsmsg.LowerName(zone)
	key, err := conn.Key()
	if err != nil {
		return a.Fail("%v", err)
	}
	if *ttl > 1<<31-1 {
		return a.Fail("the TTL is too large")
	}
	first := &update.Message{Zone: zone}
	for _, s := range requires {
		if err := first.Require(s); err != nil {
			return a.Fail("%v", err)
		}
	}
	for _, s := range deletes {
		if err := first.Delete(s); err != nil {
			return a.Fail("%v", err)
		}
	}
	for _, s := range adds {
		if err := first.Add(s, uint32(*ttl)); err != nil {
			return a.Fail("%v", err)
		}
	}
	var msgs []*update.Message
	if !first.Empty() {
		msgs = append(msgs, first)
	}
	if *file != "" {
		lines, err := cli.ReadLines(*file)
		if err != nil {
			return a.Fail("%v", err)
		}
		more, err := update.Script(zone, lines, uint32(*ttl))
		if err != nil {
			return a.Fail("%s: %v", *file, err)
		}
		if len(more) == 0 {
			return a.Fail("%s has no updates", *file)
		}
		msgs = append(msgs, more...)
	}
	if len(msgs) == 0 {
		return a.Report(update.Test(srv, zone, key, *test))
	}
	if *test {
		return a.Fail("-test cannot be combined with changes")
	}

	p := a.UI()
	var results []outcome
	code := 0
	for i, m := range msgs {
		rcode, lat, err := update.Send(srv, m, key)
		o := outcome{Message: i + 1, Changes: len(m.Changes), Rcode: rcode, Error: client.DescribeErr(err), LatencyMS: report.Millis(lat)}
		results = append(results, o)
		ok := err == nil && rcode == "NOERROR"
		if a.Lines() {
			_ = a.Line("results", o)
		} else if !a.JSON() {
			text := fmt.Sprintf("message %d, %d change(s): %s", o.Message, o.Changes, rcode)
			if err != nil {
				text += " " + o.Error
			}
			status := report.StatusPass
			if !ok {
				status = report.StatusFail
			}
			fmt.Fprintln(stdout, p.Mark(status, text)+p.Dim(fmt.Sprintf("  %.1f ms", o.LatencyMS)))
		}
		if !ok {
			// The next ones may depend on this one.
			if left := len(msgs) - i - 1; left > 0 {
				fmt.Fprintf(stderr, "error: %d message(s) not sent\n", left)
			}
			code = 1
			break
		}
	}
	if a.JSON() {
		if a.Lines() {
			results = nil // already written
		}
		ok := a.WriteJSON(struct {
			Tool     string    `json:"tool_version"`
			Server   string    `json:"server"`
			Zone     string    `json:"zone"`
			Messages int       `json:"messages"`
			Results  []outcome `json:"results"`
		}{version.Version, srv.String(), zone, len(msgs), results}, "results")
		if !ok {
			code = 1
		}
	}
	return code
}
