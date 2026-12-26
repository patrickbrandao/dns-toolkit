// Package cli has what the command lines of the programs share: common flags,
// output and the connection options.
package cli

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/tsig"
	"dnstoolkit/internal/version"
)

// App is a command line. Create it with New, add flags and call Parse.
type App struct {
	*flag.FlagSet
	Output
	Err io.Writer

	name            string
	showVer, strict bool
}

// New prepares the program name. In usage, %s stands for the name.
func New(name, title, usage string, stdout, stderr io.Writer) *App {
	a := &App{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError), Output: Output{Out: stdout}, Err: stderr, name: name}
	a.SetOutput(stderr)
	a.Output.addTo(a.FlagSet)
	a.BoolVar(&a.showVer, "version", false, "print version and exit")
	a.Usage = func() {
		fmt.Fprintf(stderr, "%s %s — %s\n\nUsage:\n%s\nFlags:\n", name, version.Version, title,
			strings.ReplaceAll(strings.TrimPrefix(usage, "\n"), "%s", name))
		a.PrintDefaults()
	}
	return a
}

// StrictFlag adds -strict, used by Report.
func (a *App) StrictFlag() {
	a.BoolVar(&a.strict, "strict", false, "exit 1 on warnings and optional failures too")
}

// Strict reports whether -strict was given.
func (a *App) Strict() bool { return a.strict }

// Parse reads args. With stop, the program must end with code.
func (a *App) Parse(args []string) (code int, stop bool) {
	if err := a.FlagSet.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0, true
		}
		return 2, true
	}
	if a.showVer {
		fmt.Fprintf(a.Out, "%s %s\n", a.name, version.Version)
		return 0, true
	}
	return 0, false
}

// Fail reports a usage error and returns its exit code.
func (a *App) Fail(format string, args ...any) int {
	fmt.Fprintf(a.Err, "error: "+format+"\n", args...)
	return 2
}

// WriteJSON writes v to stdout; see Output.WriteJSON. When it is not ok, the
// error is already on stderr and the program must end with 1.
func (a *App) WriteJSON(v any, lists ...string) (ok bool) {
	err := a.Output.WriteJSON(v, lists...)
	if err != nil {
		fmt.Fprintln(a.Err, "error: writing JSON:", err)
	}
	return err == nil
}

// Report prints r and returns the exit code. A run that could not judge
// anything is a failure.
func (a *App) Report(r *report.Report) int { return a.ReportWith(r, nil) }

// ReportWith is Report with more members, all lists, in the JSON object.
func (a *App) ReportWith(r *report.Report, extra map[string]any) int {
	if err := a.Output.Report(r, extra); err != nil {
		fmt.Fprintln(a.Err, "error: writing the report:", err)
		return 1
	}
	if r.Inconclusive != "" && (a.strict || !r.Partial) {
		return 1
	}
	return r.ExitCode(a.strict)
}

// List is a flag that may be repeated.
type List []string

func (l *List) String() string     { return strings.Join(*l, " ") }
func (l *List) Set(s string) error { *l = append(*l, s); return nil }

// Conn has the flags about reaching a server.
type Conn struct {
	Timeout    time.Duration
	insecure   bool
	serverName string
	ca, pin    string
	source     string
	v4, v6     bool
	key        string
	keyFile    string
}

// ConnFlags adds the connection flags.
func (a *App) ConnFlags(timeout time.Duration) *Conn {
	c := &Conn{}
	a.DurationVar(&c.Timeout, "timeout", timeout, "timeout per DNS query")
	a.BoolVar(&c.insecure, "insecure", false, "skip TLS certificate verification")
	a.StringVar(&c.serverName, "tls-server-name", "", "name expected in the TLS certificate (default: the server)")
	a.StringVar(&c.ca, "ca", "", "PEM file with the CA certificates to trust instead of the system's")
	a.StringVar(&c.pin, "pin", "", "base64 SHA-256 of the public key the TLS server must have")
	a.StringVar(&c.source, "source", "", "local IP address to send from")
	a.BoolVar(&c.v4, "4", false, "use only IPv4 to reach a server given by name")
	a.BoolVar(&c.v6, "6", false, "use only IPv6 to reach a server given by name")
	return c
}

// KeyFlags adds the TSIG flags.
func (a *App) KeyFlags(c *Conn) {
	a.StringVar(&c.key, "tsig", "", "sign with this key, [algorithm:]name:secret; other users of the computer can see it, so prefer -tsig-file")
	a.StringVar(&c.keyFile, "tsig-file", "", "file with the TSIG key, as written by tsig-keygen")
}

// Key loads the TSIG key; nil without one.
func (c *Conn) Key() (*tsig.Key, error) { return tsig.Load(c.key, c.keyFile) }

// Server parses a server and applies the flags to it.
func (c *Conn) Server(s string) (answer.Server, error) {
	if c.Timeout <= 0 {
		return answer.Server{}, errors.New("the timeout must be positive")
	}
	srv, err := answer.ParseServer(s, c.Timeout, c.insecure)
	if err != nil {
		return srv, err
	}
	srv.Client.TLSServerName, srv.Client.DoHServerName = c.serverName, c.serverName
	if c.ca != "" {
		pem, err := os.ReadFile(c.ca)
		if err != nil {
			return srv, err
		}
		srv.Client.RootCAs = x509.NewCertPool()
		if !srv.Client.RootCAs.AppendCertsFromPEM(pem) {
			return srv, fmt.Errorf("%s has no certificates", c.ca)
		}
	}
	if c.pin != "" {
		if srv.Client.Pin, err = base64.StdEncoding.DecodeString(c.pin); err != nil || len(srv.Client.Pin) != 32 {
			return srv, errors.New("-pin must be the base64 form of a SHA-256")
		}
	}
	if c.source != "" {
		if srv.Client.Source, err = netip.ParseAddr(c.source); err != nil {
			return srv, fmt.Errorf("-source: %w", err)
		}
	}
	switch {
	case c.v4 && c.v6:
		return srv, errors.New("-4 and -6 cannot be combined")
	case c.v4:
		srv.Client.Family = "4"
	case c.v6:
		srv.Client.Family = "6"
	}
	return srv, nil
}

// SystemServer is the first nameserver of /etc/resolv.conf. The others, that a program
// would only ask when the first one does not answer, are in others.
func SystemServer() (first string, others []string, err error) {
	const file = "/etc/resolv.conf"
	data, err := os.ReadFile(file)
	if err != nil {
		return "", nil, fmt.Errorf("no server given and the system's is unknown: %w", err)
	}
	all := nameservers(string(data))
	if len(all) == 0 {
		return "", nil, fmt.Errorf("no server given and %s has none", file)
	}
	return all[0], all[1:], nil
}

func nameservers(conf string) []string {
	var out []string
	for _, line := range strings.Split(conf, "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" && !slices.Contains(out, f[1]) {
			out = append(out, f[1])
		}
	}
	return out
}

// NotAsked says that only the first server of the system was used.
func NotAsked(first string, others []string) string {
	return fmt.Sprintf("only %s was asked: the system also has %s, not tested", first, strings.Join(others, ", "))
}

// ReadLines returns the lines of a file, or of stdin for "-".
func ReadLines(path string) ([]string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	return strings.Split(string(data), "\n"), err
}
