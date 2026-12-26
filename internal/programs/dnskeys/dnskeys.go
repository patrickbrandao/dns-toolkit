// Package dnskeys is the program dns-keys. It is a package so that dns-mcp can run it too.
package dnskeys

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/keys"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/validate"
	"dnstoolkit/internal/version"
)

const prog = "dns-keys"

const usage = `
  %s [flags] <zone>                          DNSKEY, DS, CDS and signatures
  %s [flags] -dir <directory> <zone>         also the dates of the K*.key files
  %s [flags] -file <file> [-file <file>]     DS records of the keys in files
  %s [flags] -nsec3hash "<salt> <iterations>" <name> [name...]

  Asks every authoritative server, from the root, or a resolver with -server.
  Private keys are never read.

Examples:
  %s example.com
  %s .                                      # compares the root with its anchor
  %s -dir /var/lib/bind -period 180d -offline example.com
  %s -file Kexample.com.+013+12345.key
  %s -nsec3hash "- 0" www.example.com
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// run returns 0 when the keys could be read, whatever the findings; 1 when
// they could not, or with -strict on any finding; and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "DNSSEC keys, DS records and trust anchors", usage, stdout, stderr)
	a.StrictFlag()
	conn := a.ConnFlags(3 * time.Second)
	var files cli.List
	a.Var(&files, "file", "file with DNSKEY records to describe without using the network; may be repeated")
	var (
		server  = a.String("server", "", "resolver to ask instead of the authoritative servers")
		anchor  = a.String("anchor", "", "file with trust anchors to compare the keys with (default for the root: IANA's keys)")
		roots   = a.String("root", "", "comma-separated root server addresses (default: the Internet root)")
		port    = a.Int("port", 53, "port of every authoritative server, for labs")
		dir     = a.String("dir", "", "directory with the K*.key files of the zone")
		period  = a.String("period", "90d", "how far ahead the files of -dir must cover")
		offline = a.Bool("offline", false, "with -dir, look only at the files")
		digests = a.String("digests", "2,4", "digest types of the DS records to print: 1, 2 or 4")
		maxTime = a.Duration("max-time", 10*time.Minute, "time limit for all the questions of the run")
		n3      = a.String("nsec3hash", "", `print the NSEC3 hashes of names, with "salt iterations"; "-" is no salt`)
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	if *maxTime <= 0 {
		return a.Fail("-max-time must be positive")
	}
	if *n3 != "" {
		return hashes(a, *n3)
	}
	var types []uint8
	for _, d := range strings.Split(*digests, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(d), 10, 8)
		if _, ok := dnsmsg.DSDigest(".", make([]byte, 5), uint8(n)); err != nil || !ok {
			return a.Fail("digest type %q is not 1, 2 or 4", d)
		}
		types = append(types, uint8(n))
	}
	if len(files) > 0 {
		if a.NArg() > 0 || *dir != "" {
			return a.Fail("-file does not go with a zone or -dir")
		}
		return describe(a, files, types)
	}
	if a.NArg() != 1 {
		return a.Fail("need a zone (see -h)")
	}
	zone := a.Arg(0)
	if zone != "." {
		var err error
		if zone, err = dnsmsg.SanitizeName(zone); err != nil {
			return a.Fail("invalid zone %q: %v", a.Arg(0), err)
		}
	}
	zone = dnsmsg.LowerName(zone)
	cfg := keys.Config{Zone: zone, Limit: iterate.NewLimit(*maxTime)}
	a.Visit(func(f *flag.Flag) {
		if f.Name == "digests" {
			cfg.Digests = types
		}
	})
	secs, err := dnsmsg.ParsePeriod(*period)
	if err != nil {
		return a.Fail("-period: %v", err)
	}
	cfg.Period = time.Duration(secs) * time.Second
	if *dir != "" {
		if cfg.Files, err = keys.ReadDir(*dir, zone); err != nil {
			return a.Fail("%v", err)
		}
	}
	if *offline {
		if *dir == "" {
			return a.Fail("-offline needs -dir")
		}
	} else {
		if *port < 1 || *port > 65535 || conn.Timeout <= 0 {
			return a.Fail("the port or the timeout is invalid")
		}
		if *anchor != "" {
			anchors, err := validate.LoadAnchors(*anchor)
			if err != nil {
				return a.Fail("%v", err)
			}
			for i := range anchors {
				if anchors[i].Zone == zone {
					cfg.Anchor = &anchors[i]
				}
			}
			if cfg.Anchor == nil {
				return a.Fail("%s has no anchor for %s", *anchor, dnsmsg.Dotted(zone))
			}
		} else if zone == "." {
			root := validate.RootAnchor()
			cfg.Anchor = &root
		}
		if *server != "" {
			if *roots != "" {
				return a.Fail("-root cannot be combined with -server")
			}
			srv, err := conn.Server(*server)
			if err != nil {
				return a.Fail("%v", err)
			}
			cfg.Ask = keys.Resolver(srv)
		} else {
			rootServers, err := iterate.ParseRoots(*roots)
			if err != nil {
				return a.Fail("%v", err)
			}
			cfg.Ask = keys.Authoritative(&iterate.Walker{Roots: rootServers, Exchange: cfg.Limit.Exchanger(iterate.NetExchanger(*port, conn.Timeout)), IPv6: iterate.UseIPv6(*roots)})
		}
	}
	r, out := keys.Run(cfg)
	if a.JSON() {
		return a.ReportWith(r, map[string]any{"keys": out.Keys, "parent_ds": out.DS, "files": fileViews(cfg.Files, cfg.Digests...)})
	}
	code := a.Report(r)
	for _, k := range out.Keys {
		var marks []string
		for _, m := range []struct {
			on   bool
			text string
		}{{k.InParent, "DS in the parent"}, {k.Signs, "signs the key set"}, {k.Revoked, "revoked"}} {
			if m.on {
				marks = append(marks, m.text)
			}
		}
		fmt.Fprintf(stdout, "  %s  %s, %d bits  %s\n", a.UI().Name(fmt.Sprintf("%s %5d", k.Role, k.Tag)), k.Algorithm, k.Bits, strings.Join(marks, ", "))
		if k.Role == "KSK" && !k.Revoked && zone != "." {
			for _, ds := range k.DS {
				fmt.Fprintf(stdout, "       %s IN DS %s\n", dnsmsg.Dotted(zone), ds)
			}
		}
	}
	for _, f := range fileViews(cfg.Files, cfg.Digests...) {
		printFile(stdout, a.UI(), f)
	}
	return code
}

type fileView struct {
	Path      string            `json:"path"`
	Zone      string            `json:"zone"`
	Tag       uint16            `json:"tag"`
	Role      string            `json:"role"`
	Algorithm string            `json:"algorithm"`
	Bits      int               `json:"bits"`
	State     string            `json:"state"`
	Dates     map[string]string `json:"dates,omitempty"`
	DS        []string          `json:"ds,omitempty"`
	Problem   string            `json:"problem,omitempty"`
}

func fileViews(files []keys.File, digests ...uint8) []fileView {
	out := []fileView{}
	for _, f := range files {
		v := fileView{Path: f.Path, Zone: dnsmsg.Dotted(f.Zone), Tag: f.Key.Tag, Role: keys.Role(f.Key), Algorithm: dnsmsg.AlgorithmName(f.Key.Algorithm),
			Bits: f.Key.Bits(), State: f.State(time.Now()), Dates: map[string]string{}, Problem: validate.WeakKey(f.Key)}
		for name, t := range map[string]time.Time{"publish": f.Publish, "activate": f.Activate, "revoke": f.Revoke, "inactive": f.Inactive, "delete": f.Delete} {
			if !t.IsZero() {
				v.Dates[name] = t.Format(time.RFC3339)
			}
		}
		if len(digests) > 0 {
			v.DS = keys.DS(f.Zone, f.Key, digests...)
		}
		out = append(out, v)
	}
	return out
}

func printFile(w io.Writer, p *ui.Printer, f fileView) {
	fmt.Fprintf(w, "  %s  %s, %d bits  %s  %s\n", p.Name(fmt.Sprintf("%s %5d", f.Role, f.Tag)), f.Algorithm, f.Bits, f.State, p.Dim(f.Path))
	for _, name := range []string{"publish", "activate", "inactive", "revoke", "delete"} {
		if d := f.Dates[name]; d != "" {
			fmt.Fprintf(w, "       %-9s %s\n", name, d)
		}
	}
	for _, ds := range f.DS {
		fmt.Fprintf(w, "       %s IN DS %s\n", f.Zone, ds)
	}
	if f.Problem != "" {
		fmt.Fprintln(w, "       "+p.Mark(report.StatusWarn, f.Problem))
	}
}

func describe(a *cli.App, paths []string, digests []uint8) int {
	var all []keys.File
	for _, p := range paths {
		files, err := keys.ReadFile(p)
		if err != nil {
			return a.Fail("%v", err)
		}
		all = append(all, files...)
	}
	views := fileViews(all, digests...)
	if a.JSON() {
		if !a.WriteJSON(map[string]any{"tool_version": version.Version, "files": views}, "files") {
			return 1
		}
		return 0
	}
	for _, f := range views {
		fmt.Fprintln(a.Out, a.UI().Title(f.Zone))
		printFile(a.Out, a.UI(), f)
	}
	return 0
}

func hashes(a *cli.App, params string) int {
	f := strings.Fields(params)
	if len(f) != 2 || a.NArg() == 0 {
		return a.Fail(`-nsec3hash needs "salt iterations" and at least one name`)
	}
	salt, err := hex.DecodeString(strings.TrimPrefix(f[0], "-"))
	n, nerr := strconv.ParseUint(f[1], 10, 16)
	if err != nil || nerr != nil || len(salt) > 255 || n > dnssec.MaxIterations {
		return a.Fail("the salt is hexadecimal and the iterations go from 0 to %d", dnssec.MaxIterations)
	}
	type hash struct {
		Name string `json:"name"`
		Hash string `json:"hash"`
	}
	var out []hash
	for _, name := range a.Args() {
		h, err := dnssec.NSEC3Hash(name, salt, uint16(n))
		if err != nil {
			return a.Fail("%s: %v", name, err)
		}
		out = append(out, hash{dnsmsg.Dotted(dnsmsg.LowerName(name)), dnsmsg.Base32Hex(h)})
	}
	if a.JSON() {
		if !a.WriteJSON(map[string]any{"tool_version": version.Version, "salt": f[0], "iterations": n, "hashes": out}, "hashes") {
			return 1
		}
		return 0
	}
	for _, h := range out {
		fmt.Fprintln(a.Out, h.Hash, a.UI().Name(h.Name))
	}
	return 0
}
