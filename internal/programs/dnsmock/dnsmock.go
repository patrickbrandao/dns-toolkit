// Package dnsmock is the program dns-mock. It is a package so that dns-mcp can run it too.
package dnsmock

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/version"
)

const prog = "dns-mock"

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args) }

// run serves until interrupted and returns the process exit code.
func run(args []string) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	out := cli.OutputFlags(fs, os.Stdout)
	var (
		host    = fs.String("host", "127.0.0.1", "listen address")
		zone    = fs.String("zone", "example.test", "fixture zone")
		noUDP   = fs.Bool("no-udp", false, "disable UDP")
		noTCP   = fs.Bool("no-tcp", false, "disable TCP")
		noDoT   = fs.Bool("no-dot", false, "disable DNS-over-TLS")
		noDoH   = fs.Bool("no-doh", false, "disable DNS-over-HTTPS")
		udpPort = fs.Int("port", 0, "UDP listen port (0 = ephemeral)")
		tcpPort = fs.Int("tcp-port", 0, "TCP listen port (0 = ephemeral)")
		tlsPort = fs.Int("tls-port", 0, "DoT listen port (0 = ephemeral)")
		dohPort = fs.Int("doh-port", 0, "DoH listen port (0 = ephemeral)")
		roll    = fs.Bool("root-rollover", false, "with -lab, a root with a new key and the old one revoked, as that of the Internet from 11 January 2027")
		lab     = fs.Bool("lab", false, "serve the delegation lab instead: root, TLD and zones on 127.0.0.1, 127.0.0.2, 127.0.1.1, ...")
		fault   = fs.String("fault", "", "comma-separated ways to misbehave, listed below")
		certOut = fs.String("cert-out", "", "write the self-signed certificate PEM here")
		showVer = fs.Bool("version", false, "print version and exit")
		keyOut  = fs.String("key-out", "", "write the private key PEM here")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "%s %s — local DNS server for tests\n\nUsage:\n  %[1]s [flags]\n\nFlags:\n", prog, version.Version)
		fs.PrintDefaults()
		fmt.Fprintln(fs.Output(), "\nFaults, for -fault:")
		for _, f := range mockdns.FaultNames {
			fmt.Fprintf(fs.Output(), "  %-17s %s\n", f[0], f[1])
		}
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *showVer {
		fmt.Printf("%s %s\n", prog, version.Version)
		return 0
	}

	faults, err := mockdns.ParseFaults(*fault)
	if err == nil && *roll && !*lab {
		err = fmt.Errorf("-root-rollover needs -lab")
	}
	if err == nil && *lab && *fault != "" {
		err = fmt.Errorf("-fault does not apply to -lab, whose zones have their own defects")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if *lab {
		return runLab(out, *udpPort, *roll)
	}

	srv, err := mockdns.Start(mockdns.Options{
		Host:    *host,
		Zone:    *zone,
		UDP:     !*noUDP,
		TCP:     !*noTCP,
		DoT:     !*noDoT,
		DoH:     !*noDoH,
		UDPPort: *udpPort,
		TCPPort: *tcpPort,
		DoTPort: *tlsPort,
		DoHPort: *dohPort,
		Faults:  faults,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, prog+":", err)
		return 1
	}
	defer srv.Stop()

	if *certOut != "" {
		if err := os.WriteFile(*certOut, srv.CertPEM, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, prog+": write cert:", err)
			return 1
		}
	}
	if *keyOut != "" {
		if err := os.WriteFile(*keyOut, srv.KeyPEM, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, prog+": write key:", err)
			return 1
		}
	}

	info := started{Tool: version.Version, Zone: srv.Zone, Faults: *fault, UDP: srv.UDPAddr, TCP: srv.TCPAddr, DoT: srv.DoTAddr}
	if srv.DoHAddr != "" {
		info.DoH = "https://" + srv.DoHAddr + "/dns-query"
	}
	if srv.UDPAddr != "" {
		_, port, _ := splitAddr(srv.UDPAddr)
		tlsPort := "853"
		if srv.DoTAddr != "" {
			_, p, _ := splitAddr(srv.DoTAddr)
			tlsPort = p
		}
		args := []string{"dns-compliance", "-insecure", "-port", port, "-tls-port", tlsPort}
		if info.DoH != "" {
			args = append(args, "-doh-url", info.DoH)
		}
		info.Example = strings.Join(append(args, *host, srv.Zone), " ")
	}
	if out.JSON() {
		if err := out.WriteJSON(info); err != nil {
			fmt.Fprintln(os.Stderr, prog+": writing JSON:", err)
			return 1
		}
	} else {
		info.print(out)
	}

	waitSignal()
	return 0
}

// started tells where the server listens.
type started struct {
	Tool    string `json:"tool_version"`
	Zone    string `json:"zone"`
	Faults  string `json:"faults,omitempty"`
	UDP     string `json:"udp,omitempty"`
	TCP     string `json:"tcp,omitempty"`
	DoT     string `json:"dot,omitempty"`
	DoH     string `json:"doh,omitempty"`
	Example string `json:"example,omitempty"`
}

func (s started) print(out *cli.Output) {
	p := out.UI()
	fmt.Fprintf(out.Out, "mockdns zone %s\n", p.Name(s.Zone))
	for _, l := range [][2]string{{"faults", s.Faults}, {"UDP", s.UDP}, {"TCP", s.TCP}, {"DoT", s.DoT}, {"DoH", s.DoH}} {
		if l[1] != "" {
			fmt.Fprintf(out.Out, "  %s %s\n", p.Dim(l[0]+":"), l[1])
		}
	}
	fmt.Fprintln(out.Out, "\n"+p.Title("example:"))
	if s.Example != "" {
		fmt.Fprintln(out.Out, "  "+s.Example)
	}
	fmt.Fprintln(out.Out, "\n"+p.Dim("Ctrl-C to stop"))
}

var labZones = []string{"good.test", "plain.test", "lame.test", "dead.test", "stale.test", "mismatch.test", "single.test", "noglue.test",
	"badds.test", "expired.test", "open.test", "outside.test", "loop.test", "sibling.test", "alias.test", "forged.test", "badnsec.test"}

// runLab serves the delegation lab, which needs one address per server.
func runLab(out *cli.Output, port int, rollover bool) int {
	if port == 0 {
		port = 5533
	}
	lab, anchors := mockdns.Lab(), []string{mockdns.LabAnchor()}
	if rollover {
		lab, anchors = mockdns.LabRollover(), append(anchors, mockdns.LabNewAnchor())
	}
	servers, err := mockdns.StartLab(lab, port)
	if err != nil {
		fmt.Fprintln(os.Stderr, prog+":", err)
		fmt.Fprintln(os.Stderr, "The lab needs several 127.x addresses. Linux has them all; on macOS, run it in Docker.")
		return 1
	}
	var addrs []string
	for _, s := range servers {
		defer s.Stop()
		addrs = append(addrs, s.UDPAddr)
	}
	example := fmt.Sprintf("dns-delegation -root %s -port %d lame.test", mockdns.LabRoot, port)
	if out.JSON() {
		err = out.WriteJSON(struct {
			Tool    string   `json:"tool_version"`
			Servers []string `json:"servers"` // the first one is the root
			Zones   []string `json:"zones"`
			Anchor  string   `json:"anchor"`
			Example string   `json:"example"`
		}{version.Version, addrs, labZones, strings.Join(anchors, "\n"), example}, "servers", "zones")
		if err != nil {
			fmt.Fprintln(os.Stderr, prog+": writing JSON:", err)
			return 1
		}
	} else {
		w, p := out.Out, out.UI()
		fmt.Fprintln(w, "delegation lab; root server on", p.Name(addrs[0]))
		for _, a := range addrs {
			fmt.Fprintln(w, "  "+p.Dim("server:"), a)
		}
		fmt.Fprintln(w, "\n"+p.Title("zones:"))
		half := (len(labZones) + 1) / 2
		fmt.Fprintln(w, "  "+strings.Join(labZones[:half], " "))
		fmt.Fprintln(w, "  "+strings.Join(labZones[half:], " "))
		fmt.Fprintln(w)
		for _, a := range anchors {
			fmt.Fprintln(w, p.Title("anchor:"), a)
		}
		fmt.Fprintf(w, "\n%s\n  %s\n\n%s\n", p.Title("example:"), example, p.Dim("Ctrl-C to stop"))
	}
	waitSignal()
	return 0
}

func waitSignal() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	signal.Stop(sig) // a second Ctrl-C ends the program at once
}

func splitAddr(addr string) (string, string, error) {
	// addr is host:port; IPv6 hosts are bracketed by net.JoinHostPort.
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			port := addr[i+1:]
			if _, err := strconv.Atoi(port); err == nil {
				return addr[:i], port, nil
			}
			break
		}
	}
	return addr, "", fmt.Errorf("no port in %q", addr)
}
