// Command dns-mock runs a local DNS server (UDP/TCP/DoT/DoH) with a small
// fixture zone. It lets you exercise the other tools without internet access.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/version"
)

const prog = "dns-mock"

func main() { os.Exit(run(os.Args[1:])) }

// run serves until interrupted and returns the process exit code.
func run(args []string) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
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
	if err == nil && *lab && *fault != "" {
		err = fmt.Errorf("-fault does not apply to -lab, whose zones have their own defects")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if *lab {
		return runLab(*udpPort)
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

	fmt.Printf("mockdns zone %s\n", srv.Zone)
	if *fault != "" {
		fmt.Printf("  faults: %s\n", *fault)
	}
	if srv.UDPAddr != "" {
		fmt.Printf("  UDP: %s\n", srv.UDPAddr)
	}
	if srv.TCPAddr != "" {
		fmt.Printf("  TCP: %s\n", srv.TCPAddr)
	}
	if srv.DoTAddr != "" {
		fmt.Printf("  DoT: %s\n", srv.DoTAddr)
	}
	if srv.DoHAddr != "" {
		fmt.Printf("  DoH: https://%s/dns-query\n", srv.DoHAddr)
	}
	fmt.Println("\nexample:")
	if srv.UDPAddr != "" {
		_, port, _ := splitAddr(srv.UDPAddr)
		tlsPort := "853"
		if srv.DoTAddr != "" {
			_, p, _ := splitAddr(srv.DoTAddr)
			tlsPort = p
		}
		args := []string{"-insecure", "-port", port, "-tls-port", tlsPort}
		if srv.DoHAddr != "" {
			args = append(args, "-doh-url", "https://"+srv.DoHAddr+"/dns-query")
		}
		args = append(args, *host, srv.Zone)
		fmt.Printf("  dns-compliance %s\n", strings.Join(args, " "))
	}
	fmt.Println("\nCtrl-C to stop")

	waitSignal()
	return 0
}

// runLab serves the delegation lab, which needs one address per server.
func runLab(port int) int {
	if port == 0 {
		port = 5533
	}
	servers, err := mockdns.StartLab(port)
	if err != nil {
		fmt.Fprintln(os.Stderr, prog+":", err)
		fmt.Fprintln(os.Stderr, "The lab needs several 127.x addresses. Linux has them all; on macOS, run it in Docker.")
		return 1
	}
	fmt.Println("delegation lab; root server on", servers[0].UDPAddr)
	for _, s := range servers {
		defer s.Stop()
		fmt.Println("  server:", s.UDPAddr)
	}
	fmt.Println("\nzones:")
	fmt.Println("  good.test plain.test lame.test dead.test stale.test mismatch.test single.test noglue.test")
	fmt.Println("  badds.test expired.test open.test outside.test loop.test alias.test forged.test")
	fmt.Println("\nanchor:", mockdns.LabAnchor())
	fmt.Printf("\nexample:\n  dns-delegation -root %s -port %d lame.test\n\nCtrl-C to stop\n", mockdns.LabRoot, port)
	waitSignal()
	return 0
}

func waitSignal() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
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
