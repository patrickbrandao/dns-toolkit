// Command dnsmock runs a local DNS server (UDP/TCP/DoT/DoH) with a small
// fixture zone. It lets you exercise dnscompliance without internet access.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"dnscompliance/internal/mockdns"
)

func main() {
	var (
		host    = flag.String("host", "127.0.0.1", "listen address")
		zone    = flag.String("zone", "example.test", "fixture zone")
		noUDP   = flag.Bool("no-udp", false, "disable UDP")
		noTCP   = flag.Bool("no-tcp", false, "disable TCP")
		noDoT   = flag.Bool("no-dot", false, "disable DNS-over-TLS")
		noDoH   = flag.Bool("no-doh", false, "disable DNS-over-HTTPS")
		udpPort = flag.Int("port", 0, "UDP listen port (0 = ephemeral)")
		tcpPort = flag.Int("tcp-port", 0, "TCP listen port (0 = ephemeral)")
		tlsPort = flag.Int("tls-port", 0, "DoT listen port (0 = ephemeral)")
		dohPort = flag.Int("doh-port", 0, "DoH listen port (0 = ephemeral)")
		certOut = flag.String("cert-out", "", "write the self-signed certificate PEM here")
		keyOut  = flag.String("key-out", "", "write the private key PEM here")
	)
	flag.Parse()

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
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsmock:", err)
		os.Exit(1)
	}
	defer srv.Stop()

	if *certOut != "" {
		if err := os.WriteFile(*certOut, srv.CertPEM, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "dnsmock: write cert:", err)
			os.Exit(1)
		}
	}
	if *keyOut != "" {
		if err := os.WriteFile(*keyOut, srv.KeyPEM, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "dnsmock: write key:", err)
			os.Exit(1)
		}
	}

	fmt.Printf("mockdns zone %s\n", srv.Zone)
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
		fmt.Printf("  go run ./cmd/dnscompliance %s\n", strings.Join(args, " "))
	}
	fmt.Println("\nCtrl-C to stop")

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
