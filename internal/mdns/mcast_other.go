//go:build !unix

package mdns

import "net"

// multicastFrom leaves the choice of the interface to the system.
func multicastFrom(*net.UDPConn, [4]byte) error { return nil }
