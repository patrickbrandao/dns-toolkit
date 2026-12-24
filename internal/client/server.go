package client

import (
	"fmt"
	"net"
	"strconv"
)

// ParseServer splits "host", "host:port", "[v6]:port" or plain IPv6 into host
// and port, using defPort when s has none.
func ParseServer(s string, defPort int) (string, int, error) {
	if s == "" {
		return "", 0, fmt.Errorf("empty server")
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", s)
		}
		return host, p, nil
	}
	return s, defPort, nil
}

// DoHURL is the conventional DoH endpoint of a server (RFC 8484) on port.
func DoHURL(server string, port int) string {
	return "https://" + net.JoinHostPort(server, strconv.Itoa(port)) + "/dns-query"
}
