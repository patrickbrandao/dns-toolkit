package client

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ParseServer splits "host", "host:port", "[v6]:port", "[v6]" or plain IPv6 into host
// and port, using defPort when s has none.
func ParseServer(s string, defPort int) (string, int, error) {
	if s == "" {
		return "", 0, fmt.Errorf("empty server")
	}
	host, port := s, defPort
	if h, portStr, err := net.SplitHostPort(s); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", s)
		}
		host, port = h, p
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	if host == "" {
		return "", 0, fmt.Errorf("no server in %q", s)
	}
	if _, err := netip.ParseAddr(host); err != nil && strings.ContainsAny(host, ":[]/ \t") {
		return "", 0, fmt.Errorf("invalid server %q", s)
	}
	return host, port, nil
}

// DoHURL is the conventional DoH endpoint of a server (RFC 8484) on port.
func DoHURL(server string, port int) string {
	return "https://" + net.JoinHostPort(server, strconv.Itoa(port)) + "/dns-query"
}
