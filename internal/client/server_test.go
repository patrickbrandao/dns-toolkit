package client

import "testing"

func TestParseServer(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port int
	}{
		"192.0.2.1": {"192.0.2.1", 53}, "192.0.2.1:54": {"192.0.2.1", 54}, "ns.example": {"ns.example", 53}, "ns.example:54": {"ns.example", 54},
		"2001:db8::1": {"2001:db8::1", 53}, "[2001:db8::1]": {"2001:db8::1", 53}, "[2001:db8::1]:54": {"2001:db8::1", 54}, "fe80::1%lo0": {"fe80::1%lo0", 53},
	} {
		if host, port, err := ParseServer(in, 53); err != nil || host != want.host || port != want.port {
			t.Errorf("%q: %q, %d, %v", in, host, port, err)
		}
	}
	for _, in := range []string{"", ":53", "[]", "ns.example:", "ns.example:0", "ns.example:dns", "192.0.2.1:53:53", "[2001:db8::1", "2001:db8::zz", "https://ns.example", "a b"} {
		if host, port, err := ParseServer(in, 53); err == nil {
			t.Errorf("%q accepted as %q, %d", in, host, port)
		}
	}
}
