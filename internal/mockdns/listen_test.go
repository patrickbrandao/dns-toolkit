package mockdns

import (
	"errors"
	"net"
	"testing"
)

// A port that is free for UDP may be in use for TCP.
func TestListenTriesAnotherPort(t *testing.T) {
	busy := errors.New("address already in use")
	try := func(opts Options, failures int) (tried []string, err error) {
		opts.Host, opts.UDP, opts.TCP = "127.0.0.1", true, true
		conn, ln, err := listen(opts, func(network, addr string) (net.Listener, error) {
			tried = append(tried, addr)
			if len(tried) <= failures {
				return nil, busy
			}
			return net.Listen(network, addr)
		})
		if err == nil {
			defer conn.Close()
			defer ln.Close()
			if conn.LocalAddr().String() != ln.Addr().String() {
				t.Errorf("UDP on %s, TCP on %s", conn.LocalAddr(), ln.Addr())
			}
		}
		return tried, err
	}
	tried, err := try(Options{}, 3)
	if err != nil || len(tried) < 4 {
		t.Fatalf("tried %q: %v", tried, err)
	}
	seen := map[string]bool{}
	for _, a := range tried {
		if seen[a] {
			t.Errorf("%s was tried twice", a)
		}
		seen[a] = true
	}
	if tried, err := try(Options{}, 1000); !errors.Is(err, busy) || len(tried) != 20 {
		t.Errorf("always busy: %d attempts, %v", len(tried), err)
	}
	// A port that was asked for is not exchanged for another.
	if tried, err := try(Options{TCPPort: 53}, 1); !errors.Is(err, busy) || len(tried) != 1 {
		t.Errorf("fixed port: tried %q, %v", tried, err)
	}
}
