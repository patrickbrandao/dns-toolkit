// Package monitorapi is the read-only HTTP API of a running monitor, and its
// client. It exists for programs that cannot probe all the time themselves,
// such as mobile apps. It never exposes the notification settings.
package monitorapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"dnstoolkit/internal/monitor"
)

// statusPath is versioned: incompatible changes need a new path.
const statusPath = "/v1/status"

// MaxEvents is how many recent events a Status carries.
const MaxEvents = 100

const minToken = 16

// Status is the answer of GET /v1/status.
type Status struct {
	Version string                 `json:"version"` // of the monitor
	Sensors []monitor.SensorStatus `json:"sensors"`
	Events  []monitor.Event        `json:"events"` // newest first
}

// Config enables the API.
type Config struct {
	Listen string `json:"listen"` // host:port, or :port for every interface
	Token  string `json:"token"`  // sent by clients as "Authorization: Bearer"
	// TLSCert and TLSKey are PEM files. Without them the API is plain HTTP.
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
}

func (c Config) validate() error {
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf(`api: listen must be host:port or :port, not %q`, c.Listen)
	}
	if len(c.Token) < minToken {
		return fmt.Errorf("api: a token of at least %d characters is required", minToken)
	}
	if strings.ContainsFunc(c.Token, func(r rune) bool { return r < 33 || r > 126 }) {
		return errors.New("api: the token must use printable ASCII characters, without spaces")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("api: tls_cert and tls_key must be set together")
	}
	return nil
}

// Exposed reports whether the token could be read on the network: plain HTTP
// on an address other than loopback.
func (c Config) Exposed() bool {
	host, _, _ := net.SplitHostPort(c.Listen)
	ip := net.ParseIP(host)
	return c.TLSCert == "" && host != "localhost" && (ip == nil || !ip.IsLoopback())
}

// Open validates c and opens its address, so that errors appear at startup.
func (c Config) Open() (net.Listener, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	load := func() (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		return &cert, err
	}
	if c.TLSCert != "" {
		if _, err := load(); err != nil {
			return nil, fmt.Errorf("api: %w", err)
		}
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	if c.TLSCert == "" {
		return ln, nil
	}
	return tls.NewListener(ln, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// Read again at every handshake: a renewed certificate needs no restart.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return load() },
	}), nil
}

// Serve answers on ln until ctx ends.
func Serve(ctx context.Context, ln net.Listener, token string, status func() Status) error {
	srv := &http.Server{
		Handler:           Handler(token, status),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	stop := context.AfterFunc(ctx, func() {
		grace, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(grace) != nil {
			srv.Close()
		}
	})
	defer stop()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Handler serves status to clients that present token.
func Handler(token string, status func() Status) http.Handler {
	want := sha256.Sum256([]byte(token))
	mux := http.NewServeMux()
	mux.HandleFunc(statusPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		sent, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(sent))
		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := json.Marshal(status())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(body, '\n'))
	})
	return mux
}
