// Package valkey is a small client of Valkey, enough for a cache: it reads and writes
// values that expire. Redis speaks the same protocol (RESP2).
package valkey

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxValue bounds what is read as one value.
const maxValue = 16 << 20

// ErrBusy is returned while the server is left alone after a failure.
var ErrBusy = errors.New("valkey: the server failed a moment ago")

// Client is a client of one server. Its methods may be called at the same time.
type Client struct {
	network, addr string
	user, pass    string
	db            int
	tls           *tls.Config
	timeout       time.Duration

	idle chan *conn
	down chan time.Time // holds one value: until when the server is left alone
}

type conn struct {
	net.Conn
	r *bufio.Reader
}

// New reads an address: valkey://[user:password@]host[:port][/database], valkeys://
// for TLS, or unix:///path. redis:// and rediss:// mean the same. It does not connect.
func New(address string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("valkey: the address is not a valid URL") // err would show the password
	}
	c := &Client{network: "tcp", timeout: timeout, idle: make(chan *conn, 8), down: make(chan time.Time, 1)}
	c.down <- time.Time{}
	c.user = u.User.Username()
	c.pass, _ = u.User.Password()
	if c.pass == "" { // valkey://secret@host
		c.user, c.pass = "", c.user
	}
	switch u.Scheme {
	case "unix":
		c.network, c.addr = "unix", u.Path
		if c.addr == "" {
			return nil, errors.New("valkey: unix:// needs the path of the socket")
		}
		return c, nil
	case "valkey", "redis":
	case "valkeys", "rediss":
		c.tls = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	default:
		return nil, fmt.Errorf("valkey: the address starts with valkey://, valkeys:// or unix://, not %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("valkey: the address has no host")
	}
	port := u.Port()
	if port == "" {
		port = "6379"
	}
	c.addr = net.JoinHostPort(u.Hostname(), port)
	if db := strings.Trim(u.Path, "/"); db != "" {
		if c.db, err = strconv.Atoi(db); err != nil || c.db < 0 {
			return nil, fmt.Errorf("valkey: %q is not the number of a database", db)
		}
	}
	return c, nil
}

// Addr is where the server is, without the password.
func (c *Client) Addr() string { return c.addr }

// Get returns a value. ok is false when there is none.
func (c *Client) Get(ctx context.Context, key string) (value []byte, ok bool, err error) {
	value, err = c.do(ctx, "GET", key)
	return value, value != nil, err
}

// Set writes a value that expires.
func (c *Client) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	ms := ttl.Milliseconds()
	if ms < 1 {
		return nil
	}
	_, err := c.do(ctx, "SET", key, string(value), "PX", strconv.FormatInt(ms, 10))
	return err
}

// Ping asks whether the server is well.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.do(ctx, "PING")
	return err
}

// Close ends the idle connections.
func (c *Client) Close() {
	for {
		select {
		case k := <-c.idle:
			k.Close()
		default:
			return
		}
	}
}

// serverError is what the server answered. The connection is still good.
type serverError string

func (e serverError) Error() string { return "valkey: " + string(e) }

func (c *Client) do(ctx context.Context, args ...string) ([]byte, error) {
	until := <-c.down
	c.down <- until
	if time.Now().Before(until) {
		return nil, ErrBusy
	}
	// An idle connection may have been closed by the server, so a failure on one is
	// tried again on a new one.
	select {
	case k := <-c.idle:
		v, err := c.exchange(ctx, k, args)
		var said serverError
		if err == nil || errors.As(err, &said) || ctx.Err() != nil {
			return v, err
		}
	default:
	}
	k, err := c.dial(ctx)
	if err == nil {
		var v []byte
		v, err = c.exchange(ctx, k, args)
		var said serverError
		if err == nil || errors.As(err, &said) {
			return v, err
		}
	}
	if ctx.Err() == nil {
		<-c.down
		c.down <- time.Now().Add(5 * time.Second)
	}
	return nil, err
}

func (c *Client) dial(ctx context.Context) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var d net.Dialer
	nc, err := d.DialContext(ctx, c.network, c.addr)
	if err != nil {
		return nil, fmt.Errorf("valkey: %w", err)
	}
	if c.tls != nil {
		t := tls.Client(nc, c.tls)
		if err := t.HandshakeContext(ctx); err != nil {
			nc.Close()
			return nil, fmt.Errorf("valkey: %w", err)
		}
		nc = t
	}
	k := &conn{nc, bufio.NewReader(nc)}
	var setup [][]string
	switch {
	case c.pass != "" && c.user != "":
		setup = append(setup, []string{"AUTH", c.user, c.pass})
	case c.pass != "":
		setup = append(setup, []string{"AUTH", c.pass})
	}
	if c.db != 0 {
		setup = append(setup, []string{"SELECT", strconv.Itoa(c.db)})
	}
	_ = k.SetDeadline(time.Now().Add(c.timeout))
	for _, args := range setup {
		if _, err := k.exchange(args); err != nil {
			k.Close()
			// Wrapped as text: with a wrong password the connection is of no use.
			return nil, errors.New(err.Error())
		}
	}
	return k, nil
}

// exchange sends a command, and keeps the connection if it is still good.
func (c *Client) exchange(ctx context.Context, k *conn, args []string) ([]byte, error) {
	deadline := time.Now().Add(c.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = k.SetDeadline(deadline)
	v, err := k.exchange(args)
	var said serverError
	if err != nil && !errors.As(err, &said) {
		k.Close()
		return nil, fmt.Errorf("valkey: %w", err)
	}
	select {
	case c.idle <- k:
	default:
		k.Close()
	}
	return v, err
}

func (k *conn) exchange(args []string) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(k, b.String()); err != nil {
		return nil, err
	}
	line, err := k.r.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	s := strings.TrimSuffix(string(line), "\r\n")
	if s == "" {
		return nil, errors.New("an empty answer")
	}
	switch s[0] {
	case '+', ':':
		return []byte(s[1:]), nil
	case '-':
		return nil, serverError(s[1:])
	case '$':
		n, err := strconv.Atoi(s[1:])
		if err != nil || n > maxValue {
			return nil, errors.New("a value of a wrong size")
		}
		if n < 0 {
			return nil, nil
		}
		v := make([]byte, n+2)
		if _, err := io.ReadFull(k.r, v); err != nil {
			return nil, err
		}
		return v[:n:n], nil
	}
	return nil, errors.New("an answer that is not understood")
}
