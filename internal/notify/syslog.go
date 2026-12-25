package notify

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dnstoolkit/internal/monitor"
)

// SyslogConfig selects a syslog receiver. The protocol is implemented here
// because log/syslog does not exist on Windows.
type SyslogConfig struct {
	// Address is "local" (the system's socket), "udp://host[:514]",
	// "tcp://host[:514]" or "unix:///path".
	Address  string `json:"address"`
	Facility string `json:"facility,omitempty"` // default daemon
	Tag      string `json:"tag,omitempty"`      // default: the program name
}

var facilities = map[string]int{
	"user": 1, "daemon": 3, "syslog": 5, "local0": 16, "local1": 17, "local2": 18,
	"local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// Severities (RFC 5424 §6.2.1).
const (
	severityError  = 3
	severityNotice = 5
)

const syslogTimeout = 5 * time.Second

var localSockets = []string{"/dev/log", "/var/run/syslog", "/var/run/log"}

// Syslog sends one message per event over a new connection, and tries again when
// it fails, because the receiver may be restarting.
type Syslog struct {
	network  string // udp, tcp or unix
	address  string
	paths    []string // candidate sockets when network is unix
	facility int
	tag      string
	host     string
	backoff  time.Duration // doubled after each attempt
}

func NewSyslog(c SyslogConfig) (*Syslog, error) {
	s := &Syslog{tag: c.Tag, host: "-", backoff: time.Second}
	if s.tag == "" {
		s.tag = strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	}
	if len(s.tag) > 48 || strings.ContainsFunc(s.tag, func(r rune) bool { return r < 33 || r > 126 }) {
		return nil, fmt.Errorf("syslog: invalid tag %q", s.tag)
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		s.host = h
	}
	facility := c.Facility
	if facility == "" {
		facility = "daemon"
	}
	var ok bool
	if s.facility, ok = facilities[facility]; !ok {
		return nil, fmt.Errorf("syslog: unknown facility %q", facility)
	}
	if c.Address == "local" {
		s.network, s.paths = "unix", localSockets
		for _, p := range s.paths {
			if _, err := os.Stat(p); err == nil {
				return s, nil
			}
		}
		return nil, fmt.Errorf(`syslog: no local socket found; use "udp://host:514" or "tcp://host:514"`)
	}
	u, err := url.Parse(c.Address)
	if err != nil {
		return nil, fmt.Errorf("syslog: invalid address %q", c.Address)
	}
	switch {
	case (u.Scheme == "udp" || u.Scheme == "tcp") && u.Hostname() != "":
		if !validPort(u.Port()) {
			return nil, fmt.Errorf("syslog: invalid port in %q", c.Address)
		}
		port := u.Port()
		if port == "" {
			port = "514"
		}
		s.network, s.address = u.Scheme, net.JoinHostPort(u.Hostname(), port)
	case u.Scheme == "unix" && u.Path != "":
		s.network, s.paths = "unix", []string{u.Path}
	default:
		return nil, fmt.Errorf(`syslog: address must be "local", udp://host, tcp://host or unix:///path, not %q`, c.Address)
	}
	return s, nil
}

func (s *Syslog) Name() string { return "syslog" }

func (s *Syslog) Notify(ctx context.Context, ev monitor.Event) error {
	return deliver(ctx, s.backoff, func() (bool, error) {
		err := s.send(ctx, ev)
		return ctx.Err() == nil, err
	})
}

func (s *Syslog) send(ctx context.Context, ev monitor.Event) error {
	ctx, cancel := context.WithTimeout(ctx, syslogTimeout)
	defer cancel()
	conn, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(syslogTimeout))
	_, err = conn.Write(s.format(ev))
	return err
}

func (s *Syslog) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	if s.network != "unix" {
		return d.DialContext(ctx, s.network, s.address)
	}
	var last error
	for _, path := range s.paths {
		for _, network := range []string{"unixgram", "unix"} {
			conn, err := d.DialContext(ctx, network, path)
			if err == nil {
				return conn, nil
			}
			last = err
		}
	}
	return nil, last
}

// format renders RFC 5424 for remote receivers, with octet counting over TCP
// (RFC 6587 §3.4.1), and the traditional layout that local daemons expect.
func (s *Syslog) format(ev monitor.Event) []byte {
	severity := severityError
	if ev.Event == monitor.Recovery {
		severity = severityNotice
	}
	pri := s.facility*8 + severity
	if s.network == "unix" {
		return []byte(fmt.Sprintf("<%d>%s %s[%d]: %s\n", pri,
			ev.Time.Local().Format(time.Stamp), s.tag, os.Getpid(), Text(ev)))
	}
	msg := fmt.Sprintf("<%d>1 %s %s %s %d %s - %s", pri,
		ev.Time.UTC().Format("2006-01-02T15:04:05.000Z07:00"), s.host, s.tag, os.Getpid(), ev.Event, Text(ev))
	if s.network == "tcp" {
		msg = fmt.Sprintf("%d %s", len(msg), msg)
	}
	return []byte(msg)
}
