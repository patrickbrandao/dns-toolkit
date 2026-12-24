// Package sensor defines what is monitored: recursive servers with test names
// and authoritative servers with their domains. It only describes and
// validates sensors; internal/monitor probes them.
package sensor

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// Kind tells how a server is expected to answer.
type Kind string

const (
	Recursive     Kind = "recursive"     // resolves Names for clients
	Authoritative Kind = "authoritative" // serves Domains itself
)

// Transports accepted in Sensor.Transport.
var Transports = []string{"udp", "tcp", "dot", "doh"}

// Defaults applied by Normalize.
const (
	DefaultInterval = 30 * time.Second
	DefaultTimeout  = 2 * time.Second
	DefaultFailures = 2
)

// Duration is a time.Duration written as "30s" in JSON.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf(`duration must be a string such as "30s"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Sensor is one monitored server.
type Sensor struct {
	Name   string `json:"name"`
	Kind   Kind   `json:"kind"`
	Server string `json:"server"`         // IP or hostname
	Port   int    `json:"port,omitempty"` // default: the transport's port

	// Names are resolved by a recursive server; every one must return Record.
	Names []string `json:"names,omitempty"`
	// Record is the type queried for Names (default A).
	Record string `json:"record,omitempty"`
	// Expect lists record values that must all be in the answer.
	Expect []string `json:"expect,omitempty"`
	// Domains are the zones an authoritative server must serve.
	Domains []string `json:"domains,omitempty"`

	Transport     string `json:"transport,omitempty"` // udp (default), tcp, dot or doh
	TLSServerName string `json:"tls_server_name,omitempty"`
	DoHURL        string `json:"doh_url,omitempty"`
	Insecure      bool   `json:"insecure,omitempty"`

	MaxLatency Duration `json:"max_latency,omitempty"` // slower answers are failures
	Interval   Duration `json:"interval,omitempty"`
	Timeout    Duration `json:"timeout,omitempty"`
	Failures   int      `json:"failures,omitempty"` // consecutive failures before reporting
}

// Targets returns what is queried: Names or Domains, depending on Kind.
func (s Sensor) Targets() []string {
	if s.Kind == Authoritative {
		return s.Domains
	}
	return s.Names
}

// RecordType is the DNS type queried for every target.
func (s Sensor) RecordType() uint16 {
	if s.Kind == Authoritative {
		return dnsmsg.TypeSOA
	}
	t, _ := dnsmsg.TypeByName(s.Record)
	return t
}

// Config is a set of sensors with shared defaults.
type Config struct {
	Interval Duration `json:"interval,omitempty"`
	Timeout  Duration `json:"timeout,omitempty"`
	Failures int      `json:"failures,omitempty"`
	Sensors  []Sensor `json:"sensors"`
}

// Normalize fills in defaults and validates every sensor.
func (c *Config) Normalize() error {
	if len(c.Sensors) == 0 {
		return errors.New("no sensors configured")
	}
	seen := map[string]bool{}
	for i := range c.Sensors {
		s := &c.Sensors[i]
		label := fmt.Sprintf("sensor %q", s.Name)
		if s.Name == "" {
			return fmt.Errorf("sensor #%d: missing name", i+1)
		}
		if seen[s.Name] {
			return fmt.Errorf("%s: duplicate name", label)
		}
		seen[s.Name] = true
		s.Interval = first(s.Interval, c.Interval, Duration(DefaultInterval))
		s.Timeout = first(s.Timeout, c.Timeout, min(Duration(DefaultTimeout), s.Interval))
		s.Failures = first(s.Failures, c.Failures, DefaultFailures)
		if err := s.normalize(); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
	}
	return nil
}

// Normalized returns a normalized copy, leaving c as the user wrote it.
func (c Config) Normalized() (Config, error) {
	c.Sensors = append([]Sensor(nil), c.Sensors...)
	err := c.Normalize()
	return c, err
}

func (s *Sensor) normalize() error {
	if s.Server == "" {
		return errors.New("missing server")
	}
	if s.Port < 0 || s.Port > 65535 {
		return fmt.Errorf("invalid port %d", s.Port)
	}
	switch s.Kind {
	case Recursive:
		if len(s.Names) == 0 {
			return errors.New(`a recursive sensor needs "names"`)
		}
		if len(s.Domains) > 0 {
			return errors.New(`"domains" is only for authoritative sensors`)
		}
		s.Record = strings.ToUpper(first(s.Record, "A"))
		if _, ok := dnsmsg.TypeByName(s.Record); !ok {
			return fmt.Errorf("unknown record type %q", s.Record)
		}
	case Authoritative:
		if len(s.Domains) == 0 {
			return errors.New(`an authoritative sensor needs "domains"`)
		}
		if len(s.Names) > 0 || s.Record != "" || len(s.Expect) > 0 {
			return errors.New(`"names", "record" and "expect" are only for recursive sensors`)
		}
	default:
		return fmt.Errorf(`kind must be "recursive" or "authoritative", not %q`, s.Kind)
	}
	for _, t := range s.Targets() {
		if _, err := dnsmsg.SanitizeName(t); err != nil {
			return err
		}
	}
	s.Transport = strings.ToLower(first(s.Transport, "udp"))
	if !contains(Transports, s.Transport) {
		return fmt.Errorf("transport must be one of %s, not %q", strings.Join(Transports, ", "), s.Transport)
	}
	if s.DoHURL != "" && s.Transport != "doh" {
		return errors.New(`"doh_url" requires transport "doh"`)
	}
	if s.Failures < 1 {
		return errors.New(`"failures" must be at least 1`)
	}
	if s.MaxLatency < 0 || s.Timeout <= 0 {
		return errors.New("durations must be positive")
	}
	if time.Duration(s.Interval) < time.Second {
		return errors.New("interval must be at least 1s")
	}
	if s.Timeout > s.Interval {
		return errors.New("timeout must not exceed interval")
	}
	return nil
}

// first returns the first non-zero value.
func first[T comparable](vals ...T) T {
	var zero T
	for _, v := range vals {
		if v != zero {
			return v
		}
	}
	return zero
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
