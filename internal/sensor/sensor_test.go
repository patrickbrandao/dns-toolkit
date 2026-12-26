package sensor

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeDefaults(t *testing.T) {
	var c Config
	err := json.Unmarshal([]byte(`{"interval":"1m","sensors":[
		{"name":"r","kind":"recursive","server":"192.0.2.1","names":["example.test"],"record":"aaaa"},
		{"name":"a","kind":"authoritative","server":"192.0.2.2","domains":["example.test"],"interval":"10s","failures":5}]}`), &c)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	r, a := c.Sensors[0], c.Sensors[1]
	if time.Duration(r.Interval) != time.Minute || time.Duration(r.Timeout) != DefaultTimeout ||
		r.Failures != DefaultFailures || r.Transport != "udp" || r.Record != "AAAA" {
		t.Errorf("unexpected defaults: %+v", r)
	}
	if time.Duration(a.Interval) != 10*time.Second || a.Failures != 5 {
		t.Errorf("sensor values were overridden: %+v", a)
	}
}

func TestDefaultTimeoutFitsShortInterval(t *testing.T) {
	c := Config{Sensors: []Sensor{{Name: "s", Kind: Recursive, Server: "192.0.2.1",
		Names: []string{"example.test"}, Interval: Duration(time.Second)}}}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(c.Sensors[0].Timeout); got != time.Second {
		t.Errorf("timeout = %s, want 1s", got)
	}
}

func TestNormalizeRejects(t *testing.T) {
	rec := func(change func(*Sensor)) Sensor {
		s := Sensor{Name: "s", Kind: Recursive, Server: "192.0.2.1", Names: []string{"example.test"}}
		change(&s)
		return s
	}
	cases := []struct {
		want string
		s    Sensor
	}{
		{"missing name", rec(func(s *Sensor) { s.Name = "" })},
		{"missing server", rec(func(s *Sensor) { s.Server = "" })},
		{"disagree", rec(func(s *Sensor) { s.Server = "192.0.2.1:53"; s.Port = 5353 })},
		{"invalid port", rec(func(s *Sensor) { s.Server = "192.0.2.1:dns" })},
		{"kind must be", rec(func(s *Sensor) { s.Kind = "other" })},
		{"needs \"names\"", rec(func(s *Sensor) { s.Names = nil })},
		{"needs \"domains\"", rec(func(s *Sensor) { s.Kind = Authoritative; s.Names = nil })},
		{"only for recursive", rec(func(s *Sensor) { s.Kind = Authoritative; s.Domains = []string{"x.test"} })},
		{"unknown record", rec(func(s *Sensor) { s.Record = "NOPE" })},
		{"transport must be", rec(func(s *Sensor) { s.Transport = "doq" })},
		{"requires transport", rec(func(s *Sensor) { s.DoHURL = "https://x/" })},
		{"must start with https", rec(func(s *Sensor) { s.Transport = "doh"; s.DoHURL = "http://x/dns-query" })},
		{"must start with https", rec(func(s *Sensor) { s.Transport = "doh"; s.DoHURL = "x/dns-query" })},
		{"must start with https", rec(func(s *Sensor) { s.Transport = "doh"; s.DoHURL = "https:///dns-query" })},
		{"invalid port in", rec(func(s *Sensor) { s.Transport = "doh"; s.DoHURL = "https://x:65999/dns-query" })},
		{"disagree", rec(func(s *Sensor) { s.Transport = "doh"; s.DoHURL = "https://x/dns-query"; s.Port = 8443 })},
		{"disagree", rec(func(s *Sensor) {
			s.Transport = "doh"
			s.DoHURL = "https://x:8443/dns-query"
			s.Server = "192.0.2.1:443"
		})},
		{"at least 1s", rec(func(s *Sensor) { s.Interval = Duration(time.Millisecond) })},
		{"must not exceed", rec(func(s *Sensor) { s.Timeout = Duration(time.Hour) })},
		{"empty label", rec(func(s *Sensor) { s.Names = []string{"a..b"} })},
		{"at least 1", rec(func(s *Sensor) { s.Failures = -1 })},
	}
	for _, tc := range cases {
		c := Config{Sensors: []Sensor{tc.s}}
		if err := c.Normalize(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want error containing %q, got %v", tc.want, err)
		}
	}
	ok := rec(func(*Sensor) {})
	if err := (&Config{Sensors: []Sensor{ok, ok}}).Normalize(); err == nil {
		t.Error("duplicate names accepted")
	}
	for port, url := range map[int]string{0: "https://x:8443/q", 443: "https://x/q", 8443: "https://x:8443/q"} {
		s := rec(func(s *Sensor) { s.Transport, s.DoHURL, s.Port = "doh", url, port })
		if err := (&Config{Sensors: []Sensor{s}}).Normalize(); err != nil {
			t.Errorf("port %d and %s: %v", port, url, err)
		}
	}
	if err := (&Config{}).Normalize(); err == nil {
		t.Error("empty config accepted")
	}
}

// "server" takes the same forms as on the command line.
func TestServerWithPort(t *testing.T) {
	for server, want := range map[string]Sensor{
		"192.0.2.1":        {Server: "192.0.2.1"},
		"192.0.2.1:5353":   {Server: "192.0.2.1", Port: 5353},
		"ns.example:53":    {Server: "ns.example", Port: 53},
		"[2001:db8::1]:53": {Server: "2001:db8::1", Port: 53},
		"2001:db8::1":      {Server: "2001:db8::1"},
	} {
		c := Config{Sensors: []Sensor{{Name: "s", Kind: Recursive, Server: server, Names: []string{"a.test"}}}}
		if err := c.Normalize(); err != nil || c.Sensors[0].Server != want.Server || c.Sensors[0].Port != want.Port {
			t.Errorf("%s: %q port %d, %v", server, c.Sensors[0].Server, c.Sensors[0].Port, err)
		}
	}
}

func TestTargetsAreCleaned(t *testing.T) {
	c := Config{Sensors: []Sensor{
		{Name: "r", Kind: Recursive, Server: "192.0.2.1", Names: []string{" a.test", "A.test.", "b.test"}, Record: "TXT", Expect: []string{"some text"}},
		{Name: "a", Kind: Authoritative, Server: "192.0.2.1", Domains: []string{"a.test ", "a.test"}}}}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Sensors[0].Names, "|") + " " + strings.Join(c.Sensors[1].Domains, "|"); got != "a.test|b.test a.test" {
		t.Errorf("%q", got)
	}
	c = Config{Sensors: []Sensor{{Name: "r", Kind: Recursive, Server: "192.0.2.1", Names: []string{"a.test"}, Expect: []string{"192.0.2.300"}}}}
	if err := c.Normalize(); err == nil || !strings.Contains(err.Error(), "192.0.2.300") {
		t.Errorf("a value that cannot be: %v", err)
	}
	c = Config{Sensors: []Sensor{{Name: "r", Kind: Recursive, Server: "192.0.2.1", Names: []string{"a.test"}, ExpectExact: true}}}
	if err := c.Normalize(); err == nil || !strings.Contains(err.Error(), "expect_exact") {
		t.Errorf("expect_exact without values: %v", err)
	}
	c = Config{Sensors: []Sensor{{Name: "a", Kind: Authoritative, Server: "192.0.2.1", Domains: []string{"a.test"}, ExpectExact: true}}}
	if err := c.Normalize(); err == nil {
		t.Error("expect_exact is not for authoritative sensors")
	}
}
