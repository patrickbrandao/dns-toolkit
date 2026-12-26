// Package dnsmcp is the server dns-mcp: it gives the programs of the toolkit, and
// diagnoses that only exist here, to an AI agent as tools of the Model Context
// Protocol, with the knowledge of how to use them.
package dnsmcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/tsig"
)

// Duration is a time.Duration that JSON writes as "45s".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`a duration is a text such as "45s"`)
	}
	v, err := time.ParseDuration(s)
	*d = Duration(v)
	return err
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// Config is the configuration file. Everything in it is optional.
type Config struct {
	HTTP struct {
		Listen  string   `json:"listen"`
		Path    string   `json:"path"`
		Respond string   `json:"respond"` // auto, json or sse
		OldSSE  bool     `json:"old_sse"` // also the transport of 2024-11-05: /sse and /messages
		Hosts   []string `json:"allowed_hosts"`
		Origins []string `json:"allowed_origins"`
		Cert    string   `json:"tls_cert"`
		Key     string   `json:"tls_key"`
	} `json:"http"`

	Keys      []Key `json:"keys"`
	AllowOpen bool  `json:"allow_open"` // listen to the network without a key

	Database string `json:"database"` // SQLite file; empty keeps everything in memory
	Valkey   string `json:"valkey"`   // valkey://...; empty keeps the cache in memory
	History  struct {
		Days  int   `json:"days"`
		Max   int   `json:"max"`       // entries
		Bytes int64 `json:"max_bytes"` // of all of them
	} `json:"history"`

	Limits struct {
		Rate   int      `json:"requests_per_minute"` // of each key; 0 is no limit
		Calls  int      `json:"calls"`               // tools running at the same time
		Jobs   int      `json:"jobs"`                // of each key, going on in the background
		Wait   Duration `json:"wait"`                // before a call becomes a job
		Result int      `json:"result_bytes"`        // size of a result
	} `json:"limits"`

	DNS struct {
		Resolver string   `json:"resolver"` // empty is the system's
		Timeout  Duration `json:"timeout"`
		IPv4Only bool     `json:"ipv4_only"`
		Root     string   `json:"root"` // for labs, with Port
		Port     int      `json:"port"`
	} `json:"dns"`

	Tools struct {
		Enable  []string `json:"enable"`  // groups that are off by default: write, local
		Disable []string `json:"disable"` // groups or tools
	} `json:"tools"`

	Targets struct {
		Deny []string `json:"deny"` // networks that no tool may reach
	} `json:"targets"`

	PublicLoad bool              `json:"allow_public_load"` // load and exposure tests outside private networks
	TSIG       map[string]string `json:"tsig_files"`        // name for the agent: file of tsig-keygen
	Files      string            `json:"files"`             // directory whose files the tools may read
	AtlasKey   string            `json:"atlas_key_file"`
	Services   Services          `json:"services"`

	deny []netip.Prefix
}

// Services are the third parties that some tools ask. An empty address turns the
// default one off only through the group external.
type Services struct {
	RDAP       string `json:"rdap"`
	RIPEstat   string `json:"ripestat"`
	CT         string `json:"certificate_transparency"`
	Globalping string `json:"globalping"`
}

// Key is a bearer key.
type Key struct {
	Name  string   `json:"name"`
	Value string   `json:"key"`        // the key itself, or
	Hash  string   `json:"key_sha256"` // its SHA-256 in hexadecimal, or
	Env   string   `json:"key_env"`    // the variable that has it, or
	File  string   `json:"key_file"`   // the file that has it
	Tools []string `json:"tools"`      // groups and tools it may use; empty is all
	Admin bool     `json:"admin"`      // sees the jobs and the history of every key

	sum [32]byte
}

// minKey is the shortest key accepted, so that it cannot be guessed.
const minKey = 24

// DefaultConfig is what applies without a file.
func DefaultConfig() Config {
	var c Config
	c.HTTP.Listen, c.HTTP.Path, c.HTTP.Respond = "127.0.0.1:8053", "/mcp", "auto"
	c.HTTP.Origins = []string{"http://localhost", "http://127.0.0.1", "http://[::1]"}
	c.History.Days, c.History.Max, c.History.Bytes = 30, 10000, 1<<30
	c.Limits.Rate, c.Limits.Calls, c.Limits.Jobs = 240, 16, 8
	c.Limits.Wait, c.Limits.Result = Duration(45*time.Second), 60000
	c.DNS.Timeout, c.DNS.Port = Duration(3*time.Second), 53
	c.Services = Services{RDAP: "https://rdap.org", RIPEstat: "https://stat.ripe.net", CT: "https://crt.sh", Globalping: "https://api.globalping.io"}
	return c
}

// LoadConfig reads a file, if path is not empty, and then the environment.
func LoadConfig(path string, getenv func(string) string) (Config, error) {
	c := DefaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return c, err
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
		if dec.More() {
			return c, fmt.Errorf("%s: there is something after the object", path)
		}
	}
	text := map[string]*string{
		"DNS_MCP_LISTEN": &c.HTTP.Listen, "DNS_MCP_PATH": &c.HTTP.Path, "DNS_MCP_RESPOND": &c.HTTP.Respond,
		"DNS_MCP_TLS_CERT": &c.HTTP.Cert, "DNS_MCP_TLS_KEY": &c.HTTP.Key,
		"DNS_MCP_DATABASE": &c.Database, "DNS_MCP_VALKEY": &c.Valkey, "DNS_MCP_RESOLVER": &c.DNS.Resolver,
		"DNS_MCP_FILES": &c.Files, "DNS_MCP_ATLAS_KEY_FILE": &c.AtlasKey,
	}
	for name, p := range text {
		if v := getenv(name); v != "" {
			*p = v
		}
	}
	for name, p := range map[string]*[]string{
		"DNS_MCP_ALLOWED_HOSTS": &c.HTTP.Hosts, "DNS_MCP_ALLOWED_ORIGINS": &c.HTTP.Origins,
		"DNS_MCP_ENABLE": &c.Tools.Enable, "DNS_MCP_DISABLE": &c.Tools.Disable, "DNS_MCP_DENY": &c.Targets.Deny,
	} {
		if v := getenv(name); v != "" {
			*p = split(v)
		}
	}
	for name, p := range map[string]*bool{
		"DNS_MCP_SSE": &c.HTTP.OldSSE, "DNS_MCP_ALLOW_OPEN": &c.AllowOpen,
		"DNS_MCP_ALLOW_PUBLIC_LOAD": &c.PublicLoad, "DNS_MCP_IPV4_ONLY": &c.DNS.IPv4Only,
	} {
		switch v := strings.ToLower(getenv(name)); v {
		case "":
		case "1", "true", "yes", "on":
			*p = true
		case "0", "false", "no", "off":
			*p = false
		default:
			return c, fmt.Errorf("%s is %q; use true or false", name, v)
		}
	}
	if v, f := getenv("DNS_MCP_TOKEN"), getenv("DNS_MCP_TOKEN_FILE"); v != "" || f != "" {
		c.Keys = append(c.Keys, Key{Name: "default", Value: v, File: f, Admin: true})
	}
	return c, c.finish(getenv)
}

func split(s string) []string {
	out := []string{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// finish checks the configuration and loads what it points at.
func (c *Config) finish(getenv func(string) string) error {
	if !strings.HasPrefix(c.HTTP.Path, "/") || len(c.HTTP.Path) < 2 || c.HTTP.Path == "/health" {
		return fmt.Errorf("the path of the endpoint must be like /mcp, not %q", c.HTTP.Path)
	}
	if !slices.Contains([]string{"auto", "json", "sse"}, c.HTTP.Respond) {
		return fmt.Errorf("respond is auto, json or sse, not %q", c.HTTP.Respond)
	}
	if (c.HTTP.Cert == "") != (c.HTTP.Key == "") {
		return errors.New("TLS needs both the certificate and its key")
	}
	names, sums := map[string]bool{}, map[[32]byte]bool{}
	for i := range c.Keys {
		k := &c.Keys[i]
		if k.Name == "" || names[k.Name] {
			return errors.New("each key needs a name of its own")
		}
		names[k.Name] = true
		if err := k.load(getenv); err != nil {
			return fmt.Errorf("key %q: %w", k.Name, err)
		}
		if sums[k.sum] {
			return fmt.Errorf("key %q: another one has the same value", k.Name)
		}
		sums[k.sum] = true
		for _, t := range k.Tools {
			if !knownTool(t) {
				return fmt.Errorf("key %q: there is no group or tool %q", k.Name, t)
			}
		}
	}
	for _, t := range append(slices.Clone(c.Tools.Enable), c.Tools.Disable...) {
		if !knownTool(t) {
			return fmt.Errorf("there is no group or tool %q", t)
		}
	}
	for _, d := range c.Targets.Deny {
		p, err := netip.ParsePrefix(d)
		if a, err2 := netip.ParseAddr(d); err2 == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			return fmt.Errorf("%q is not an address nor a network", d)
		}
		c.deny = append(c.deny, p.Masked())
	}
	l := &c.Limits
	if l.Rate < 0 || l.Calls < 1 || l.Jobs < 1 || l.Wait < Duration(time.Second) || l.Result < 2000 {
		return errors.New("a limit is too small: calls and jobs from 1, wait from 1s, result_bytes from 2000")
	}
	if c.History.Days < 1 || c.History.Max < 1 || c.History.Bytes < 1<<20 {
		return errors.New("the history needs at least one day, one entry and 1048576 bytes")
	}
	if t := time.Duration(c.DNS.Timeout); t < 100*time.Millisecond || t > 30*time.Second {
		return errors.New("the DNS timeout must be between 100ms and 30s")
	}
	if c.DNS.Port < 1 || c.DNS.Port > 65535 {
		return errors.New("the DNS port is invalid")
	}
	if _, err := iterate.ParseRoots(c.DNS.Root); err != nil {
		return err
	}
	if c.DNS.Resolver != "" {
		if _, err := answer.ParseServer(c.DNS.Resolver, time.Second, false); err != nil {
			return fmt.Errorf("resolver: %w", err)
		}
	}
	for name, file := range c.TSIG {
		if _, err := tsig.Load("", file); err != nil {
			return fmt.Errorf("TSIG key %q: %w", name, err)
		}
	}
	if c.Files != "" {
		dir, err := filepath.EvalSymlinks(c.Files)
		if err != nil {
			return fmt.Errorf("files: %w", err)
		}
		if c.Files, err = filepath.Abs(dir); err != nil {
			return err
		}
	}
	for _, u := range []string{c.Services.RDAP, c.Services.RIPEstat, c.Services.CT, c.Services.Globalping} {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" && p.Scheme != "http" || p.Host == "" {
			return fmt.Errorf("the address of a service must be a URL, not %q", u)
		}
	}
	return nil
}

func (k *Key) load(getenv func(string) string) error {
	given := 0
	for _, v := range []string{k.Value, k.Hash, k.Env, k.File} {
		if v != "" {
			given++
		}
	}
	if given != 1 {
		return errors.New("give exactly one of key, key_sha256, key_env and key_file")
	}
	if k.Hash != "" {
		b, err := hex.DecodeString(k.Hash)
		if err != nil || len(b) != 32 {
			return errors.New("key_sha256 must have 64 hexadecimal digits")
		}
		copy(k.sum[:], b)
		return nil
	}
	v := k.Value
	switch {
	case k.Env != "":
		if v = getenv(k.Env); v == "" {
			return fmt.Errorf("the variable %s is empty", k.Env)
		}
	case k.File != "":
		data, err := os.ReadFile(k.File)
		if err != nil {
			return err
		}
		v = string(data)
	}
	v = strings.TrimSpace(v)
	if len(v) < minKey {
		return fmt.Errorf("it has less than %d characters; make one with dns-mcp -new-key", minKey)
	}
	if strings.ContainsAny(v, " \t\r\n") {
		return errors.New("a key has no spaces")
	}
	k.Value, k.sum = "", sha256.Sum256([]byte(v))
	return nil
}

// loopback reports whether the server only listens to this computer.
func (c *Config) loopback() bool {
	host, _, err := net.SplitHostPort(c.HTTP.Listen)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.IsLoopback()
}

// denied reports whether the operator closed an address to the tools.
func (c *Config) denied(a netip.Addr) bool {
	a = a.WithZone("").Unmap() // no prefix contains an address with a zone
	if a.IsUnspecified() {
		// The system takes 0.0.0.0 and :: as this computer, by any of its addresses.
		return len(c.deny) > 0
	}
	inside := a
	if nat64.Contains(a) {
		b := a.As16()
		inside = netip.AddrFrom4([4]byte(b[12:]))
	}
	for _, p := range c.deny {
		if p.Contains(a) || p.Contains(inside) {
			return true
		}
	}
	return false
}

// nat64 has the addresses that a network may translate to the IPv4 one inside them.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")
