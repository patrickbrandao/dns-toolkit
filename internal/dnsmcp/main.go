package dnsmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/programs"
	"dnstoolkit/internal/realip"
	"dnstoolkit/internal/store"
	"dnstoolkit/internal/version"
)

const usage = `
  %s [-config <file>]                      server over HTTP, on 127.0.0.1:8053/mcp
  %s -stdio [-config <file>]               server on the standard input and output
  %s -tools                                list the tools
  %s -call <tool> [-args <JSON>]           run a tool and print its result
  %s -new-key                              make a bearer key
  %s -check                                check the configuration
  %s run <program> [flags] [arguments]     run a program of the toolkit, such as dns-query

  Everything is optional: with no configuration it serves this computer only, without
  a key, keeping results in memory. The configuration file is JSON, and the variables
  DNS_MCP_* go over it; see docs/DNS-MCP.md.

Examples:
  %s -stdio
  DNS_MCP_LISTEN=:8053 DNS_MCP_TOKEN_FILE=/run/secrets/key %s
  %s -call dns_health -args '{"name":"example.com"}'
`

// maxBody is the largest message: a zone file of 8 MB, written as JSON.
const maxBody = 24 << 20

// OpenStore opens a database.
type OpenStore func(path string) (store.Store, error)

// Main runs the program. argv is the whole command line, because under the name of
// another program of the toolkit, as through a link, this one becomes it.
func Main(argv []string, open OpenStore) int {
	name := strings.TrimSuffix(filepath.Base(argv[0]), ".exe")
	args := argv[1:]
	if name != "dns-mcp" {
		if code, ok := programs.Run(name, args); ok {
			return code
		}
	}
	if len(args) > 0 && args[0] == "run" {
		return runProgram(args[1:])
	}
	return serve(args, open, os.Stdin, os.Stdout, os.Stderr)
}

func runProgram(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "error: which program? "+strings.Join(programs.Names(), ", "))
		return 2
	}
	if v := os.Getenv(closedVar); v != "" {
		if err := closeNetworks(v); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	code, ok := programs.Run(args[0], args[1:])
	if !ok {
		fmt.Fprintf(os.Stderr, "error: there is no program %q; there are %s\n", args[0], strings.Join(programs.Names(), ", "))
		return 2
	}
	return code
}

// closeNetworks makes every connection of this process respect the operator.
func closeNetworks(list string) error {
	var cfg Config
	for _, s := range split(list) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		cfg.deny = append(cfg.deny, p)
	}
	cfg.closeNetworks()
	return nil
}

func (c *Config) closeNetworks() {
	if len(c.deny) == 0 {
		return
	}
	client.Refuse = func(a netip.Addr) error {
		if c.denied(a) {
			return fmt.Errorf("the operator closed %s to the tools", a)
		}
		return nil
	}
}

func serve(args []string, open OpenStore, stdin io.Reader, stdout, stderr io.Writer) int {
	a := cli.New("dns-mcp", "the DNS toolkit as a server for AI agents (Model Context Protocol "+mcp.Version+")", usage, stdout, stderr)
	config := a.String("config", "", "configuration file, in JSON")
	stdio := a.Bool("stdio", false, "serve one client on the standard input and output")
	listen := a.String("listen", "", "address to listen on, over that of the configuration")
	list := a.Bool("tools", false, "list the tools and exit")
	tool := a.String("call", "", "run this tool, print its result and exit")
	input := a.String("args", "{}", "arguments of -call, as a JSON object")
	newKey := a.Bool("new-key", false, "print a new bearer key and its SHA-256, and exit")
	check := a.Bool("check", false, "check the configuration and exit")
	health := a.Bool("health", false, "ask a server that is running whether it is well, and exit")
	if code, stop := a.Parse(args); stop {
		return code
	}
	if a.NArg() > 0 {
		return a.Fail("unexpected argument %q (see -h)", a.Arg(0))
	}
	if *newKey {
		return printKey(a)
	}
	cfg, err := LoadConfig(*config, os.Getenv)
	if err != nil {
		return a.Fail("%v", err)
	}
	if *listen != "" {
		cfg.HTTP.Listen = *listen
	}
	if *health {
		return askHealth(a, cfg)
	}
	proxies, err := realip.Load(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return a.Fail("%v", err)
	}
	if !*stdio && !*list && *tool == "" {
		if err := cfg.exposed(); err != nil {
			return a.Fail("%v", err)
		}
	}
	if *check {
		return printCheck(a, cfg)
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	log := func(format string, v ...any) { logger.Info(fmt.Sprintf(format, v...)) }
	if *list || *tool != "" { // one use only: nothing to keep
		cfg.Database, cfg.Valkey = "", ""
		log = func(string, ...any) {}
	}
	if *tool != "" {
		cfg.Limits.Wait, cfg.Limits.Result = Duration(time.Hour), 64<<20
	}
	cfg.closeNetworks()
	var st store.Store
	if cfg.Database != "" {
		if open == nil {
			return a.Fail("this binary has no database")
		}
		if st, err = open(cfg.Database); err != nil {
			return a.Fail("database: %v", err)
		}
	}
	s, err := New(cfg, st, log)
	if err != nil {
		return a.Fail("%v", err)
	}
	defer s.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch {
	case *list:
		return printTools(a, s)
	case *tool != "":
		return callOnce(ctx, a, s, *tool, *input)
	case *stdio:
		log("dns-mcp %s on the standard input and output, with %d tools", version.Version, len(s.tools))
		if err := s.mcp.Stdio(ctx, nil, stdin, stdout, maxBody); err != nil {
			log("%v", err)
			return 1
		}
		return 0
	}
	if err := s.web(ctx, logger, proxies); err != nil {
		log("%v", err)
		return 1
	}
	return 0
}

// exposed refuses to serve the network without a key, unless the operator insists.
func (c *Config) exposed() error {
	if _, _, err := net.SplitHostPort(c.HTTP.Listen); err != nil {
		return fmt.Errorf("listen must be address:port, not %q", c.HTTP.Listen)
	}
	if len(c.Keys) == 0 && !c.AllowOpen && !c.loopback() {
		return fmt.Errorf("%s can be reached from other computers and there is no key: make one with dns-mcp -new-key and give it in DNS_MCP_TOKEN, "+
			"DNS_MCP_TOKEN_FILE or keys. If something else protects the server, set allow_open or DNS_MCP_ALLOW_OPEN=true", c.HTTP.Listen)
	}
	return nil
}

func printKey(a *cli.App) int {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return a.Fail("%v", err)
	}
	key := "dnsmcp_" + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(key))
	if a.JSON() {
		if !a.WriteJSON(map[string]string{"key": key, "key_sha256": hex.EncodeToString(sum[:])}) {
			return 1
		}
		return 0
	}
	fmt.Fprintf(a.Out, "key:        %s\nkey_sha256: %x\n\nGive the key to the client, as \"Authorization: Bearer <key>\", and the SHA-256 to the\nconfiguration of the server, which then does not have the key itself.\n", key, sum)
	return 0
}

func printCheck(a *cli.App, c Config) int {
	keys := []string{}
	for _, k := range c.Keys {
		keys = append(keys, k.Name)
	}
	if a.JSON() {
		if !a.WriteJSON(map[string]any{"valid": true, "listen": c.HTTP.Listen, "path": c.HTTP.Path, "tls": c.HTTP.Cert != "", "keys": keys, "database": c.Database, "valkey": c.Valkey != ""}) {
			return 1
		}
		return 0
	}
	who := "nobody needs a key"
	if len(keys) > 0 {
		who = "keys: " + strings.Join(keys, ", ")
	}
	db := c.Database
	if db == "" {
		db = "memory"
	}
	fmt.Fprintf(a.Out, "The configuration is valid.\n  endpoint  %s%s\n  access    %s\n  history   %s\n", c.HTTP.Listen, c.HTTP.Path, who, db)
	return 0
}

func printTools(a *cli.App, s *Server) int {
	type line struct {
		Name        string `json:"name"`
		Group       string `json:"group"`
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	all := []line{}
	for _, t := range s.tools {
		all = append(all, line{t.name, t.group, t.title, t.desc})
	}
	if a.JSON() {
		if !a.WriteJSON(map[string]any{"tools": all}, "tools") {
			return 1
		}
		return 0
	}
	flush := a.Buffer()
	order := map[string]int{} // the groups in the order in which they appear, each only once
	for _, t := range all {
		if _, ok := order[t.Group]; !ok {
			order[t.Group] = len(order)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return order[all[i].Group] < order[all[j].Group] })
	last := ""
	for _, t := range all {
		if t.Group != last {
			fmt.Fprintf(a.Out, "\n%s — %s\n", t.Group, groups[t.Group])
			last = t.Group
		}
		fmt.Fprintf(a.Out, "  %-24s %s\n", t.Name, t.Title)
	}
	fmt.Fprintf(a.Out, "\n%d tools. Off by default: write, local; dns_atlas needs a key of RIPE Atlas.\n", len(all))
	if err := flush(); err != nil {
		fmt.Fprintln(a.Err, "error: writing the list:", err)
		return 1
	}
	return 0
}

// callOnce runs one tool from the shell. The exit code is 1 when it finds a problem.
func callOnce(ctx context.Context, a *cli.App, s *Server, name, input string) int {
	for _, t := range s.mcp.Tools {
		if t.Name != name {
			continue
		}
		args, err := t.Input.Check(json.RawMessage(input))
		if err != nil {
			return a.Fail("%v", err)
		}
		res, err := t.Call(ctx, &mcp.Request{}, args)
		if err != nil {
			fmt.Fprintln(a.Err, "error:", err)
			return 1
		}
		if res.IsError {
			fmt.Fprintln(a.Err, "error:", res.Content[0].Text)
			return 1
		}
		var v map[string]any
		raw, _ := res.Structured.(json.RawMessage)
		if err := json.Unmarshal(raw, &v); err != nil || !a.WriteJSON(v) {
			return 1
		}
		if v["problem"] == true {
			return 1
		}
		return 0
	}
	return a.Fail("there is no tool %q, or it is off; see -tools", name)
}

// askHealth is for the health check of a container, whose image has nothing else.
func askHealth(a *cli.App, cfg Config) int {
	host, port, err := net.SplitHostPort(cfg.HTTP.Listen)
	if err != nil {
		return a.Fail("%v", err)
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	at := net.JoinHostPort(host, port)
	if cfg.HTTP.Cert != "" { // the name of the certificate is not known here: it is enough that it listens
		c, err := net.DialTimeout("tcp", at, 3*time.Second)
		if err == nil {
			err = c.Close()
		}
		if err != nil {
			fmt.Fprintln(a.Err, "error:", err)
			return 1
		}
		return 0
	}
	c := http.Client{Timeout: 3 * time.Second}
	res, err := c.Get("http://" + at + "/health")
	if err != nil {
		fmt.Fprintln(a.Err, "error:", err)
		return 1
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		fmt.Fprintln(a.Err, "error: the server says", res.Status)
		return 1
	}
	return 0
}

// handler puts together the paths of the server.
func (s *Server) handler(logger *slog.Logger, proxies realip.Proxies) http.Handler {
	h := &mcp.HTTP{Server: s.mcp, Path: s.cfg.HTTP.Path, Respond: s.cfg.HTTP.Respond, StreamAfter: 2 * time.Second, OldSSE: s.cfg.HTTP.OldSSE,
		Admit: s.admit, Origins: s.cfg.HTTP.Origins, MaxBody: maxBody, Hosts: s.cfg.HTTP.Hosts}
	if s.cfg.loopback() {
		h.Hosts = append([]string{"localhost", "127.0.0.1", "::1"}, h.Hosts...)
	}
	if len(s.cfg.Keys) > 0 {
		h.Authenticate = s.authenticate
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
	})
	mux.Handle("/", h)
	var warned atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from := proxies.Resolve(r)
		begun := time.Now()
		if at := warned.Load(); from.Silent && proxies.Mode == "env" && begun.Unix()-at > 600 && warned.CompareAndSwap(at, begun.Unix()) {
			logger.Warn("a trusted proxy did not tell the address of the client", "peer_ip", from.Peer)
		}
		rec := &recorder{ResponseWriter: w}
		mux.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), clientKey{}, from)))
		if r.URL.Path == "/health" && from.Source == realip.TCP {
			return // the health check, every few seconds
		}
		xff := client.Clean(strings.Join(r.Header.Values("X-Forwarded-For"), ","))
		logger.Info("request", "method", r.Method, "path", clip(client.Clean(r.URL.Path), 100), "mcp_method", clip(client.Clean(r.Header.Get("Mcp-Method")), 60),
			"mcp_name", clip(client.Clean(r.Header.Get("Mcp-Name")), 100), "status", rec.status, "key", s.keyOf(r), "ms", time.Since(begun).Milliseconds(),
			"client_ip", from.IP, "client_ip_source", from.Source, "peer_ip", from.Peer, "trusted_proxies_mode", proxies.Mode, "xff_raw", clip(xff, 256))
	})
}

// keyOf is the name of the key of a request, for the log.
func (s *Server) keyOf(r *http.Request) string {
	scheme, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if len(s.cfg.Keys) == 0 || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return ownerOf(s.authenticate(strings.TrimSpace(key)))
}

// recorder remembers the status of an answer.
type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *Server) web(ctx context.Context, logger *slog.Logger, proxies realip.Proxies) error {
	c := s.cfg.HTTP
	srv := &http.Server{Handler: s.handler(logger, proxies), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
		WriteTimeout:   time.Duration(s.cfg.Limits.Wait) + 2*time.Minute, // a stream moves its own limit at each message
		MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn)}
	l, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	scheme := "http"
	if c.Cert != "" {
		scheme = "https"
	}
	names := []string{}
	for _, p := range proxies.List {
		names = append(names, p.String())
	}
	logger.Info("dns-mcp listens", "version", version.Version, "url", scheme+"://"+l.Addr().String()+c.Path, "tools", len(s.tools), "keys", len(s.cfg.Keys),
		"database", s.cfg.Database != "", "valkey", s.cfg.Valkey != "", "old_sse", c.OldSSE, "trusted_proxies_mode", proxies.Mode, "trusted_proxies", names)
	if len(s.cfg.Keys) == 0 {
		logger.Warn("there is no key: whoever reaches this address uses the tools")
	}
	failed := make(chan error, 1)
	go func() {
		if c.Cert != "" {
			failed <- srv.ServeTLS(l, c.Cert, c.Key)
		} else {
			failed <- srv.Serve(l)
		}
	}()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	logger.Info("stopping")
	s.mcp.Close() // ends the streams that would wait for ever
	s.stop()      // and the work, which is then marked in the database
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(end); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}
