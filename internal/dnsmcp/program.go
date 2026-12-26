package dnsmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/tsig"
)

const (
	atlasVar  = "RIPE_ATLAS_API_KEY"
	maxOutput = 32 << 20 // of a program
	// closedVar tells a program which networks the operator closed to the tools.
	closedVar = "DNS_MCP_CLOSED"
)

// passed are the variables that a program may see. Those with the secrets of the
// server are not among them.
var passed = []string{"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR", "SYSTEMROOT", "GODEBUG", "GOCOVERDIR"}

// command prepares one of the programs of the toolkit, all of which are in this same
// binary. In a process of its own it behaves just as from the shell, can be stopped at
// any moment, and cannot take the server down with it.
func (c *call) command(name string, flags []string, words ...string) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := append([]string{"run", name}, flags...)
	// After "--" nothing that came from the client can be read as a flag.
	args = append(append(args, "--"), words...)
	cmd := exec.CommandContext(c.ctx, self, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) } // it ends in order, and says what it had
	cmd.WaitDelay = 5 * time.Second
	for _, k := range passed {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	if len(c.s.cfg.deny) > 0 {
		nets := []string{}
		for _, p := range c.s.cfg.deny {
			nets = append(nets, p.String())
		}
		cmd.Env = append(cmd.Env, closedVar+"="+strings.Join(nets, ","))
	}
	return cmd, nil
}

// limited keeps the start of what is written to it, and says when there was more.
type limited struct {
	bytes.Buffer
	max  int
	over func()
	full bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.Len(); len(p) > room {
		if !l.full && l.over != nil {
			l.over()
		}
		l.full = true
		l.Buffer.Write(p[:room])
		return len(p), nil
	}
	return l.Buffer.Write(p)
}

// program runs a program with -json and returns its document. The exit code 1 is not
// an error: it says that the program found a problem.
func (c *call) program(name string, flags []string, words ...string) (map[string]any, error) {
	cmd, err := c.command(name, append([]string{"-json"}, flags...), words...)
	if err != nil {
		return nil, err
	}
	out := &limited{max: maxOutput, over: func() { _ = cmd.Process.Kill() }}
	errOut := &limited{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errOut
	err = cmd.Run()
	if out.full {
		return nil, fmt.Errorf("the result has more than %d MB; ask for less", maxOutput>>20)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && c.ctx.Err() == nil && !errors.Is(err, exec.ErrWaitDelay) {
		return nil, err
	}
	code := cmd.ProcessState.ExitCode()
	doc, perr := documents(out.Bytes())
	if code == 0 && len(bytes.TrimSpace(out.Bytes())) == 0 {
		doc, perr = map[string]any{}, nil // it had only a file to write
	}
	if perr != nil || code == 2 {
		if c.ctx.Err() != nil {
			return nil, c.ctx.Err()
		}
		return nil, errors.New(complaint(errOut.String(), name, code))
	}
	doc["exit_code"] = code
	if path, _ := doc["server"].(string); c.dir != "" && strings.HasPrefix(path, c.dir) {
		doc["server"] = "the text given" // the file is gone when this is read
	}
	delete(doc, "schema_version")
	delete(doc, "tool_version")
	return doc, nil
}

// documents reads the output of a program: one object, or several of them, which
// become the member "results".
func documents(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var all []any
	for {
		var v any
		err := dec.Decode(&v)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		all = append(all, v)
	}
	if len(all) == 1 {
		if m, ok := all[0].(map[string]any); ok {
			return m, nil
		}
	}
	if len(all) == 0 {
		return nil, errors.New("no output")
	}
	return map[string]any{"results": all}, nil
}

// complaint is what a program wrote about a mistake, without the hint to its -h.
func complaint(text, name string, code int) string {
	lines := []string{}
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(strings.TrimPrefix(l, "error: ")); l != "" && l != "Usage:" {
			lines = append(lines, strings.TrimSuffix(l, " (see -h)"))
		}
		if len(lines) == 6 {
			break
		}
	}
	if len(lines) == 0 {
		return fmt.Sprintf("%s ended with the code %d and said nothing", name, code)
	}
	return strings.Join(lines, "\n")
}

// watch runs a program that writes JSON Lines until it ends or the call does. Each
// line goes to each.
func (c *call) watch(name string, each func(json.RawMessage), flags []string, words ...string) error {
	// Not -jsonl, which in dns-monitor is a file.
	cmd, err := c.command(name, append([]string{"-format=jsonl"}, flags...), words...)
	if err != nil {
		return err
	}
	errOut := &limited{max: 64 << 10}
	cmd.Stderr = errOut
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); json.Valid(line) {
			each(append(json.RawMessage(nil), line...))
		}
	}
	err = cmd.Wait()
	if c.ctx.Err() != nil {
		return nil // asked to end, and did
	}
	if err != nil {
		return errors.New(complaint(errOut.String(), name, cmd.ProcessState.ExitCode()))
	}
	return nil
}

// file writes a file that lasts as long as the call.
func (c *call) file(name string, data []byte) (string, error) {
	if c.dir == "" {
		dir, err := os.MkdirTemp("", "dns-mcp-")
		if err != nil {
			return "", err
		}
		c.dir = dir
	}
	path := filepath.Join(c.dir, name)
	return path, os.WriteFile(path, data, 0o600)
}

// Readers of the arguments, which were already checked against the schema.

func (c *call) str(name string) string { s, _ := c.args[name].(string); return s }
func (c *call) yes(name string) bool   { b, _ := c.args[name].(bool); return b }
func (c *call) num(name string) int    { f, _ := c.args[name].(float64); return int(f) }
func (c *call) has(name string) bool   { _, ok := c.args[name]; return ok }

func (c *call) strs(name string) []string {
	out := []string{}
	list, _ := c.args[name].([]any)
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// opt adds -flag=value for an argument that was given.
func (c *call) opt(flags *[]string, name, flag string) {
	switch v := c.args[name].(type) {
	case string:
		if v != "" {
			*flags = append(*flags, "-"+flag+"="+v)
		}
	case bool:
		if v {
			*flags = append(*flags, "-"+flag)
		}
	case float64:
		*flags = append(*flags, "-"+flag+"="+strconv.FormatFloat(v, 'f', -1, 64))
	case []any:
		if len(v) > 0 {
			*flags = append(*flags, "-"+flag+"="+strings.Join(c.strs(name), ","))
		}
	}
}

// roots are the flags of the programs that go from the root servers by themselves.
func (c *call) roots() []string {
	d := c.s.cfg.DNS
	flags := []string{"-timeout=" + time.Duration(d.Timeout).String()}
	if d.Root != "" {
		flags = append(flags, "-root="+d.Root)
	}
	if d.Port != 53 {
		flags = append(flags, "-port="+strconv.Itoa(d.Port))
	}
	return flags
}

const labRoot = "to use a lab instead of the Internet: address and port of its root server, such as 127.0.0.1:5533 of dns_mock with lab=true"

func argRoot() *mcp.Schema { return mcp.Str(labRoot).Max(60).Match(`^[0-9a-fA-F:.\[\]]+$`) }

func argAnchors() *mcp.Schema {
	return mcp.Str("trust anchors to use instead of those of the Internet's root: DS or DNSKEY records, one on each line").Max(20000)
}

// from is roots for the tools where the client may name the root of a lab.
func (c *call) from() ([]string, error) {
	flags := c.roots()
	if s := c.str("root_server"); s != "" {
		host, port, err := client.ParseServer(s, 53)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, errors.New("root_server must be an address, not a name")
		}
		if err := c.reachable(host); err != nil {
			return nil, err
		}
		flags = []string{c.timeout(), "-root=" + host, "-port=" + strconv.Itoa(port)}
	}
	if s := c.str("trust_anchors"); s != "" {
		path, err := c.file("anchors", []byte(s))
		if err != nil {
			return nil, err
		}
		flags = append(flags, "-anchor="+path)
	}
	return flags, nil
}

// timeout is the flag of the programs that only ask a server.
func (c *call) timeout() string { return "-timeout=" + time.Duration(c.s.cfg.DNS.Timeout).String() }

// resolver is the server to ask when the client named none.
func (c *call) resolver() (string, error) {
	if c.s.cfg.DNS.Resolver != "" {
		return c.s.cfg.DNS.Resolver, nil
	}
	first, _, err := cli.SystemServer()
	return first, err
}

// notAsked are the other resolvers of this computer, when the first one was used
// because the client named none.
func (c *call) notAsked() []string {
	if c.s.cfg.DNS.Resolver != "" || c.str("server") != "" {
		return nil
	}
	_, others, _ := cli.SystemServer()
	return others
}

// server checks a server that the client gave.
func (c *call) server(s string) (string, error) {
	if s == "" {
		return c.resolver()
	}
	srv, err := answer.ParseServer(s, time.Second, false)
	if err != nil {
		return "", err
	}
	host := srv.Client.Server
	if u, err := url.Parse(srv.Client.DoHURL); err == nil && srv.Transport == "doh" {
		host = u.Hostname()
	}
	return s, c.reachable(host)
}

// servers checks a list of them.
func (c *call) servers(name string) ([]string, error) {
	list := c.strs(name)
	for _, s := range list {
		if _, err := c.server(s); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// reachable refuses a host that the operator closed to the tools.
func (c *call) reachable(host string) error {
	if len(c.s.cfg.deny) == 0 || host == "" {
		return nil
	}
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else {
		ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
		defer cancel()
		if addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
			return fmt.Errorf("the address of %s is not known: %w", host, err)
		}
	}
	for _, a := range addrs {
		if c.s.cfg.denied(a) {
			return fmt.Errorf("the operator of this server does not let the tools reach %s", a)
		}
	}
	return nil
}

// key returns the flag with the file of a TSIG key, which the client only knows by name.
func (c *call) key(flags *[]string) error {
	name := c.str("tsig_key")
	if name == "" {
		return nil
	}
	file, ok := c.s.cfg.TSIG[name]
	if !ok {
		return fmt.Errorf("there is no TSIG key %q in the configuration (tsig_files); server_status lists those there are", name)
	}
	if _, err := tsig.Load("", file); err != nil {
		return fmt.Errorf("the TSIG key %q cannot be read", name)
	}
	*flags = append(*flags, "-tsig-file="+file)
	return nil
}

// input returns the path of what the client sent as text, or of a file in the
// directory that the operator opened.
func (c *call) input(text, file, as string) (string, error) {
	t, f := c.str(text), c.str(file)
	switch {
	case (t == "") == (f == ""):
		return "", fmt.Errorf("give either %s or %s", text, file)
	case t != "":
		return c.file(as, []byte(t))
	case c.s.cfg.Files == "":
		return "", errors.New("this server does not open files; send the content, or have the operator set \"files\" in the configuration")
	}
	if !filepath.IsLocal(f) {
		return "", errors.New("the file must be a path inside the directory of the server, without ..")
	}
	path, err := filepath.EvalSymlinks(filepath.Join(c.s.cfg.Files, f))
	if err != nil {
		return "", fmt.Errorf("there is no file %q", f)
	}
	if rel, err := filepath.Rel(c.s.cfg.Files, path); err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("the file is outside the directory of the server")
	}
	return path, nil
}

// loadable checks a server that is about to be put under load, or scanned.
func (c *call) loadable(flags *[]string) error {
	if !c.yes("confirm") {
		return nil // the program refuses by itself what is outside private networks
	}
	if !c.s.cfg.PublicLoad {
		return errors.New("this server only does this to private networks; the operator may change it with allow_public_load")
	}
	*flags = append(*flags, "-yes")
	return nil
}
