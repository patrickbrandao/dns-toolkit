package main

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/version"
)

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

// formats checks that a program writes text, JSON and JSON Lines, with colours
// and without them.
func formats(c *C, tool string) {
	o := opts{dir: c.tempDir()}
	zone := "@ 300 IN SOA ns.x.test. h.x.test. 7 2 1 9 1\n@ 300 IN NS ns.x.test.\nns 300 IN A 192.0.2.1\n"
	_ = os.WriteFile(filepath.Join(o.dir, "x.zone"), []byte(zone), 0o644)
	a, r := c.t.a, c.t.r
	root := []string{"-root", a.host, "-port", strconv.Itoa(a.dns), "-timeout", "500ms", "homolog.test"}
	if c.t.docker {
		root[1] = net4 + "10"
	}
	args := map[string][]string{
		"dns-amp-scan":      {"-port", strconv.Itoa(r.dns), "-name", "www.homolog.test", c.address(r, 13)},
		"dns-bench":         {"-qps", "50", "-duration", "300ms", r.udp(), "www.homolog.test"},
		"dns-compare":       {"-all", "-types", "A", "-servers", r.udp() + "," + r.tcp(), "www.homolog.test"},
		"dns-compliance":    {"-insecure", "-samples", "1", "-types", "A", "-port", strconv.Itoa(r.dns), "-tls-port", strconv.Itoa(r.dot), "-doh-url", r.url(), r.host, "homolog.test"},
		"dns-delegation":    root,
		"dns-keys":          {"-nsec3hash", "- 0", "homolog.test"},
		"dns-mock":          {"-port", "0"},
		"dns-monitor":       {"-once", r.udp(), "www.homolog.test"},
		"dns-propagation":   {"-resolvers", r.udp(), "-expect", "192.0.2.80", "www.homolog.test"},
		"dns-query":         {"@" + r.udp(), "www.homolog.test"},
		"dns-resolver-burn": {"-qps", "100", "-count", "10", "-workers", "1", r.udp(), "www.homolog.test"},
		"dns-trace":         root,
		"dns-update":        {a.udp(), "homolog.test"},
		"dns-validate":      {"-server", r.udp(), "www.homolog.test"},
		"dns-zonecheck":     {"x.test", c.path(o, "x.zone")},
	}[tool]
	if tool == "dns-mock" {
		o.after, o.sig = time.Second, syscall.SIGTERM
	}
	for _, format := range []string{"text", "json", "jsonl"} {
		for _, color := range []string{"-no-color", "-color"} {
			res := c.runWith(o, tool, append([]string{"-format", format, color}, args...)...)
			c.check(res.code == 0 || res.code == 1, "%s %s: %s", format, color, res)
			c.check(strings.Contains(res.out, "\x1b[") == (color == "-color"), "%s %s: the colours are wrong: %s", format, color, res)
			res.out = ansi.ReplaceAllString(res.out, "")
			lines := 0
			for sc := bufio.NewScanner(strings.NewReader(res.out)); format == "jsonl" && sc.Scan(); lines++ {
				c.check(json.Valid(sc.Bytes()), "a line is not JSON: %s", sc.Text())
			}
			switch format {
			case "json":
				var v map[string]any
				c.decode(res, &v)
			case "jsonl":
				c.check(lines > 0, "no lines: %s", res)
			default:
				c.check(strings.TrimSpace(res.out) != "" && !json.Valid([]byte(res.out)), "text: %s", res)
			}
		}
	}
	c.note("texto, JSON e JSON Lines, com e sem cor")
}

// imageShell uses each image as a test environment.
func imageShell(c *C) {
	run := func(args ...string) (string, error) {
		return docker(c.ctx, append([]string{"run", "--rm", "--label", label}, args...)...)
	}
	for _, p := range programs {
		out, err := run(image(p), "/bin/sh", "-c", `cd && id -u && echo ok > file && cat file && `+p+` -version`)
		c.check(err == nil && strings.HasPrefix(out, "65532\nok\n"+p+" "+version.Version), "%s: %v %s", p, err, clip(out))
	}
	// Only /bin/sh opens the shell: sh is also the name of a zone.
	out, _ := run(image("dns-zonecheck"), "sh", "/nonexistent")
	c.check(strings.Contains(out, "/nonexistent: no such file"), "sh did not go to the program: %s", clip(out))
	// A terminal has colours without a flag, and the shell says what there is.
	out, err := run("-t", image("dns-keys"), "-json", "-nsec3hash", "- 0", "example.test")
	c.check(err == nil && strings.Contains(out, "\x1b["), "no colours on a terminal: %v %q", err, out)
	for _, p := range []string{"dns-query", "bundle"} {
		cmd := exec.CommandContext(c.ctx, "docker", "run", "--rm", "-i", "--label", label, image(p), "/bin/sh", "-i")
		cmd.Stdin = strings.NewReader("pwd\ndns-query -version\nexit\n")
		out, err := cmd.CombinedOutput()
		c.check(err == nil && strings.Contains(string(out), "Programs in this image") && strings.Contains(string(out), "/home/dns") &&
			strings.Contains(string(out), "dns-query "+version.Version), "%s, interactive: %v %s", p, err, clip(string(out)))
	}
	c.note("%d imagens com shell, sem root e com pasta gravável", len(programs)+1)
}
