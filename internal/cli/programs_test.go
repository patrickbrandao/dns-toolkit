package cli_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

// invocations returns ways to call each program that write something on stdout
// without leaving this computer. The exit codes do not matter here.
func invocations(t *testing.T) map[string][][]string {
	t.Helper()
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	zone, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Records: "@ SOA ns.x.test h.x.test 7 2 1 9 1\n@ NS ns.x.test\nns.x.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	zone.Transfer, zone.Update = true, true
	auth, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: zone.Handle})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(auth.Stop)

	dir := t.TempDir()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pcap := file("x.pcap", sampleCapture(t))
	zoneFile := file("x.zone", "@ 300 IN SOA ns.x.test. h.x.test. 7 2 1 9 1\n@ 300 IN NS ns.x.test.\nns 300 IN A 192.0.2.1\n")
	udp, tcp := srv.UDPAddr, "tcp://"+srv.TCPAddr
	_, port, _ := net.SplitHostPort(udp)
	root := []string{"-root", "127.0.0.1", "-port", port, "-timeout", "300ms"}
	with := func(args ...string) []string { return append(slices.Clone(root), args...) }
	return map[string][][]string{
		"dns-amp-scan": {{"-port", port, "-zone", "example.test", "127.0.0.1"}, {"-port", "1", "-all", "-mdns", "-mdns-port", port, "127.0.0.1"}},
		"dns-bench": {{"-qps", "50", "-duration", "200ms", udp, "example.test"},
			{"-qps", "50", "-ramp", "2", "-duration", "400ms", udp, "example.test"}},
		"dns-capture":       {{pcap}, {"-list", pcap}},
		"dns-compare":       {{"-all", "-servers", udp + "," + tcp, "example.test"}},
		"dns-compliance":    {{"-samples", "1", "-timeout", "300ms", "-types", "A", "-tls-port", "1", "-doh-url", "https://127.0.0.1:1/", "-port", port, "127.0.0.1", "example.test"}},
		"dns-delegation":    {with("example.test")},
		"dns-keys":          {with("example.test"), {"-nsec3hash", "- 0", "example.test"}},
		"dns-mdns":          {{"-to", udp, "-wait", "100ms", "www.example.test"}},
		"dns-mock":          {{}},
		"dns-monitor":       {{"-once", udp, "example.test", "nxdomain.example.test"}, {"-verbose", "-failures", "1", udp, "nxdomain.example.test"}},
		"dns-propagation":   {{"-resolvers", udp, "-expect", "192.0.2.20", "www.example.test"}, {"-list"}},
		"dns-query":         {{"@" + udp, "example.test", "A", "SOA"}, {"@" + auth.TCPAddr, "x.test", "AXFR"}},
		"dns-resolver-burn": {{"-qps", "100", "-count", "10", "-workers", "1", udp, "example.test"}, {"-qps", "100", "-count", "10", "-workers", "1", "-no-recv", udp, "example.test"}},
		"dns-trace":         {with("www.example.test")},
		"dns-update":        {{auth.UDPAddr, "x.test"}, {"-add", "new.x.test A 192.0.2.2", auth.UDPAddr, "x.test"}},
		"dns-validate":      {{"-timeout", "300ms", "-server", udp, "www.example.test"}},
		"dns-zonecheck":     {{"x.test", zoneFile}, {"-record", "www.x.test 300 A 192.0.2.1"}},
	}
}

// Every program writes text, JSON and JSON Lines, with and without colours.
func TestEveryProgramHasEveryFormat(t *testing.T) {
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", bin+string(filepath.Separator), "dnstoolkit/cmd/...").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dirs, err := os.ReadDir("../../cmd")
	if err != nil {
		t.Fatal(err)
	}
	// dns-mcp is a module of its own, and is a server: internal/dnsmcp has its tests.
	dirs = slices.DeleteFunc(dirs, func(d os.DirEntry) bool { return d.Name() == "dns-mcp" })
	calls := invocations(t)
	if len(dirs) != len(calls) {
		t.Errorf("%d programs in cmd/, %d tested here", len(dirs), len(calls))
	}
	for _, d := range dirs {
		name := d.Name()
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			levels := 0
			for _, args := range calls[name] {
				for _, format := range []string{"text", "json", "jsonl"} {
					for _, color := range []bool{false, true} {
						all := append([]string{"-format", format, "-no-color"}, args...)
						if color {
							all[2] = "-color"
						}
						out := start(t, filepath.Join(bin, name), all)
						if strings.Contains(out, "\x1b") != color {
							t.Errorf("%q: colours are wrong\n%q", all, out)
						}
						plain := ansi.ReplaceAllString(out, "")
						if problem := check(format, plain); problem != "" {
							t.Errorf("%q: %s\n%s", all, problem, out)
						}
						if format != "text" {
							levels += withLevel(t, plain)
						}
					}
				}
			}
			reports := []string{"dns-compliance", "dns-delegation", "dns-keys", "dns-update", "dns-validate", "dns-zonecheck"}
			if slices.Contains(reports, name) != (levels > 0) {
				t.Errorf("%d results have a level", levels)
			}
		})
	}
}

// A program that cannot write its result does not end with 0, or a script would
// trust a file that is empty or cut, as when the disk is full.
func TestEveryProgramNoticesThatItCannotWrite(t *testing.T) {
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", bin+string(filepath.Separator), "dnstoolkit/cmd/...").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for name, calls := range invocations(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, args := range calls {
				if slices.Contains(args, "-verbose") {
					continue // it does not end
				}
				formats := []string{"json", "jsonl"}
				if name == "dns-capture" || slices.Contains(args, "AXFR") {
					formats = append(formats, "text")
				}
				for _, format := range formats {
					stdout, err := os.Open(os.DevNull) // only for reading, so each write fails
					if err != nil {
						t.Fatal(err)
					}
					var errOut bytes.Buffer
					cmd := exec.Command(filepath.Join(bin, name), append([]string{"-format", format}, args...)...)
					cmd.Stdout, cmd.Stderr = stdout, &errOut
					_ = cmd.Run()
					stdout.Close()
					if code := cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(errOut.String(), "writing") {
						t.Errorf("-format %s %q = %d: %s", format, args, code, errOut.String())
					}
				}
			}
		})
	}
}

// withLevel counts the results of checks in JSON or JSON Lines, all of which must
// say how strongly the RFC states the requirement.
func withLevel(t *testing.T, out string) int {
	t.Helper()
	n := 0
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			if v["rfc"] != nil && v["required"] != nil {
				n++
				if level, _ := v["level"].(string); !report.Level(level).Valid() {
					t.Errorf("%v has the level %q", v["id"], level)
				}
			}
			for _, x := range v {
				walk(x)
			}
		}
	}
	for dec := json.NewDecoder(strings.NewReader(out)); ; {
		var v any
		if dec.Decode(&v) != nil {
			return n
		}
		walk(v)
	}
}

// start returns the stdout of a program, stopping it after a while if it is one
// that does not end.
func start(t *testing.T, path string, args []string) string {
	t.Helper()
	out, errOut := firstWrite{began: make(chan struct{})}, bytes.Buffer{}
	cmd := exec.Command(path, args...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(s string) bool { return strings.HasPrefix(s, "NO_COLOR=") }), "TERM=xterm")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(path, "dns-mock") || slices.Contains(args, "-verbose") {
		// These end only when told to. Not before they are up: a busy computer may take long.
		go func() {
			select {
			case <-out.began:
				time.Sleep(300 * time.Millisecond)
			case <-time.After(20 * time.Second):
			}
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}()
	}
	_ = cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != 0 && code != 1 {
		t.Errorf("%s %q = %d: %s", path, args, code, errOut.String())
	}
	return out.buf.String()
}

// firstWrite is a buffer that tells when something was written.
type firstWrite struct {
	buf   bytes.Buffer // not embedded: its ReadFrom would be used, and not Write
	once  sync.Once
	began chan struct{}
}

func (w *firstWrite) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.began) })
	return w.buf.Write(p)
}

func check(format, out string) string {
	if strings.TrimSpace(out) == "" {
		return "nothing on stdout"
	}
	switch format {
	case "json":
		dec, n := json.NewDecoder(strings.NewReader(out)), 0
		for ; ; n++ {
			var v map[string]any
			if err := dec.Decode(&v); errors.Is(err, io.EOF) {
				return ""
			} else if err != nil {
				return "invalid JSON: " + err.Error()
			}
		}
	case "jsonl":
		for sc := bufio.NewScanner(strings.NewReader(out)); sc.Scan(); {
			var v map[string]any
			if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
				return "invalid line: " + err.Error()
			}
		}
	default:
		if json.Valid([]byte(out)) {
			return "JSON instead of text"
		}
	}
	return ""
}

// sampleCapture is a pcap of raw IP packets with one query.
func sampleCapture(t *testing.T) string {
	t.Helper()
	name, err := dnsmsg.EncodeName(nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	dns := append([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, append(name, 0, 1, 0, 1)...)
	be, le := binary.BigEndian, binary.LittleEndian
	ip := []byte{0x45, 0}
	ip = be.AppendUint16(ip, uint16(28+len(dns)))
	ip = append(ip, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2)
	ip = be.AppendUint16(be.AppendUint16(ip, 40000), 53)
	ip = append(be.AppendUint16(ip, uint16(8+len(dns))), 0, 0)
	ip = append(ip, dns...)
	var out []byte
	for _, n := range []uint32{0xa1b2c3d4, 2 | 4<<16, 0, 0, 65535, 101, 1700000000, 0, uint32(len(ip)), uint32(len(ip))} {
		out = le.AppendUint32(out, n)
	}
	return string(append(out, ip...))
}
