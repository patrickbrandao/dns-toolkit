package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/version"
)

var programs = []string{"dns-amp-scan", "dns-bench", "dns-capture", "dns-compare", "dns-compliance", "dns-delegation", "dns-keys", "dns-mdns", "dns-mock",
	"dns-monitor", "dns-propagation", "dns-query", "dns-resolver-burn", "dns-trace", "dns-update", "dns-validate", "dns-zonecheck"}

const (
	noLab       = "o macOS só tem 127.0.0.1; o laboratório roda no Docker"
	noContainer = "endereços da rede do Docker, inalcançáveis a partir do Mac"
	macOnly     = "só existe no macOS"
	dockerOnly  = "só se aplica às imagens"
)

func cases() []testCase {
	var list []testCase
	for _, p := range programs {
		p := p
		list = append(list, testCase{tool: p, name: "versão, ajuda e erros de uso", run: func(c *C) { usage(c, p) }})
		if p != "dns-mdns" && p != "dns-capture" { // they need traffic; the unit tests cover them
			list = append(list, testCase{tool: p, name: "texto, JSON e JSON Lines, com e sem cor", run: func(c *C) { formats(c, p) }})
		}
	}
	for _, s := range [][2]string{{"1.1.1.1", "https://cloudflare-dns.com/dns-query"}, {"8.8.8.8", "https://dns.google/dns-query"}} {
		s := s
		list = append(list, testCase{tool: "dns-compliance", name: s[0] + " com certificado válido", internet: true, slow: true, run: func(c *C) { compliancePublic(c, s[0], s[1]) }})
	}
	for _, z := range []string{"example.com", "iana.org", "nic.br", "com.br"} {
		z := z
		list = append(list, testCase{tool: "dns-delegation", name: z + " conferida com o dig", internet: true, slow: true, limit: 4 * time.Minute, run: func(c *C) { delegationReal(c, z) }})
	}
	list = append(list, toolCases()...)
	list = append(list, mcpCases()...)
	return append(list,
		testCase{tool: "dns-compliance", name: "resolvedor BIND em todos os transportes", run: complianceBIND},
		testCase{tool: "dns-compliance", name: "autoritativo e nome não servido", run: complianceAuthority},
		testCase{tool: "dns-compliance", name: "transferência de zona aberta e -strict", run: complianceAXFR},
		testCase{tool: "dns-compliance", name: "servidor sem TCP, sem UDP e desligado", slow: true, run: complianceBroken},
		testCase{tool: "dns-compliance", name: "um pacote UDP perdido", run: complianceLoss},
		testCase{tool: "dns-compliance", name: "defeitos de EDNS, nota e achados", run: complianceFaults},
		testCase{tool: "dns-compliance", name: "perfis zonemaster e icann-rst", run: complianceProfiles},
		testCase{tool: "dns-delegation", name: "perfis zonemaster e icann-rst nas zonas do BIND", only: "docker", why: noContainer, run: delegationProfiles},
		testCase{tool: "dns-mock", name: "falhas simuladas conferidas com o dig", run: mockFaults},
		testCase{tool: "dns-mock", name: "respostas conferidas com o dig", run: mockDig},
		testCase{tool: "dns-mock", name: "encerramento e porta ocupada", run: mockStop},
		testCase{tool: "dns-mock", name: "aviso de -lab no macOS", only: "mac", why: dockerOnlyLab, run: mockLabMac},
		testCase{tool: "dns-mock", name: "IPv6 (::1) com as outras ferramentas", only: "mac", why: "o IPv6 do Docker é testado no dns-delegation", run: mockIPv6},
		testCase{tool: "dns-monitor", name: "-once nos quatro transportes", run: monitorOnce},
		testCase{tool: "dns-monitor", name: "-once com falhas", run: monitorFailures},
		testCase{tool: "dns-monitor", name: "servidor que recusa EDNS", run: monitorWithoutEDNS},
		testCase{tool: "dns-monitor", name: "contínuo: queda, volta e todos os destinos", slow: true, run: monitorContinuous},
		testCase{tool: "dns-monitor", name: "syslog local", only: "mac", why: "não há soquete de syslog no contêiner", run: monitorLocalSyslog},
		testCase{tool: "dns-delegation", name: "zona correta e zona divergente no BIND, por IPv4 e IPv6", only: "docker", why: noContainer, run: delegationBIND},
		testCase{tool: "dns-delegation", name: "TCP que só devolve erro é aviso", only: "mac", why: "a zona fica em 127.0.0.1", run: delegationTCP},
		testCase{tool: "dns-delegation", name: "17 zonas do laboratório", only: "docker", why: noLab, run: delegationLab},
		testCase{tool: "dns-delegation", name: "zonas que dependem uma da outra, com o BIND", only: "docker", why: noLab, run: delegationSiblings},
		testCase{tool: "dns-delegation", name: "zona real com DNSSEC quebrado e zona inexistente", internet: true, slow: true, limit: 4 * time.Minute, run: delegationBroken},
		testCase{tool: "dns-compare", name: "valores iguais aos do dig em 14 tipos", run: compareDig},
		testCase{tool: "dns-compare", name: "diferenças entre servidores", run: compareServers},
		testCase{tool: "dns-compare", name: "antes e depois de uma mudança real", run: compareSnapshot},
		testCase{tool: "dns-compare", name: "consultas do dnstap do BIND reenviadas", run: compareReplay},
		testCase{tool: "dns-propagation", name: "estado de cada resolvedor", run: propagationStates},
		testCase{tool: "dns-propagation", name: "-wait até a mudança chegar", run: propagationWait},
		testCase{tool: "dns-propagation", name: "-max-time e Ctrl-C com servidores mudos", run: propagationLimits},
		testCase{tool: "dns-propagation", name: "resposta atual a partir da raiz", only: "docker", why: noContainer, run: propagationRoot},
		testCase{tool: "dns-propagation", name: "resolvedores públicos", internet: true, slow: true, run: propagationPublic},
		testCase{tool: "dns-propagation", name: "medição pública do RIPE Atlas e recusa sem -yes", internet: true, run: propagationAtlas},
		testCase{tool: "dns-bench", name: "consultas contadas no servidor", alone: true, run: benchCount},
		testCase{tool: "dns-bench", name: "perda conhecida de 10%", alone: true, run: benchLoss},
		testCase{tool: "dns-bench", name: "BIND nos quatro transportes", alone: true, run: benchBIND},
		testCase{tool: "dns-bench", name: "limites, -yes e Ctrl-C", run: benchLimits},
		testCase{tool: "dns-resolver-burn", name: "contagem, water-torture e fire-and-forget com canário", alone: true, run: burnCountAndProfiles},
		testCase{tool: "dns-resolver-burn", name: "-stop-on-latency para num servidor mudo", run: burnSilence},
		testCase{tool: "dns-resolver-burn", name: "BIND nos quatro transportes, -yes e Ctrl-C", run: burnBINDAndSafety},
		testCase{tool: "dns-amp-scan", name: "resolvedor e autoritativos BIND, tamanhos conferidos com o dig", run: ampScanBIND},
		testCase{tool: "dns-amp-scan", name: "resolvedor aberto simulado, limites e -yes", run: ampScanLimits},
		testCase{tool: "bundle", name: "todos os programas na imagem", only: "docker", why: dockerOnly, run: bundle},
		testCase{tool: "bundle", name: "shell em todas as imagens", only: "docker", why: dockerOnly, run: imageShell},
	)
}

const dockerOnlyLab = "no Linux o laboratório funciona"

func usage(c *C, tool string) {
	v := c.run(tool, "-version")
	c.exit(v, 0)
	c.check(strings.HasPrefix(v.out, tool+" "+version.Version), "version: %s", v)
	h := c.run(tool, "-h")
	c.exit(h, 0)
	c.check(strings.Contains(h.out+h.err, "Usage"), "help: %s", h)
	bad := c.run(tool, "-no-such-flag")
	c.exit(bad, 2)
	c.check(bad.out == "" && bad.err != "", "usage error: %s", bad)
	if tool != "dns-mock" && tool != "dns-mdns" && !(tool == "dns-monitor" && c.t.docker) && !(tool == "dns-mcp" && !c.t.docker) { // these have defaults to run with
		o := c.run(tool)
		c.exit(o, 2)
		c.check(o.out == "", "stdout without arguments: %s", o)
	}
	c.note("versão %s", version.Version)
}

type report struct {
	Profile struct {
		Name, Notice string
		NotCovered   []string `json:"not_covered"`
	}
	Verdict      string
	Inconclusive string
	Results      []struct{ ID, Name, Status, Detail, Level string }
	Summary      struct{ Pass, Fail, Warn int }
	Schema       int `json:"schema_version"`
	Score        *int
	TopFindings  []struct{ ID, Status string } `json:"top_findings"`
	RecordScores struct{ Judged, Lowest int }  `json:"record_scores"`
}

// status returns the status of the first result with this ID whose name contains name.
func (r report) status(id, name string) string {
	for _, x := range r.Results {
		if x.ID == id && strings.Contains(x.Name, name) {
			return x.Status
		}
	}
	return "missing"
}

// levels checks what the RFC says of each check, as in docs/RFC-CHECKLIST.md.
func (c *C) levels(r report, want map[string]string) {
	for _, x := range r.Results {
		if level := want[x.ID]; level != "" {
			c.check(x.Level == level, "%s %s is %s, want %s", x.ID, x.Name, x.Level, level)
		}
	}
}

func (r report) failures() string {
	var out []string
	for _, x := range r.Results {
		if x.Status == "FAIL" {
			out = append(out, x.ID+" "+x.Name+": "+x.Detail)
		}
	}
	return clip(strings.Join(out, "; "))
}

func (c *C) want(r report, status, name string, ids ...string) {
	for _, id := range ids {
		if got := r.status(id, name); got != status {
			c.check(false, "%s %s = %s, want %s", id, name, got, status)
		}
	}
}

func complianceArgs(e endpoint, args ...string) []string {
	return append([]string{"-json", "-samples", "2", "-port", strconv.Itoa(e.dns), "-tls-port", strconv.Itoa(e.dot), "-doh-url", e.url()}, args...)
}

func complianceBIND(c *C) {
	o := c.run("dns-compliance", complianceArgs(c.t.r, "-insecure", c.t.r.host, "homolog.test")...)
	var r report
	c.exit(o, 0)
	if !c.decode(o, &r) {
		return
	}
	c.check(r.Verdict == "compliant", "verdict %q", r.Verdict)
	c.want(r, "PASS", "", "transport.udp", "transport.tcp", "transport.header", "transport.tcp-reuse", "transport.dot", "transport.doh-post",
		"transport.doh-get", "edns.support", "edns.badvers", "edns.unknown-flag", "edns.no-opt", "negative.nxdomain", "negative.nodata", "security.axfr")
	c.levels(r, map[string]string{"transport.udp": "MUST", "transport.tcp-reuse": "SHOULD", "protocol.any": "MAY", "transport.header": "NONE", "security.axfr": "SHOULD"})
	if c.check(r.Schema == 1 && r.Score != nil && *r.Score >= 90, "schema %d, score %v", r.Schema, r.Score) {
		c.note("%d PASS, %d WARN, %d FAIL; nota %d", r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, *r.Score)
	}
	// The certificate is self-signed: without -insecure DoT must fail, and
	// being optional it must not change the exit code.
	o = c.run("dns-compliance", complianceArgs(c.t.r, c.t.r.host, "homolog.test")...)
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.status("transport.dot", "") != "PASS" && r.status("transport.doh-post", "") != "PASS", "self-signed certificate accepted")
	}
	text := c.run("dns-compliance", "-insecure", "-samples", "1", "-port", strconv.Itoa(c.t.r.dns), c.t.r.host, "homolog.test")
	c.check(strings.Contains(text.out, "§ RFC 7766 §6.2.1 · SHOULD"), "no level in the text: %s", text)
	c.check(text.code == 0 && strings.Contains(text.out, "RESULT: COMPLIANT") && !strings.Contains(text.out, "\x1b["), "text: %s", text)
}

func complianceAuthority(c *C) {
	o := c.run("dns-compliance", complianceArgs(c.t.a, "-insecure", c.t.a.host, "homolog.test")...)
	var r report
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.Verdict == "compliant", "verdict %q", r.Verdict)
		c.want(r, "PASS", "", "transport.udp", "transport.tcp", "dnssec.dnskey")
	}
	args := complianceArgs(c.t.a, "-insecure", c.t.a.host, "not-served.example")
	o = c.run("dns-compliance", args...)
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.Verdict == "inconclusive", "verdict for REFUSED: %q", r.Verdict)
	}
	c.exit(c.run("dns-compliance", append([]string{"-strict"}, args...)...), 1)
	c.note("zona servida: conforme; REFUSED: inconclusivo")
}

func complianceAXFR(c *C) {
	args := complianceArgs(c.t.a, "-insecure", c.t.a.host, "open.test")
	o := c.run("dns-compliance", args...)
	var r report
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.want(r, "FAIL", "", "security.axfr")
		c.check(r.Verdict == "compliant-core", "verdict %q", r.Verdict)
	}
	c.exit(c.run("dns-compliance", append([]string{"-strict"}, args...)...), 1)
	// A name inside the zone must show the same: the whole zone is asked for.
	o = c.run("dns-compliance", complianceArgs(c.t.a, "-insecure", c.t.a.host, "www.open.test")...)
	var inside report
	if c.exit(o, 0); c.decode(o, &inside) {
		c.want(inside, "FAIL", "", "security.axfr")
	}
	c.note("AXFR aberto detectado, também por um nome dentro da zona")
}

// complianceProfiles runs the same servers with each profile: only the severity,
// the exit code and the choice of checks change.
func complianceProfiles(c *C) {
	for _, x := range []struct {
		profile, flag, id, status string
		exit                      int
	}{
		{"zonemaster", "", "transport.tcp", "PASS", 0}, {"icann-rst", "", "transport.tcp", "PASS", 0},
		{"zonemaster", "-no-tcp", "transport.tcp", "WARN", 0}, {"icann-rst", "-no-tcp", "transport.tcp", "FAIL", 1},
		{"zonemaster", "-fault=unknown-option", "edns.unknown-option", "WARN", 0}, {"icann-rst", "-fault=unknown-option", "edns.unknown-option", "FAIL", 1},
	} {
		args := []string{}
		if x.flag != "" {
			args = append(args, x.flag)
		}
		e, _, stop, _ := c.mock(args...)
		o := c.run("dns-compliance", "-json", "-samples", "1", "-timeout", "500ms", "-port", strconv.Itoa(e.dns), "-profile", x.profile, e.host, "example.test")
		stop()
		var r report
		c.exit(o, x.exit)
		if c.decode(o, &r) {
			c.want(r, x.status, "", x.id)
			c.profile(r, x.profile)
			c.check(r.status("transport.dot", "") == "missing", "DoT was tested: %s", o)
		}
	}
	c.exit(c.run("dns-compliance", "-profile", "nope", c.t.a.host, "example.test"), 2)
	c.note("sem TCP: aviso em zonemaster, falha em icann-rst")
}

// profile checks that the report says what the profile is not.
func (c *C) profile(r report, name string) {
	c.check(r.Profile.Name == name && strings.Contains(r.Profile.Notice, "certifies nothing") && len(r.Profile.NotCovered) > 0, "profile: %+v", r.Profile)
}

func delegationProfiles(c *C) {
	root := net4 + "10," + net6 + "10"
	for _, x := range []struct {
		profile, zone, id, status string
		exit                      int
	}{
		{"zonemaster", "homolog.test", "ns.authoritative", "PASS", 0}, {"icann-rst", "homolog.test", "ns.ipv6", "PASS", 0},
		{"zonemaster", "drift.test", "consistency.serial", "WARN", 0}, {"zonemaster", "absent.test", "delegation.parent", "FAIL", 1},
	} {
		o := c.run("dns-delegation", "-json", "-root", root, "-profile", x.profile, x.zone)
		var r report
		c.exit(o, x.exit)
		if c.decode(o, &r) {
			c.want(r, x.status, "", x.id)
			c.profile(r, x.profile)
		}
	}
	c.note("zona assinada, com IPv6 e dois servidores iguais: sem erro nos dois perfis")
}

var ports int64 = 15400

// mock starts dns-mock on the target and returns how the other programs and
// dig reach it.
func (c *C) mock(args ...string) (e endpoint, digHost string, stop, start func()) {
	if c.t.docker {
		name := fmt.Sprintf("%s-mock-%d", network, atomic.AddInt64(&containerSeq, 1))
		e = endpoint{name, 5533, 8853, 8443}
		run := []string{"run", "-d", "--label", label, "--name", name, "--network", network, image("dns-mock")}
		if len(args) > 0 {
			run = append(append(run, "-host", "0.0.0.0", "-port", "5533", "-tls-port", "8853", "-doh-port", "8443"), args...)
		}
		_, err := docker(c.ctx, run...)
		c.check(err == nil, "%v", err)
		c.cleanup(func() { _, _ = sh(c.ctx, "", "docker", "rm", "-f", name) })
		time.Sleep(500 * time.Millisecond)
		return e, name, func() { _, _ = docker(c.ctx, "stop", name) }, func() { _, _ = docker(c.ctx, "start", name) }
	}
	p := int(atomic.AddInt64(&ports, 3))
	e = endpoint{"127.0.0.1", p, p + 1, p + 2}
	all := append([]string{"-port", strconv.Itoa(p), "-tcp-port", strconv.Itoa(p), "-tls-port", strconv.Itoa(p + 1), "-doh-port", strconv.Itoa(p + 2)}, args...)
	var cmd *exec.Cmd
	start = func() {
		cmd = exec.Command(filepath.Join("bin", "dns-mock"), all...)
		c.check(cmd.Start() == nil, "dns-mock did not start")
		time.Sleep(500 * time.Millisecond)
	}
	stop = func() {
		if cmd != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
			cmd = nil
		}
	}
	start()
	c.cleanup(stop)
	return e, "host.docker.internal", stop, start
}

func complianceBroken(c *C) {
	for flag, id := range map[string]string{"-no-tcp": "transport.tcp", "-no-udp": "transport.udp"} {
		e, _, _, _ := c.mock(flag)
		o := c.run("dns-compliance", complianceArgs(e, "-insecure", "-timeout", "500ms", "-types", "A", e.host, "example.test")...)
		var r report
		c.exit(o, 1)
		if c.decode(o, &r) {
			c.want(r, "FAIL", "", id)
			c.check(r.Verdict == "non-compliant", "verdict %q", r.Verdict)
		}
	}
	off := endpoint{c.t.a.host, 9, 9, 9}
	o := c.run("dns-compliance", complianceArgs(off, "-timeout", "500ms", off.host, "example.test")...)
	c.exit(o, 1)
	c.check(o.took < 45*time.Second, "took %s with the server off", o.took)
	c.note("desligado: termina em %.0f s", o.took.Seconds())
}

func compliancePublic(c *C, server, url string) {
	o := c.run("dns-compliance", "-json", "-samples", "2", "-timeout", "4s", "-doh-url", url, server, "example.com")
	var r report
	if c.decode(o, &r) {
		c.check(o.code == 0, "exit %d: %s", o.code, r.failures())
		c.want(r, "PASS", "", "transport.udp", "transport.tcp", "transport.dot", "transport.dot-cert", "transport.doh-post")
		c.note("%s", r.Verdict)
	}
}

// complianceLoss loses the query of the mandatory check, which comes after one
// latency sample.
func complianceLoss(c *C) {
	srv, err := startCounter(0, 2)
	if !c.check(err == nil, "%v", err) {
		return
	}
	defer srv.conn.Close()
	o := c.run("dns-compliance", "-json", "-samples", "1", "-timeout", "500ms", "-types", "A", "-port", strconv.Itoa(srv.port), c.t.host, "example.test")
	var r report
	if c.decode(o, &r) {
		c.want(r, "PASS", "", "transport.udp")
		c.check(strings.Contains(o.out, "this is the second"), "the report does not mention the lost query")
		c.note("repetida e informada no relatório")
	}
}

// complianceFaults finds the defects of a server that breaks the EDNS rules.
func complianceFaults(c *C) {
	e, _, _, _ := c.mock("-fault", "always-opt,unknown-flag,unknown-option")
	args := complianceArgs(e, "-insecure", e.host, "example.test")
	o := c.run("dns-compliance", args...)
	var r report
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.want(r, "FAIL", "", "edns.no-opt", "edns.unknown-flag", "edns.unknown-option")
		c.check(r.Verdict == "compliant-core" && len(r.TopFindings) == 3 && r.TopFindings[0].Status == "FAIL" && r.Score != nil && *r.Score < 95,
			"verdict %q, %d findings, score %v", r.Verdict, len(r.TopFindings), r.Score)
	}
	e, _, _, _ = c.mock("-fault", "wrong-id")
	o = c.run("dns-compliance", complianceArgs(e, "-insecure", e.host, "example.test")...)
	var broken report
	c.exit(o, 1)
	if c.decode(o, &broken) {
		c.check(broken.Score != nil && *broken.Score < 50, "score %v with a mandatory failure", broken.Score)
	}
	// TCP that only answers with an error is not TCP that works.
	e, _, _, _ = c.mock("-fault", "refuse-tcp")
	args = complianceArgs(e, "-insecure", e.host, "example.test")
	o = c.run("dns-compliance", args...)
	var refused report
	c.exit(o, 0)
	if c.decode(o, &refused) {
		c.want(refused, "PASS", "", "transport.udp")
		c.want(refused, "WARN", "", "transport.tcp")
		c.check(refused.Verdict == "inconclusive", "verdict for TCP with REFUSED: %q", refused.Verdict)
	}
	c.exit(c.run("dns-compliance", append([]string{"-strict"}, args...)...), 1)
	c.note("3 defeitos achados; falha obrigatória limita a nota; TCP que só recusa: inconclusivo")
}

// mockFaults checks with dig that the faults are what they say.
func mockFaults(c *C) {
	for fault, tc := range map[string]struct{ args, want, not string }{
		"servfail":       {"", "status: SERVFAIL", ""},
		"refused":        {"+tcp", "status: REFUSED", ""},
		"refuse-tcp":     {"+tcp", "status: REFUSED", "192.0.2.20"},
		"truncate":       {"+ignore", " tc ", "192.0.2.20"},
		"badvers":        {"+noednsnegotiation", "status: BADVERS", ""},
		"unknown-flag":   {"+ednsflags=0x40", "status: FORMERR", ""},
		"unknown-option": {"+ednsopt=65001:00", "status: FORMERR", ""},
		"echo-flags":     {"+ednsflags=0x40", "MBZ: 0x0040", ""},
		"always-opt":     {"+noedns", "OPT PSEUDOSECTION", ""},
		"clear-do":       {"+dnssec", "flags:; udp", "flags: do"},
		"no-edns":        {"", "192.0.2.20", "OPT PSEUDOSECTION"},
		"reject-edns":    {"", "status: FORMERR", "192.0.2.20"},
		"drop":           {"", "timed out", "192.0.2.20"},
		"wrong-id":       {"", "ID mismatch", "192.0.2.20"},
		"delay=300ms":    {"", "Query time: 3", ""},
	} {
		e, host, _, _ := c.mock("-fault", fault)
		args := []string{"exec", network + "-a", "dig", "@" + host, "-p", strconv.Itoa(e.dns), "+time=1", "+tries=1", "www.example.test", "A"}
		if tc.args != "" {
			args = append(args, tc.args)
		}
		// Not dig(), which hides the timeouts and is fine when they are.
		out, _ := docker(c.ctx, args...)
		c.check(strings.Contains(out, tc.want) && (tc.not == "" || !strings.Contains(out, tc.not)), "%s: %s", fault, clip(out))
	}
	c.exit(c.run("dns-mock", "-fault", "nope"), 2)
	c.note("15 falhas vistas pelo dig")
}

func mockDig(c *C) {
	e, host, _, _ := c.mock()
	for name, args := range map[string][]string{
		"UDP": {"-p", strconv.Itoa(e.dns)}, "TCP": {"+tcp", "-p", strconv.Itoa(e.dns)},
		"DoT": {"+tls", "-p", strconv.Itoa(e.dot)}, "DoH": {"+https", "-p", strconv.Itoa(e.doh)},
	} {
		out, err := dig(c.ctx, append([]string{"@" + host, "+time=3", "+tries=2", "www.example.test", "A"}, args...)...)
		c.check(err == nil && strings.Contains(out, "status: NOERROR") && strings.Contains(out, "192.0.2.20") &&
			!strings.Contains(strings.ToLower(out), "warning") && !strings.Contains(out, "malformed"), "%s: %v %s", name, err, clip(out))
	}
	out, err := dig(c.ctx, "@"+host, "-p", strconv.Itoa(e.dns), "missing.example.test", "A")
	c.check(err == nil && strings.Contains(out, "status: NXDOMAIN") && strings.Contains(out, "SOA"), "NXDOMAIN: %v %s", err, clip(out))
	// dig refuses to parse a malformed HTTPS record.
	out, err = dig(c.ctx, "@"+host, "-p", strconv.Itoa(e.dns), "+short", "example.test", "HTTPS")
	c.check(err == nil && strings.TrimSpace(out) == `1 . alpn="h2"`, "HTTPS: %v %s", err, clip(out))
	c.note("UDP, TCP, DoT e DoH")
}

func mockStop(c *C) {
	for _, sig := range []os.Signal{syscall.SIGTERM, os.Interrupt} {
		o := c.runWith(opts{after: 2 * time.Second, sig: sig}, "dns-mock", "-port", "0")
		c.exit(o, 0)
		c.check(o.took < 6*time.Second, "%s: took %s to stop", sig, o.took)
	}
	if c.t.docker {
		return
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if c.check(err == nil, "%v", err) {
		defer conn.Close()
		o := c.runWith(opts{after: 3 * time.Second, sig: syscall.SIGTERM}, "dns-mock", "-port", strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port))
		c.check(o.code == 1 && o.err != "", "port in use: %s", o)
	}
}

func mockLabMac(c *C) {
	o := c.run("dns-mock", "-lab", "-port", "15533")
	c.exit(o, 1)
	c.check(strings.Contains(o.err, "Docker"), "no hint: %s", o)
}

func mockIPv6(c *C) {
	p := int(atomic.AddInt64(&ports, 3))
	cmd := exec.Command(filepath.Join("bin", "dns-mock"), "-host", "::1", "-port", strconv.Itoa(p), "-tcp-port", strconv.Itoa(p), "-tls-port", strconv.Itoa(p+1), "-doh-port", strconv.Itoa(p+2))
	if !c.check(cmd.Start() == nil, "dns-mock did not start on ::1") {
		return
	}
	defer func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() }()
	time.Sleep(500 * time.Millisecond)
	s := fmt.Sprintf("[::1]:%d", p)
	c.exit(c.run("dns-compliance", "-insecure", "-samples", "1", "-tls-port", strconv.Itoa(p+1), "-doh-url", fmt.Sprintf("https://[::1]:%d/dns-query", p+2), s, "example.test"), 0)
	c.exit(c.run("dns-monitor", "-once", s, "example.test"), 0)
	c.exit(c.run("dns-compare", "-insecure", "-servers", fmt.Sprintf("%s,tcp://%s,dot://[::1]:%d,https://[::1]:%d/dns-query", s, s, p+1, p+2), "example.test"), 0)
	c.exit(c.run("dns-propagation", "-resolvers", s, "-expect", "192.0.2.20", "www.example.test"), 0)
	c.exit(c.run("dns-bench", "-qps", "100", "-duration", "1s", "-max-loss", "0", s, "example.test"), 0)
	c.note("cinco ferramentas por ::1")
}

func monitorOnce(c *C) {
	r := c.t.r
	for name, args := range map[string][]string{
		"udp": {r.udp()}, "tcp": {"-transport", "tcp", r.udp()},
		"dot": {"-transport", "dot", "-insecure", fmt.Sprintf("%s:%d", r.host, r.dot)},
		"doh": {"-transport", "doh", "-insecure", "-doh-url", r.url(), r.host},
	} {
		o := c.run("dns-monitor", append(append([]string{"-once", "-json"}, args...), "www.homolog.test")...)
		var ev struct {
			OK        bool
			Transport string
		}
		c.exit(o, 0)
		if c.decode(o, &ev) {
			c.check(ev.OK && ev.Transport == name, "%s: %s", name, o)
		}
	}
	o := c.run("dns-monitor", "-once", "-kind", "authoritative", c.t.a.udp(), "homolog.test", "drift.test")
	c.exit(o, 0)
	c.check(strings.Count(o.out, "OK") == 2, "authoritative: %s", o)
	c.note("UDP, TCP, DoT e DoH; recursivo e autoritativo")
}

// monitorWithoutEDNS uses a server that answers FORMERR to EDNS, as servers without it
// must. It is not down, and what it serves can be compared.
func monitorWithoutEDNS(c *C) {
	e, _, _, _ := c.mock("-fault", "reject-edns")
	for _, args := range [][]string{{e.udp(), "www.example.test"}, {"-kind", "authoritative", e.udp(), "example.test"}} {
		o := c.run("dns-monitor", append([]string{"-once"}, args...)...)
		c.exit(o, 0)
		c.check(strings.Contains(o.out, "OK") && strings.Contains(o.out, "without EDNS"), "%s", o)
	}
	o := c.run("dns-compare", "-json", "-types", "A", "-servers", e.udp()+","+e.tcp(), "www.example.test")
	c.exit(o, 0)
	c.check(strings.Contains(o.out, "192.0.2.20") && strings.Contains(o.out, `"no_edns"`), "%s", o)
	c.note("consultado de novo sem EDNS; dns-monitor e dns-compare")
}

func monitorFailures(c *C) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"nxdomain": {[]string{c.t.r.udp(), "missing.homolog.test"}, "NXDOMAIN"},
		"bogus":    {[]string{c.t.r.udp(), "www.bogus.test"}, "SERVFAIL"},
		"ra":       {[]string{c.t.a.udp(), "www.homolog.test"}, "recursi"},
		"zone":     {[]string{"-kind", "authoritative", c.t.a.udp(), "not-served.example"}, "REFUSED"},
		"latency":  {[]string{"-max-latency", "1us", c.t.r.udp(), "www.homolog.test"}, "ms"},
		"off":      {[]string{"-timeout", "500ms", c.t.a.host + ":9", "www.homolog.test"}, "FAIL"},
	} {
		o := c.run("dns-monitor", append([]string{"-once"}, tc.args...)...)
		c.exit(o, 1)
		c.check(strings.Contains(o.out, tc.want), "%s: no %q in %s", name, tc.want, o)
	}
	dir := c.tempDir()
	_ = os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"sensors":[{"name":"x","kind":"recursive","servr":"1.1.1.1"}]}`), 0o644)
	o := opts{dir: dir}
	c.exit(c.runWith(o, "dns-monitor", "-once", "-config", c.path(o, "bad.json")), 2)
	e, _, _, _ := c.mock()
	for exact, code := range map[bool]int{false: 0, true: 1} {
		conf, _ := json.Marshal(map[string]any{"sensors": []any{map[string]any{"name": "x", "kind": "recursive", "server": e.udp(),
			"names": []string{"example.test"}, "record": "TXT", "expect": []string{"v=spf1 -all"}, "expect_exact": exact}}})
		_ = os.WriteFile(filepath.Join(dir, "exact.json"), conf, 0o644)
		out := c.runWith(o, "dns-monitor", "-once", "-config", c.path(o, "exact.json"))
		c.exit(out, code)
		c.check(strings.Contains(out.out, "was not expected") == exact, "expect_exact %v: %s", exact, out)
	}
	c.note("NXDOMAIN, SERVFAIL de DNSSEC, REFUSED, sem recursão, lento, desligado e valor a mais")
}

func monitorContinuous(c *C) {
	e, _, stop, start := c.mock()
	var sys, hook inbox
	var refused int64
	conn, err := startSyslog(&sys)
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { conn.Close() })
	web := startWebhook(&hook, &refused)
	c.cleanup(web.Close)
	dir := c.tempDir()
	o := opts{dir: dir, after: 16 * time.Second, sig: syscall.SIGTERM}
	jsonl := c.path(o, "events.jsonl")
	conf, _ := json.Marshal(map[string]any{
		"interval": "1s", "timeout": "700ms", "failures": 2,
		"sensors": []any{
			map[string]any{"name": "mock", "kind": "recursive", "server": e.udp(), "names": []string{"www.example.test"}, "expect": []string{"192.0.2.20"}},
			map[string]any{"name": "bind", "kind": "authoritative", "server": c.t.a.host, "port": c.t.a.dns, "domains": []string{"homolog.test"}},
		},
		"notify": map[string]any{
			"jsonl":   jsonl,
			"syslog":  map[string]any{"address": fmt.Sprintf("udp://%s:%d", c.t.host, conn.LocalAddr().(*net.UDPAddr).Port), "facility": "local0"},
			"webhook": map[string]any{"url": fmt.Sprintf("http://%s:%s/dns", c.t.host, web.URL[strings.LastIndex(web.URL, ":")+1:]), "headers": map[string]string{"Authorization": "Bearer homologation"}},
		},
	})
	file := filepath.Join(dir, "monitor.json")
	_ = os.WriteFile(file, conf, 0o644)
	args := []string{"-config", file}
	if c.t.docker { // the image reads this path by default
		o.mounts, args = []string{file + ":/etc/dns-monitor.json:ro"}, nil
	}
	done := make(chan output, 1)
	go func() { done <- c.runWith(o, "dns-monitor", args...) }()
	time.Sleep(4 * time.Second)
	stop()
	time.Sleep(5 * time.Second)
	start()
	res := <-done
	c.exit(res, 0)
	c.check(res.took < 20*time.Second, "took %s to stop after SIGTERM", res.took)
	data, _ := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	for name, lines := range map[string][]string{"jsonl": strings.Split(strings.TrimSpace(string(data)), "\n"), "webhook": hook.all()} {
		var got []string
		for _, l := range lines {
			var ev struct{ Event, Sensor string }
			_ = json.Unmarshal([]byte(l), &ev)
			got = append(got, ev.Event+" "+ev.Sensor)
		}
		c.check(strings.Join(got, ",") == "failure mock,recovery mock", "%s: %q", name, got)
	}
	msgs := sys.all()
	// local0 = 16: error is <131>, notice <133> (RFC 5424).
	c.check(len(msgs) == 2 && strings.HasPrefix(msgs[0], "<131>1 ") && strings.HasPrefix(msgs[1], "<133>1 "), "syslog: %q", msgs)
	c.check(atomic.LoadInt64(&refused) == 3, "webhook got %d requests, want 3: one refused and repeated", refused)
	c.check(strings.Contains(res.out, "mock"), "stdout: %s", res)
	c.note("1 queda e 1 volta em stdout, JSONL, syslog e webhook")
}

func monitorLocalSyslog(c *C) {
	name := fmt.Sprintf("h%d.homolog.test", time.Now().UnixNano())
	c.runWith(opts{after: 4 * time.Second, sig: syscall.SIGTERM}, "dns-monitor", "-interval", "1s", "-failures", "1", "-syslog", "local", c.t.r.udp(), name)
	for i := 0; i < 5; i++ {
		out, err := sh(c.ctx, "", "/usr/bin/log", "show", "--last", "1m", "--style", "compact", "--predicate", `process == "dns-monitor" OR eventMessage CONTAINS "`+name+`"`)
		if err == nil && strings.Contains(out, name) {
			c.note("encontrado no log unificado")
			return
		}
		time.Sleep(time.Second)
	}
	c.check(false, "the event is not in the system log")
}

func delegationBIND(c *C) {
	root := net4 + "10," + net6 + "10"
	o := c.run("dns-delegation", "-json", "-root", root, "homolog.test")
	var r report
	c.exit(o, 0)
	if !c.decode(o, &r) {
		return
	}
	for _, addr := range []string{net4 + "11", net6 + "11", net4 + "12", net6 + "12"} {
		c.want(r, "PASS", addr, "ns.udp", "ns.tcp", "ns.authoritative", "ns.recursion")
	}
	c.want(r, "PASS", "", "delegation.parent", "delegation.glue", "delegation.glue-match", "consistency.parent-child", "consistency.serial", "dnssec.ds", "dnssec.signatures")
	c.check(r.Summary.Fail == 0, "failures: %s", o)
	// The root over IPv6 only.
	c.exit(c.run("dns-delegation", "-root", net6+"10", "homolog.test"), 0)
	o = c.run("dns-delegation", "-json", "-root", root, "drift.test")
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.want(r, "WARN", "", "consistency.serial")
	}
	o = c.run("dns-delegation", "-json", "-root", root, "absent.test")
	c.exit(o, 1)
	c.note("DS e assinaturas do dnssec-signzone aceitos; 4 endereços, 2 deles IPv6")
}

// delegationTCP checks a zone in a server that refuses everything over TCP. The same
// server has the parent zone.
func delegationTCP(c *C) {
	zones, err := mockdns.NewAuthority(
		mockdns.Zone{Name: "test", Records: "@ SOA ns1.test h.test 1 7200 3600 1209600 60\n@ NS ns1.test\nns1.test A 127.0.0.1\nz.test NS ns1.z.test\nns1.z.test A 127.0.0.1"},
		mockdns.Zone{Name: "z.test", Records: "@ SOA ns1.z.test h.z.test 1 7200 3600 1209600 60\n@ NS ns1.z.test\nns1.z.test A 127.0.0.1"})
	if !c.check(err == nil, "%v", err) {
		return
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: zones.Handle, Faults: mockdns.Faults{RefuseTCP: true}})
	if !c.check(err == nil, "%v", err) {
		return
	}
	defer s.Stop()
	_, port, _ := net.SplitHostPort(s.UDPAddr)
	for _, x := range []struct {
		code   int
		status string
		args   []string
	}{{0, "WARN", nil}, {1, "WARN", []string{"-strict"}}, {1, "FAIL", []string{"-profile", "icann-rst"}}} {
		o := c.run("dns-delegation", append(x.args, "-json", "-root", "127.0.0.1", "-port", port, "z.test")...)
		var r report
		c.exit(o, x.code)
		if c.decode(o, &r) {
			c.want(r, "PASS", "", "ns.udp", "ns.authoritative")
			c.want(r, x.status, "", "ns.tcp")
			c.check(strings.Contains(o.out, "over TCP: server answered REFUSED"), "%s", o)
		}
	}
	c.note("saída 0 com aviso, 1 com -strict e com icann-rst")
}

// delegationLab checks the finding each lab zone was built to show.
func delegationLab(c *C) {
	zones := []struct{ zone, exit, status, id string }{
		{"good", "0", "PASS", "dnssec.ds"}, {"plain", "0", "PASS", "delegation.parent"}, {"lame", "1", "FAIL", "ns.authoritative"},
		{"dead", "1", "FAIL", "ns.udp"}, {"stale", "0", "WARN", "consistency.serial"}, {"mismatch", "0", "WARN", "consistency.parent-child"},
		{"single", "0", "WARN", "delegation.ns-count"}, {"noglue", "1", "FAIL", "delegation.glue"}, {"badds", "0", "FAIL", "dnssec.ds"},
		{"expired", "0", "FAIL", "dnssec.signatures"}, {"open", "0", "WARN", "ns.recursion"}, {"outside", "0", "PASS", "delegation.glue"},
		{"loop", "1", "FAIL", "ns.address"}, {"alias", "0", "FAIL", "ns.cname"}, {"forged", "0", "PASS", "dnssec.signatures"},
		{"badnsec", "0", "PASS", "dnssec.signatures"}, {"sibling", "0", "FAIL", "delegation.sibling-glue"},
	}
	script := "dns-mock -lab -port 5533 >/dev/null & sleep 1\n"
	for _, z := range zones {
		script += fmt.Sprintf("dns-delegation -json -timeout 700ms -root 127.0.0.1 -port 5533 %s.test > /tmp/o; echo \"@@ %s $?\"; cat /tmp/o\n", z.zone, z.zone)
	}
	out, err := docker(c.ctx, "run", "--rm", "--label", label, image("bundle"), "sh", "-c", script)
	if !c.check(err == nil, "%v", err) {
		return
	}
	parts := strings.Split(out, "@@ ")[1:]
	if !c.check(len(parts) == len(zones), "%d results", len(parts)) {
		return
	}
	for i, z := range zones {
		head, body, _ := strings.Cut(parts[i], "\n")
		var r report
		err := json.Unmarshal([]byte(body), &r)
		found := false
		for _, x := range r.Results {
			found = found || x.ID == z.id && x.Status == z.status
		}
		c.check(err == nil && head == z.zone+" "+z.exit && found, "%s: %q, no %s %s (%v)", z.zone, head, z.status, z.id, err)
	}
	c.note("%d zonas com o achado esperado", len(zones))
}

func delegationReal(c *C, zone string) {
	// One server of iana.org takes about 3 s over TCP, with dig too.
	o := c.run("dns-delegation", "-json", "-timeout", "10s", zone)
	var r report
	if !c.decode(o, &r) {
		return
	}
	c.check(o.code == 0, "exit %d: %s", o.code, r.failures())
	out, err := dig(c.ctx, "@1.1.1.1", "+short", "NS", zone)
	want := strings.Fields(strings.ToLower(out))
	c.check(err == nil && len(want) > 0, "dig: %v", err)
	seen := map[string]bool{}
	for _, x := range r.Results {
		if x.ID == "ns.address" {
			seen[strings.ToLower(x.Name)+"."] = true
		}
	}
	for _, ns := range want {
		c.check(seen[ns], "dig lists %s, dns-delegation does not: %v", ns, seen)
	}
	c.check(len(seen) == len(want), "%d servers, dig has %d", len(seen), len(want))
	c.note("os mesmos %d NS", len(want))
}

func delegationBroken(c *C) {
	o := c.run("dns-delegation", "-json", "dnssec-failed.org")
	var r report
	if c.decode(o, &r) {
		c.check(o.code == 0, "exit %d: %s", o.code, r.failures())
		c.want(r, "FAIL", "", "dnssec.ds")
	}
	c.exit(c.run("dns-delegation", "this-zone-does-not-exist-homologation.com"), 1)
	c.note("DS de dnssec-failed.org reprovado")
}

var digTypes = map[string][]string{
	"all.homolog.test":   {"A", "AAAA", "MX", "TXT", "SRV", "CAA", "NAPTR", "TLSA", "SVCB", "HTTPS"},
	"homolog.test":       {"NS", "SOA", "DNSKEY"},
	"alias.homolog.test": {"CNAME", "A"},
	"big.homolog.test":   {"TXT"},
}

var separators = regexp.MustCompile(`["\s]+`)

// compact removes what dig and the programs may write differently: case,
// quotes and spaces.
func compact(s string) string { return strings.ToLower(separators.ReplaceAllString(s, "")) }

func compareDig(c *C) {
	o := opts{dir: c.tempDir()}
	var list strings.Builder
	n := 0
	for name, types := range digTypes {
		fmt.Fprintf(&list, "%s %s # comment\n", name, strings.Join(types, ","))
		n += len(types)
	}
	o.stdin = list.String()
	res := c.runWith(o, "dns-compare", "-norecurse", "-servers", c.t.a.udp(), "-file", "-", "-save", c.path(o, "a.json"))
	c.exit(res, 0)
	data, _ := os.ReadFile(filepath.Join(o.dir, "a.json"))
	var snap struct {
		Entries []struct {
			Name, Type string
			Answer     struct {
				Records []struct{ Name, Type, Data string }
			}
		}
	}
	c.check(json.Unmarshal(data, &snap) == nil && len(snap.Entries) == n, "%d entries, want %d", len(snap.Entries), n)
	for _, e := range snap.Entries {
		var got, want []string
		for _, r := range e.Answer.Records {
			got = append(got, r.Type+" "+compact(r.Data))
		}
		out, err := dig(c.ctx, "@127.0.0.1", "+norec", "+noall", "+answer", "+nosplit", e.Name, e.Type)
		c.check(err == nil, "%v", err)
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if f := strings.Fields(l); len(f) > 4 {
				want = append(want, f[3]+" "+compact(strings.Join(f[4:], " ")))
			}
		}
		for i := range want { // the programs write names without the final dot
			want[i] = dotless(want[i])
		}
		for i := range got {
			got[i] = dotless(got[i])
		}
		sort.Strings(got)
		sort.Strings(want)
		c.check(len(want) > 0 && strings.Join(got, "\n") == strings.Join(want, "\n"), "%s %s: got %q, dig %q", e.Name, e.Type, got, want)
	}
	c.note("%d respostas idênticas às do dig, uma delas truncada em UDP", n)
}

var finalDot = regexp.MustCompile(`([a-z])\.`)

func dotless(s string) string {
	typ, rest, _ := strings.Cut(s, " ")
	return typ + " " + finalDot.ReplaceAllString(rest, "$1")
}

type comparison struct {
	Compared, Different int
	Results             []struct {
		Name, Type, Server string
		Equal              bool
	}
}

func compareServers(c *C) {
	a, b, r := c.t.a, c.t.b, c.t.r
	all := strings.Join([]string{a.udp(), a.tcp(), a.tls(), a.url(), b.udp()}, ",")
	o := c.run("dns-compare", "-norecurse", "-insecure", "-servers", all, "homolog.test", "all.homolog.test", "missing.homolog.test")
	c.exit(o, 0)
	o = c.run("dns-compare", "-json", "-norecurse", "-types", "A,NS", "-servers", a.udp()+","+b.udp(), "www.drift.test", "mail.drift.test", "drift.test")
	var v comparison
	c.exit(o, 1)
	if c.decode(o, &v) {
		c.check(v.Compared == 6 && v.Different == 1, "compared %d, different %d", v.Compared, v.Different)
		for _, x := range v.Results {
			c.check(x.Equal != (x.Name == "www.drift.test" && x.Type == "A"), "%+v", x)
		}
	}
	// Both parents answer with a referral, whose NS are not in the answer section.
	o = c.run("dns-compare", "-json", "-norecurse", "-types", "NS,A", "-servers", a.udp()+","+b.udp(), "moved.drift.test", "kept.drift.test")
	v = comparison{}
	c.exit(o, 1)
	if c.decode(o, &v) {
		c.check(v.Compared == 4 && v.Different == 2 && strings.Contains(o.out, "extra   moved.drift.test NS new.example.net"), "delegations: %s", o)
	}
	// The resolver sets RA and not AA; the values are the same.
	c.exit(c.run("dns-compare", "-types", "A", "-servers", a.udp()+","+r.udp(), "www.homolog.test"), 0)
	c.exit(c.run("dns-compare", "-types", "A", "-flags", "-servers", a.udp()+","+r.udp(), "www.homolog.test"), 1)
	c.exit(c.run("dns-compare", "-timeout", "500ms", "-types", "A", "-servers", a.udp()+","+a.host+":9", "www.homolog.test"), 1)
	c.note("UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada")
}

func compareSnapshot(c *C) {
	o, name := opts{dir: c.tempDir()}, c.t.name+"save"
	file := c.path(o, "before.json")
	c.exit(c.runWith(o, "dns-compare", "-norecurse", "-types", "A", "-servers", c.t.b.udp(), "-save", file, name+".change.test"), 0)
	again := []string{"-norecurse", "-servers", c.t.b.udp(), "-baseline", file}
	c.exit(c.runWith(o, "dns-compare", again...), 0)
	err := update(c.ctx, name, "192.0.2.99")
	c.check(err == nil, "%v", err)
	res := c.runWith(o, "dns-compare", again...)
	c.exit(res, 1)
	c.check(strings.Contains(res.out, "192.0.2.99") && strings.Contains(res.out, "192.0.2.1"), "difference: %s", res)
	c.exit(c.runWith(o, "dns-compare", "-timeout", "500ms", "-servers", c.t.b.host+":9", "-save", c.path(o, "none.json"), "a.test"), 1)
	_, err = os.Stat(filepath.Join(o.dir, "none.json"))
	c.check(os.IsNotExist(err), "a file was saved without answers")
	c.note("mudança feita com nsupdate detectada")
}

// compareReplay sends again what BIND logged of its own traffic: to the same server
// nothing differs, and to the other one only what its zone has different.
func compareReplay(c *C) {
	for _, args := range [][]string{{"www.drift.test", "A"}, {"mail.drift.test", "A"}, {"drift.test", "SOA"}, {"drift.test", "NS"},
		{"none.drift.test", "A"}, {"www.homolog.test", "A", "+dnssec"}, {"homolog.test", "DNSKEY", "+tcp"}, {"open.test", "AXFR"}} {
		_, err := dig(c.ctx, append([]string{"@127.0.0.1", "+norec"}, args...)...)
		c.check(err == nil, "%v", err)
	}
	time.Sleep(2 * time.Second) // named writes once a second
	o := opts{dir: c.tempDir()}
	data, err := os.ReadFile(filepath.Join(workDir, "a", "dnstap.out"))
	if !c.check(err == nil && len(data) > 0, "no dnstap: %v", err) {
		return
	}
	file, _ := c.share(o, "traffic.tap", string(data))
	type outcome struct {
		comparison
		Replay struct {
			Queries, Responses, Transfers, Sent int
			NotSent                             int `json:"not_sent"`
		}
	}
	args := []string{"-json", "-yes", "-replay", file, "-replay-ports", "53,853,443", "-replay-max", "5000", "-replay-qps", "500", "-servers"}
	var same, other outcome
	res := c.runWith(o, "dns-compare", append(args, c.t.a.udp())...)
	c.exit(res, 0)
	if c.decode(res, &same) {
		c.check(same.Compared >= 7 && same.Different == 0 && same.Replay.NotSent == 0, "same server: %d compared, %d different, %+v", same.Compared, same.Different, same.Replay)
		c.check(same.Replay.Transfers > 0, "the transfer was not left out: %+v", same.Replay)
	}
	res = c.runWith(o, "dns-compare", append(args, c.t.a.udp()+","+c.t.b.udp())...)
	c.exit(res, 1)
	if c.decode(res, &other) {
		seen := 0
		for _, x := range other.Results {
			if name := strings.ToLower(x.Name); name != "drift.test" && !strings.HasSuffix(name, ".drift.test") || x.Type == "ANY" {
				continue
			}
			seen++
			changed := x.Name == "www.drift.test" && x.Type == "A" || x.Name == "drift.test" && x.Type == "SOA" ||
				x.Name == "moved.drift.test" // asked by compareServers
			c.check(x.Equal != changed, "%+v", x)
		}
		c.check(seen >= 5, "only %d queries of drift.test", seen)
	}
	c.note("%d consultas diferentes iguais no mesmo servidor; no outro, só o que a zona tem de diferente", same.Compared)
}

type round struct {
	Counts   struct{ Current, Outdated, Failing, Unavailable int }
	Complete bool
}

func propagationStates(c *C) {
	list := strings.Join([]string{c.t.a.udp(), c.t.b.udp(), c.t.a.host + ":9"}, ",")
	o := c.run("dns-propagation", "-json", "-timeout", "700ms", "-resolvers", list, "-expect", "192.0.2.80", "www.drift.test")
	var r round
	c.exit(o, 1)
	if c.decode(o, &r) {
		c.check(!r.Complete && r.Counts.Current == 1 && r.Counts.Outdated == 1 && r.Counts.Unavailable == 1, "%+v", r)
	}
	o = c.run("dns-propagation", "-json", "-resolvers", c.t.r.udp(), "-expect", "192.0.2.80", "www.bogus.test")
	c.exit(o, 1)
	if c.decode(o, &r) {
		c.check(r.Counts.Failing == 1, "DNSSEC failure: %+v", r)
	}
	c.exit(c.run("dns-propagation", "-insecure", "-resolvers", c.t.r.tls()+","+c.t.r.url()+","+c.t.r.tcp(), "-expect", "192.0.2.80", "www.homolog.test"), 0)
	c.note("current, outdated, failing e unavailable")
}

func propagationWait(c *C) {
	name := c.t.name
	args := []string{"-interval", "5s", "-expect", "192.0.2.77", "-resolvers", c.t.b.udp() + "," + c.t.r.udp(), name + ".change.test"}
	o := c.runWith(opts{after: 2 * time.Second, sig: os.Interrupt}, "dns-propagation", append([]string{"-wait", "60s"}, args...)...)
	c.exit(o, 1)
	c.check(o.took < 6*time.Second, "took %s to stop", o.took)
	go func() {
		time.Sleep(3 * time.Second)
		_ = update(c.ctx, name, "192.0.2.77")
	}()
	o = c.runWith(opts{}, "dns-propagation", append([]string{"-wait", "60s"}, args...)...)
	c.exit(o, 0)
	c.check(o.took > 4*time.Second && o.took < 30*time.Second, "finished after %s", o.took)
	c.note("completou %.0f s depois de iniciar; a mudança foi aos 3 s", o.took.Seconds())
}

// propagationLimits looks for the servers of a zone from a root that never answers.
func propagationLimits(c *C) {
	root, port := net4+"200", "53" // nobody has this address of the test network
	if !c.t.docker {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if !c.check(err == nil, "%v", err) {
			return
		}
		defer conn.Close()
		root, port = "127.0.0.1", strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
	}
	args := []string{"-root", root, "-port", port, "-timeout", "20s", "-resolvers", c.t.r.udp(), "www.homolog.test"}
	o := c.run("dns-propagation", append([]string{"-max-time", "1ns"}, args...)...)
	c.check(o.code == 1 && o.out == "" && strings.Contains(o.err, "time limit of the whole run"), "-max-time: %s", o)
	c.exit(c.run("dns-propagation", append([]string{"-max-time", "0s"}, args...)...), 2)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		o = c.runWith(opts{after: time.Second, sig: sig}, "dns-propagation", args...)
		c.check(o.code == 1 && o.out == "" && strings.Contains(o.err, "interrupted") && o.took < 10*time.Second, "%s after %s: %s", sig, o.took, o)
	}
	c.note("nenhum resolvedor julgado sem a resposta atual; SIGINT e SIGTERM param a busca")
}

func propagationRoot(c *C) {
	root := []string{"-json", "-root", net4 + "10", "-resolvers", "r"}
	var r round
	for _, name := range []string{"www.homolog.test", "alias.homolog.test", "missing.homolog.test"} {
		o := c.run("dns-propagation", append(root, name)...)
		c.exit(o, 0)
		if c.decode(o, &r) {
			c.check(r.Complete && r.Counts.Current == 1, "%s: %s", name, o)
		}
	}
	c.exit(c.run("dns-propagation", append(root, "www.drift.test")...), 1) // the zone's servers disagree
	c.note("A, CNAME e NXDOMAIN; zona divergente não completa")
}

func propagationPublic(c *C) {
	o := c.run("dns-propagation", "-json", "iana.org")
	var r round
	if c.decode(o, &r) {
		c.check(r.Counts.Outdated == 0 && r.Counts.Failing == 0 && r.Counts.Current >= 12, "%+v", r)
		c.exit(o, 0)
		c.note("%d de 17 com a resposta atual, %d sem resposta", r.Counts.Current, r.Counts.Unavailable)
	}
	c.exit(c.run("dns-propagation", "-expect", "192.0.2.1", "iana.org"), 1)
}

// propagationAtlas reads a public measurement of the real service. It never creates one,
// which would spend credits.
func propagationAtlas(c *C) {
	o := c.run("dns-propagation", "-atlas", "5", "-expect", "192.0.43.8", "iana.org")
	c.exit(o, 2)
	c.check(strings.Contains(o.String(), "about 100 credits") && strings.Contains(o.String(), "nothing was sent"), "without -yes: %s", o)
	o = c.run("dns-propagation", "-json", "-atlas-id", "247889935", "-expect", "192.0.43.8", "iana.org")
	var r struct {
		round
		Atlas struct {
			Replied int `json:"probes_replied"`
			Public  bool
			Created bool
		}
	}
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.Complete && r.Atlas.Replied >= 5 && r.Atlas.Public && !r.Atlas.Created, "%+v", r)
		c.note("%d sondas de uma medição já pública; criar uma, que gasta créditos, não foi exercitado", r.Atlas.Replied)
	}
}

type benchResult struct {
	Sent, Answered, Timeouts int
	Interrupted              bool
	SentQPS                  float64                              `json:"sent_qps"`
	Loss                     float64                              `json:"loss_percent"`
	Latency                  struct{ P50, P95, P99, Max float64 } `json:"latency_ms"`
}

func benchCount(c *C) {
	srv, err := startCounter(0, 0)
	if !c.check(err == nil, "%v", err) {
		return
	}
	defer srv.conn.Close()
	o := c.run("dns-bench", "-json", "-qps", "2000", "-duration", "3s", "-max-loss", "0.5", fmt.Sprintf("%s:%d", c.t.host, srv.port), "example.test")
	var r benchResult
	c.exit(o, 0)
	if c.decode(o, &r) {
		n := int(atomic.LoadInt64(&srv.received))
		c.check(r.Sent == 6000 && n >= r.Answered && n <= r.Sent, "sent %d, answered %d, the server counted %d", r.Sent, r.Answered, n)
		c.check(r.SentQPS > 1900 && r.SentQPS < 2100, "rate %.0f", r.SentQPS)
		c.note("%d enviadas, %d contadas no servidor, %.0f/s", r.Sent, n, r.SentQPS)
	}
}

func benchLoss(c *C) {
	srv, err := startCounter(10, 0)
	if !c.check(err == nil, "%v", err) {
		return
	}
	defer srv.conn.Close()
	args := []string{"-json", "-qps", "500", "-duration", "2s", "-timeout", "1s"}
	server := fmt.Sprintf("%s:%d", c.t.host, srv.port)
	o := c.run("dns-bench", append(args, server, "example.test")...)
	var r benchResult
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.Sent == 1000 && r.Loss >= 10 && r.Loss < 10.5 && r.Timeouts == r.Sent-r.Answered, "%+v", r)
		c.note("mediu %.2f%%", r.Loss)
	}
	c.exit(c.run("dns-bench", append(args, "-duration", "1s", "-max-loss", "5", server, "example.test")...), 1)
}

func benchBIND(c *C) {
	r := c.t.r
	for _, s := range []string{r.udp(), r.tcp(), r.tls(), r.url()} {
		o := c.run("dns-bench", "-json", "-insecure", "-qps", "300", "-duration", "2s", "-max-loss", "0", s, "www.homolog.test")
		var b benchResult
		c.exit(o, 0)
		if c.decode(o, &b) {
			c.check(b.Sent == 600 && b.Answered == 600, "%s: %+v", s, b)
			c.note("%s p50 %.1f ms", strings.SplitN(s, ":", 2)[0], b.Latency.P50)
		}
	}
}

func benchLimits(c *C) {
	for _, s := range []string{"192.0.2.53", "tcp://198.51.100.1", "https://203.0.113.9/dns-query"} {
		o := c.run("dns-bench", "-qps", "1", "-duration", "1s", s, "example.test")
		c.exit(o, 2)
		c.check(strings.Contains(o.err, "-yes") && !strings.Contains(o.err, "Sending"), "%s", o)
	}
	c.exit(c.run("dns-bench", "-qps", "50001", c.t.a.udp(), "homolog.test"), 2)
	c.exit(c.run("dns-bench", "-duration", "61m", c.t.a.udp(), "homolog.test"), 2)
	o := c.runWith(opts{after: 3 * time.Second, sig: os.Interrupt}, "dns-bench", "-json", "-norecurse", "-duration", "60s", c.t.a.udp(), "homolog.test")
	var r benchResult
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.Interrupted && r.Sent > 50 && r.Answered == r.Sent && o.took < 8*time.Second, "%+v after %s", r, o.took)
	}
	c.note("recusou 3 endereços externos sem -yes")
}

func bundle(c *C) {
	for _, p := range programs {
		o := c.runWith(opts{image: "bundle"}, p, "-version")
		c.check(o.code == 0 && strings.HasPrefix(o.out, p+" "+version.Version), "%s: %s", p, o)
	}
	for _, img := range append([]string{"bundle"}, programs...) {
		out, err := docker(c.ctx, "inspect", "--format", "{{.Config.User}}", image(img))
		c.check(err == nil && strings.TrimSpace(out) == "65532:65532", "%s runs as %q", img, strings.TrimSpace(out))
	}
	c.note("%d programas; nenhuma imagem usa root", len(programs))
}

// delegationSiblings compares delegation.sibling-glue with what BIND can resolve in the
// same lab.
func delegationSiblings(c *C) {
	name := fmt.Sprintf("%s-siblings-%d", network, os.Getpid())
	_, err := docker(c.ctx, "run", "-d", "--rm", "--label", label, "--name", name, image("bundle"), "dns-mock", "-lab", "-port", "5533")
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { _, _ = docker(context.Background(), "rm", "-f", name) })
	zones := []string{"good.test", "outside.test", "sibling.test"}
	script := `cat >/tmp/n.conf <<E
options { directory "/tmp"; pid-file none; port 5533; listen-on port 5399 { 127.0.0.1; }; listen-on-v6 { none; }; recursion yes; dnssec-validation no; };
zone "." { type hint; file "/tmp/hints"; };
E
printf '. 3600 NS a.root.\na.root. 3600 A 127.0.0.1\n' >/tmp/hints
named -4 -g -c /tmp/n.conf >/dev/null 2>&1 &
sleep 3
`
	for _, z := range zones {
		script += fmt.Sprintf("echo '@@'; dig @127.0.0.1 -p 5399 +time=14 +tries=1 +short www.%s A\n", z)
	}
	out, _ := docker(c.ctx, "run", "--rm", "--label", label, "--network", "container:"+name, "--entrypoint", "sh", bindImage, "-c", script)
	parts := strings.Split(out, "@@")[1:]
	if !c.check(len(parts) == len(zones), "BIND: %s", clip(out)) {
		return
	}
	for i, z := range zones {
		body, err := docker(c.ctx, "exec", name, "dns-delegation", "-json", "-timeout", "700ms", "-root", "127.0.0.1", "-port", "5533", z)
		var r report
		if !c.check(json.Unmarshal([]byte(body), &r) == nil, "%s: %v %s", z, err, clip(body)) {
			continue
		}
		works := strings.Contains(parts[i], "192.0.2.")
		c.check(works == (z != "sibling.test"), "BIND, %s: %s", z, clip(parts[i]))
		c.check((r.status("delegation.sibling-glue", "") == "PASS") == works, "%s: BIND resolves it: %v; %s", z, works, clip(body))
	}
	c.note("o BIND resolve duas e não a terceira, como previsto")
}
