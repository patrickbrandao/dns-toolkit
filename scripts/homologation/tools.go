package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The cases of this file run BIND's tools and ours on the same data.

const keyName = "homolog-key"

var keySecret = func() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}()

var keyFile = fmt.Sprintf("key %q { algorithm hmac-sha256; secret %q; };\n", keyName, keySecret)

func toolCases() []testCase {
	return []testCase{
		{tool: "dns-query", name: "registros iguais aos do dig em 14 tipos e 4 transportes", run: queryDig},
		{tool: "dns-query", name: "AXFR com TSIG igual ao do dig", run: queryAXFR},
		{tool: "dns-query", name: "reverso igual ao do arpaname, e opções EDNS", run: queryOptions},
		{tool: "dns-query", name: "-check: nota dos registros servidos pelo BIND", run: queryCheck},
		{tool: "dns-query", name: "-subnet igual ao +subnet do dig", internet: true, slow: true, run: querySubnet},
		{tool: "dns-trace", name: "caminho desde a raiz do laboratório", only: "docker", why: noContainer, run: traceLab},
		{tool: "dns-trace", name: "-max-time encerra a execução sem concluir", run: traceDeadline},
		{tool: "dns-trace", name: "resposta final igual à do dig +trace", internet: true, slow: true, run: traceReal},
		{tool: "dns-update", name: "-test com e sem a chave", run: updateTest},
		{tool: "dns-update", name: "mesmo efeito que o nsupdate", run: updateNsupdate},
		{tool: "dns-validate", name: "veredito igual ao do delv no laboratório", run: validateDelv},
		{tool: "dns-validate", name: "a partir da raiz do laboratório", only: "docker", why: noContainer, run: validateRoot},
		{tool: "dns-validate", name: "-max-time encerra a execução sem concluir", run: validateDeadline},
		{tool: "dns-validate", name: "-dane com e sem certificado para comparar", run: validateDane},
		{tool: "dns-validate", name: "zonas certas e falsas do dns-mock -lab", only: "docker", why: noLab, run: validateLab},
		{tool: "dns-validate", name: "chave da raiz revogada, com o delv", only: "docker", why: noLab, run: validateRollover},
		{tool: "dns-validate", name: "prova NSEC de outro nome recusada, como faz o delv", only: "docker", why: noLab, run: validateBadNSEC},
		{tool: "dns-validate", name: "veredito igual ao do delv em zonas reais", internet: true, slow: true, limit: 4 * time.Minute, run: validateReal},
		{tool: "dns-keys", name: "DS iguais aos do dnssec-dsfromkey", run: keysDS},
		{tool: "dns-keys", name: "hashes iguais aos do nsec3hash", run: keysNSEC3},
		{tool: "dns-keys", name: "-max-time encerra a execução sem concluir", run: keysDeadline},
		{tool: "dns-keys", name: "âncora e chaves da raiz", internet: true, slow: true, run: keysRoot},
		{tool: "dns-zonecheck", name: "aceita e recusa como named-checkzone", run: zoneCheckzone},
		{tool: "dns-zonecheck", name: "conteúdo dos registros como no named-checkzone", run: zoneContents},
		{tool: "dns-zonecheck", name: "formatos iguais aos do named-rrchecker", run: zoneFormats},
		{tool: "dns-zonecheck", name: "aceita e recusa como dnssec-verify", run: zoneVerify},
		{tool: "dns-zonecheck", name: "-max-time encerra o -live sem acusar a zona", run: zoneDeadline},
		{tool: "dns-zonecheck", name: "forma canônica igual à do named-compilezone", run: zoneCompile},
		{tool: "dns-capture", name: "dnstap igual ao do dnstap-read", run: captureDnstap},
		{tool: "dns-capture", name: "captura ao vivo de consultas do dig", only: "docker", why: "só funciona no Linux", run: captureLive},
		{tool: "dns-capture", name: "pacotes descartados pelo kernel", only: "docker", why: "só funciona no Linux", run: captureDrops},
		{tool: "dns-mdns", name: "respondedor direto e erro sem respostas", run: mdnsDirect},
		{tool: "dns-compare", name: "-subnets com servidor que usa, que responde a todos igual e que ignora", internet: true, slow: true, run: compareSubnets},
		{tool: "dns-delegation", name: "dnsviz de verdade anexado", only: "docker", why: inContainer, internet: true, slow: true, limit: 5 * time.Minute, run: externalDNSViz},
		{tool: "dns-delegation", name: "zonemaster-cli de verdade anexado", only: "docker", why: inContainer, internet: true, slow: true, limit: 8 * time.Minute, run: externalZonemaster},
		{tool: "dns-bench", name: "dnsperf de verdade anexado", only: "docker", why: inContainer, internet: true, alone: true, limit: 5 * time.Minute, run: externalDNSPerf},
		{tool: "dns-bench", name: "-ramp até o limite pedido", alone: true, run: benchRamp},
		{tool: "dns-bench", name: "-update-zone contado no BIND", alone: true, run: benchUpdates},
	}
}

// bind runs one of BIND's tools in the "a" container; /work is workDir/a.
func bind(c *C, args ...string) (string, error) {
	return docker(c.ctx, append([]string{"exec", network + "-a"}, args...)...)
}

// share writes a file that both sides can read. ours is the path for our
// programs and theirs the one in the "a" container.
func (c *C) share(o opts, name, content string) (ours, theirs string) {
	c.check(os.WriteFile(filepath.Join(o.dir, name), []byte(content), 0o644) == nil, "writing %s", name)
	folder := filepath.Base(o.dir)
	dir := filepath.Join(workDir, "a", folder)
	c.check(os.MkdirAll(dir, 0o755) == nil && os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644) == nil, "writing %s for BIND", name)
	return c.path(o, name), "/work/" + folder + "/" + name
}

// records reduces the output of dig or of our programs to comparable lines,
// "name ttl TYPE data", whatever the spacing, the case and the final dots.
func records(out string, ttl bool) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || strings.HasPrefix(l, ";") {
			continue
		}
		if f[2] != "IN" {
			continue
		}
		if !ttl {
			f[1] = "-"
		}
		lines = append(lines, strings.ToLower(strings.TrimSuffix(f[0], "."))+" "+f[1]+" "+dotless(f[3]+" "+compact(strings.Join(f[4:], " "))))
	}
	sort.Strings(lines)
	return lines
}

func (c *C) same(what string, got, want []string) {
	c.check(len(want) > 0 && strings.Join(got, "\n") == strings.Join(want, "\n"), "%s: got %s, want %s", what, clip(strings.Join(got, " | ")), clip(strings.Join(want, " | ")))
}

func queryDig(c *C) {
	n := 0
	var names []string
	for name := range digTypes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		o := c.run("dns-query", append([]string{"-norecurse", "@" + c.t.a.udp(), name}, digTypes[name]...)...)
		c.exit(o, 0)
		var want []string
		for _, typ := range digTypes[name] {
			out, err := dig(c.ctx, "@127.0.0.1", "+norec", "+noall", "+answer", "+authority", "+additional", "+nosplit", name, typ)
			c.check(err == nil, "%v", err)
			want = append(want, records(out, true)...)
			n++
		}
		sort.Strings(want)
		c.same(name, records(o.out, true), want)
	}
	for _, s := range []string{c.t.r.tcp(), c.t.r.tls(), c.t.r.url()} {
		o := c.run("dns-query", "-insecure", "-short", "@"+s, "www.homolog.test")
		c.check(o.code == 0 && strings.TrimSpace(o.out) == "192.0.2.80", "%s: %s", s, o)
	}
	o := c.run("dns-query", "@"+c.t.r.tls(), "www.homolog.test")
	c.check(o.code == 1 && strings.Contains(o.err+o.out, "certificate"), "self-signed certificate: %s", o)
	c.note("%d perguntas com as três seções idênticas", n)
}

func queryAXFR(c *C) {
	o := opts{dir: c.tempDir()}
	key, _ := c.share(o, "k.conf", keyFile)
	res := c.runWith(o, "dns-query", "-tsig-file", key, "@"+c.t.b.udp(), "still.test", "AXFR")
	c.exit(res, 0)
	out, err := dig(c.ctx, "@b", "-y", "hmac-sha256:"+keyName+":"+keySecret, "+noall", "+answer", "+nosplit", "still.test", "AXFR")
	c.check(err == nil, "%v", err)
	got, want := records(res.out, true), records(out, true)
	c.same("AXFR", got, want)
	refused := c.run("dns-query", "@"+c.t.b.udp(), "still.test", "AXFR")
	c.exit(refused, 1)
	c.note("%d registros; sem a chave, recusado", len(want))
}

func queryOptions(c *C) {
	e, _, _, _ := c.mock()
	for _, a := range []string{"192.0.2.129", "2001:db8::5a"} {
		want, err := bind(c, "arpaname", a)
		c.check(err == nil, "%v", err)
		o := c.run("dns-query", "@"+e.udp(), a)
		c.check(strings.Contains(strings.ToLower(o.out), strings.ToLower(strings.TrimSpace(want))+". in ptr"), "%s: %s, arpaname %s", a, o, want)
	}
	o := c.run("dns-query", "-cookie", "new", "-norecurse", "@"+c.t.a.udp(), "www.homolog.test")
	c.check(o.code == 0 && strings.Contains(strings.ToLower(o.out), "cookie"), "cookie: %s", o)
	o = c.run("dns-query", "-edns", "9", "@"+c.t.a.udp(), "www.homolog.test")
	c.check(strings.Contains(o.out, "BADVERS"), "EDNS version: %s", o)
	o = c.run("dns-query", "-opcode", "notify", "@"+c.t.b.udp(), "homolog.test", "SOA")
	c.check(strings.Contains(o.out, "NOTIFY"), "NOTIFY: %s", o)
	c.note("cookie, versão de EDNS e NOTIFY respondidos pelo BIND")
}

func queryCheck(c *C) {
	want := map[string]int{`TXT "v=spf1 +all"`: 40, `TXT "other"`: 100, "MX 0 .": 40, "MX 10 www.open.test.": 40, "A 127.0.0.1": 90}
	at := "@" + c.t.a.udp()
	o := c.run("dns-query", "-json", "-check", at, "bad.open.test", "TXT", "MX", "A")
	var got struct {
		Results []struct {
			Answer []string
			Checks []struct {
				Type, Data string
				Score      int
			}
		}
	}
	if !c.exit(o, 0) || !c.decode(o, &got) {
		return
	}
	judged := 0
	for _, r := range got.Results {
		c.check(len(r.Checks) == len(r.Answer), "%d records and %d scores", len(r.Answer), len(r.Checks))
		for _, x := range r.Checks {
			score, ok := want[x.Type+" "+x.Data]
			c.check(ok && score == x.Score, "%s %s: %d, want %d", x.Type, x.Data, x.Score, score)
			judged++
		}
	}
	c.check(judged == len(want), "%d of %d records were judged", judged, len(want))
	c.exit(c.run("dns-query", "-check", "-strict", at, "bad.open.test", "MX"), 1)
	c.exit(c.run("dns-query", "-check", "-strict", at, "www.open.test"), 0)
	c.note("%d registros com a nota esperada", judged)
}

const geoServer, geoName = "216.239.32.10", "www.google.com" // ns1.google.com

func querySubnet(c *C) {
	o := c.run("dns-query", "-norecurse", "-subnet", "200.160.0.0/24", "@"+geoServer, geoName)
	out, err := dig(c.ctx, "@"+geoServer, "+norec", "+subnet=200.160.0.0/24", geoName)
	c.check(err == nil, "%v", err)
	scope := regexp.MustCompile(`200\.160\.0\.0/24/\d+`).FindString(out)
	c.check(o.code == 0 && scope != "" && strings.Contains(o.out, scope), "dig says %q: %s", scope, o)
	c.note("%s", scope)
}

type traceResult struct {
	Outcome string
	Records []string
	Steps   []struct {
		Zone      string
		Responses []struct{ Server, Address, Outcome string }
	}
}

func traceLab(c *C) {
	o := c.run("dns-trace", "-json", "-root", net4+"10", "alias.homolog.test")
	var r traceResult
	c.exit(o, 0)
	if c.decode(o, &r) {
		var zones []string
		for _, s := range r.Steps {
			zones = append(zones, s.Zone)
		}
		c.check(strings.Join(zones, " ") == ". test homolog.test" || strings.Join(zones, " ") == ". homolog.test", "zones %q", zones)
		c.check(len(r.Steps[len(r.Steps)-1].Responses) == 4, "%d servers in the last step", len(r.Steps[len(r.Steps)-1].Responses))
		// dig looks the nameservers up with the system's resolver, so give it one.
		out, err := docker(c.ctx, "run", "--rm", "--label", label, "--network", network, "--dns", net4+"13", "--entrypoint", "dig", bindImage,
			"@"+net4+"10", "-4", "+trace", "+nodnssec", "alias.homolog.test")
		c.check(err == nil, "%v", err)
		c.check(strings.Contains(out, "192.0.2.80") && strings.Contains(strings.Join(r.Records, " "), "192.0.2.80"), "records %q, dig %s", r.Records, clip(out))
	}
	c.exit(c.run("dns-trace", "-root", net4+"10", "missing.homolog.test"), 0)
	c.note("mesmos passos do dig +trace, e NXDOMAIN")
}

func traceDeadline(c *C) {
	res := c.run("dns-trace", "-max-time", "1ns", "-root", "127.0.0.1", "-port", "9", "www.homolog.test")
	c.check(res.code == 1 && strings.Contains(res.out, "not known: the time limit") && !strings.Contains(res.out, "no authoritative answer"), "%s", res)
	c.exit(c.run("dns-trace", "-max-time", "0s", "www.homolog.test"), 2)
	c.note("nada é perguntado depois do prazo, e nada sai como falha")
}

func traceReal(c *C) {
	for _, name := range []string{"www.nic.br", "www.iana.org"} {
		o := c.run("dns-trace", "-4", "-first", "-json", name)
		var r traceResult
		c.exit(o, 0)
		if !c.decode(o, &r) {
			continue
		}
		out, err := dig(c.ctx, "-4", "+trace", "+nodnssec", name)
		c.check(err == nil, "%v", err)
		last := out[strings.LastIndex(strings.TrimSpace(out[:strings.LastIndex(out, ";; Received")]), "\n\n")+1:]
		c.same(name, records(strings.Join(r.Records, "\n"), false), records(last, false))
	}
	c.note("www.nic.br e www.iana.org")
}

func updateTest(c *C) {
	o := opts{dir: c.tempDir()}
	key, _ := c.share(o, "k.conf", keyFile)
	res := c.runWith(o, "dns-update", "-json", "-test", "-tsig-file", key, c.t.b.udp(), "keyed.test")
	var r report
	c.exit(res, 0)
	if c.decode(res, &r) {
		c.want(r, "PASS", "", "update.accepted", "update.add", "update.visible", "update.prerequisite", "update.delete", "update.gone", "update.unsigned")
		c.levels(r, map[string]string{"update.unsigned": "MUST", "update.add": "NONE"})
	}
	c.exit(c.run("dns-update", c.t.b.udp(), "keyed.test"), 1)
	c.exit(c.runWith(o, "dns-update", "-tsig", keyName+":"+base64.StdEncoding.EncodeToString([]byte("another secret")), c.t.b.udp(), "keyed.test"), 1)
	// The key may change only one name of this zone.
	res = c.runWith(o, "dns-update", "-json", "-tsig-file", key, c.t.b.udp(), "policy.test")
	r = report{}
	c.exit(res, 0)
	if c.decode(res, &r) {
		c.want(r, "WARN", "", "update.accepted")
	}
	c.exit(c.runWith(o, "dns-update", "-tsig-file", key, "-delete", "only.policy.test TXT none", c.t.b.udp(), "policy.test"), 0)
	c.exit(c.runWith(o, "dns-update", "-tsig-file", key, "-delete", "other.policy.test TXT none", c.t.b.udp(), "policy.test"), 1)
	c.note("sem a chave e com a chave errada, recusado; update-policy por nome percebida")
}

func updateNsupdate(c *C) {
	o := opts{dir: c.tempDir()}
	key, theirKey := c.share(o, "k.conf", keyFile)
	script := func(name string) string {
		n := name + "-" + c.t.name + ".keyed.test."
		return fmt.Sprintf("prereq nxdomain %[1]s\nupdate add %[1]s 60 A 192.0.2.7\nupdate add %[1]s 60 TXT \"two words\"\nupdate add %[1]s 60 MX 10 mail.example.\nsend\n"+
			"prereq yxrrset %[1]s MX\nupdate delete %[1]s MX\nupdate add %[1]s 60 A 192.0.2.8\nsend\n"+
			// An empty line sends too, and blanks between quotes count.
			"prereq yxrrset %[1]s IN A\nupdate add %[1]s 60 TXT \"a  b\"\nupdate add %[1]s 60 TXT \"a b\"\nupdate add %[1]s 60 TXT \"v=DMARC1; p=reject\"\n\n"+
			"prereq yxrrset %[1]s IN TXT\nupdate delete %[1]s TXT \"a  b\"\nsend\n", n)
	}
	_, theirs := c.share(o, "theirs.txt", "server b\nzone keyed.test\n"+script("theirs"))
	out, err := bind(c, "nsupdate", "-k", theirKey, theirs)
	c.check(err == nil && !strings.Contains(out, "failed"), "nsupdate: %v %s", err, out)
	file, _ := c.share(o, "ours.txt", script("ours"))
	c.exit(c.runWith(o, "dns-update", "-tsig-file", key, "-file", file, c.t.b.udp(), "keyed.test"), 0)
	// The names exist now, so the first prerequisite fails.
	c.exit(c.runWith(o, "dns-update", "-tsig-file", key, "-file", file, c.t.b.udp(), "keyed.test"), 1)
	var sides [2][]string
	for i, name := range []string{"ours", "theirs"} {
		for _, typ := range []string{"A", "TXT", "MX"} {
			out, err := dig(c.ctx, "@b", "+norec", "+noall", "+answer", name+"-"+c.t.name+".keyed.test", typ)
			c.check(err == nil, "%v", err)
			sides[i] = append(sides[i], records(strings.ReplaceAll(out, name+"-", "x-"), true)...)
		}
	}
	c.same("zone after the updates", sides[0], sides[1])
	c.check(len(sides[0]) == 5, "%d records", len(sides[0]))
	c.note("mesmo roteiro, mesmos registros")
}

// anchorFile trusts homolog.test and has a wrong anchor for bogus.test, as the
// resolver of the lab does.
func anchorFile(c *C, o opts) (ours, theirs string) {
	conf, err := os.ReadFile(filepath.Join(workDir, "r", "named.conf"))
	c.check(err == nil, "%v", err)
	i := strings.Index(string(conf), "trust-anchors")
	if !c.check(i >= 0, "no anchors") {
		return "", ""
	}
	return c.share(o, "anchors.conf", string(conf)[i:])
}

func validateDelv(c *C) {
	o := opts{dir: c.tempDir()}
	anchors, theirs := anchorFile(c, o)
	type verdict struct{ name, typ, ours, theirs string }
	for _, v := range []verdict{
		{"www.homolog.test", "A", "secure", "; fully validated"},
		{"alias.homolog.test", "A", "secure", "; fully validated"},
		{"all.homolog.test", "SVCB", "secure", "; fully validated"},
		{"missing.homolog.test", "A", "secure", "; negative response, fully validated"},
		{"www.homolog.test", "MX", "secure", "; negative response, fully validated"},
	} {
		res := c.runWith(o, "dns-validate", "-json", "-anchor", anchors, "-server", c.t.r.udp(), v.name, v.typ)
		var r struct {
			Results []struct{ ID, Status, Detail string }
		}
		c.exit(res, 0)
		if c.decode(res, &r) {
			ok := false
			for _, x := range r.Results {
				ok = ok || x.ID == "answer.secure" && x.Status == "PASS" && strings.HasPrefix(x.Detail, v.ours)
			}
			c.check(ok, "%s %s: %s", v.name, v.typ, res)
		}
		out, err := bind(c, "delv", "@"+net4+"13", "-a", theirs, "+root=homolog.test", v.name, v.typ)
		c.check(err == nil && strings.Contains(out, v.theirs), "delv %s %s: %v %s", v.name, v.typ, err, clip(out))
	}
	c.note("5 respostas, 2 delas negativas")
}

func validateRoot(c *C) {
	o := opts{dir: c.tempDir()}
	anchors, _ := anchorFile(c, o)
	for name, want := range map[string]string{"www.homolog.test": "PASS", "www.bogus.test": "FAIL"} {
		res := c.runWith(o, "dns-validate", "-json", "-strict", "-anchor", anchors, "-root", net4+"10", name)
		var r report
		if c.decode(res, &r) {
			c.check((res.code == 0) == (want == "PASS") && r.status("answer.secure", "") == want, "%s: exit %d, %s", name, res.code, r.failures())
		}
	}
	c.note("homolog.test segura, bogus.test falsa")
}

func validateDeadline(c *C) {
	res := c.run("dns-validate", "-json", "-max-time", "1ns", "-server", c.t.r.udp(), "www.homolog.test")
	var r report
	c.exit(res, 1)
	if c.decode(res, &r) {
		c.check(r.status("answer.secure", "") == "SKIP" && r.status("resolver.verdict", "") == "SKIP" && strings.Contains(res.out, "time limit of the whole run"), "%s", res)
	}
	c.exit(c.run("dns-validate", "-max-time", "0s", "www.homolog.test"), 2)
	c.note("nada é perguntado depois do prazo, e nada sai como falso")
}

func validateDane(c *C) {
	o := opts{dir: c.tempDir()}
	anchors, _ := anchorFile(c, o)
	// What serves TLS is the DoT port of a, with a key that is not the one of the records.
	served := fmt.Sprintf("loop.homolog.test:%d", c.t.a.dot)
	if c.t.docker {
		served = "ns1.homolog.test:853"
	}
	const closed = "loop.homolog.test:9"
	run := func(code int, verdict, status string, args ...string) {
		res := c.runWith(o, "dns-validate", append([]string{"-json", "-anchor", anchors, "-server", c.t.r.udp()}, args...)...)
		var r report
		c.exit(res, code)
		if c.decode(res, &r) {
			c.check(r.Verdict == verdict && r.status("dane.tlsa", "") == "PASS" && r.status("dane.certificate", "") == status, "%q: %s", args, res)
		}
	}
	for _, strict := range []string{"-strict=false", "-strict"} {
		run(1, "inconclusive", "SKIP", strict, "-dane", closed)
	}
	run(0, "inconclusive", "SKIP", "-dane", closed, "www.homolog.test")
	run(1, "inconclusive", "SKIP", "-strict", "-dane", closed, "www.homolog.test")
	run(0, "compliant-core", "FAIL", "-dane", served)
	run(1, "compliant-core", "FAIL", "-strict", "-dane", served)
	if !c.t.docker {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if !c.check(err == nil, "%v", err) {
			return
		}
		defer l.Close()
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				fmt.Fprint(conn, "220 mail\r\n")
				_, _ = conn.Read(make([]byte, 512))
				fmt.Fprint(conn, "250 mail\r\n")
				conn.Close()
			}
		}()
		run(1, "compliant-core", "FAIL", "-strict", "-starttls", "smtp", "-dane", fmt.Sprintf("loop.homolog.test:%d", l.Addr().(*net.TCPAddr).Port))
	}
	c.note("porta fechada: inconclusivo; outra chave e SMTP sem STARTTLS: falha")
}

func validateLab(c *C) {
	want := []string{"good 0", "expired 1", "badds 1", "forged 0", "www.forged 1"}
	script := "dns-mock -lab -port 5533 >/tmp/lab & sleep 1; sed -n 's/^anchor: //p' /tmp/lab >/tmp/a\n"
	for _, w := range want {
		zone, _, _ := strings.Cut(w, " ")
		script += fmt.Sprintf("dns-validate -strict -timeout 1s -anchor /tmp/a -root 127.0.0.1 -port 5533 %s.test SOA A >/dev/null 2>&1; echo \"%s $?\"\n", zone, zone)
	}
	out, err := docker(c.ctx, "run", "--rm", "--label", label, image("bundle"), "sh", "-c", script)
	c.check(err == nil && strings.TrimSpace(out) == strings.Join(want, "\n"), "%v %s", err, clip(out))
	c.note("2 seguras e 3 falsas")
}

// validateRollover rehearses 11 January 2027, when the root of the Internet revokes its
// former key, with the anchors that a resolver may have on that day.
func validateRollover(c *C) {
	name := fmt.Sprintf("%s-rollover-%d", network, os.Getpid())
	_, err := docker(c.ctx, "run", "-d", "--rm", "--label", label, "--name", name, image("bundle"), "sh", "-c", "dns-mock -lab -root-rollover -port 5533 >/tmp/lab")
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { _, _ = docker(context.Background(), "rm", "-f", name) })
	out, err := docker(c.ctx, "exec", name, "sh", "-c", "sleep 1; sed -n 's/^anchor: //p' /tmp/lab | tee /tmp/both; sed -n 1p /tmp/both >/tmp/old; sed -n 2p /tmp/both >/tmp/new")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !c.check(err == nil && len(lines) == 2, "anchors: %v %s", err, clip(out)) {
		return
	}
	for _, x := range []struct {
		file   string
		lines  []string
		secure bool
		match  string
	}{{"both", lines, true, "PASS"}, {"new", lines[1:], true, "PASS"}, {"old", lines[:1], false, "FAIL"}} {
		keys := ""
		for _, l := range x.lines {
			f := strings.Fields(l) // . DS tag algorithm digest-type digest
			if !c.check(len(f) == 6, "anchor %q", l) {
				return
			}
			keys += fmt.Sprintf(` . static-ds %s %s %s "%s";`, f[2], f[3], f[4], f[5])
		}
		var r report
		body, _ := docker(c.ctx, "exec", name, "dns-validate", "-json", "-anchor", "/tmp/"+x.file, "-root", "127.0.0.1", "-port", "5533", "www.good.test")
		c.check(json.Unmarshal([]byte(body), &r) == nil && (r.status("answer.secure", "") == "PASS") == x.secure, "%s: %s", x.file, clip(body))
		r = report{}
		body, _ = docker(c.ctx, "exec", name, "dns-keys", "-json", "-anchor", "/tmp/"+x.file, "-root", "127.0.0.1", "-port", "5533", ".")
		c.check(json.Unmarshal([]byte(body), &r) == nil && r.status("anchor.match", "") == x.match && r.status("keys.revoked", "") == "INFO", "%s: %s", x.file, clip(body))
		c.check(strings.Contains(body, "the zone revoked") == (x.file != "new"), "%s: %s", x.file, clip(body))
		theirs, _ := docker(c.ctx, "run", "--rm", "--label", label, "--network", "container:"+name, "--entrypoint", "sh", bindImage, "-c",
			"echo 'trust-anchors {"+keys+" };' >/tmp/a; delv @127.0.0.1 -p 5533 -a /tmp/a +root=. . SOA 2>&1")
		c.check(strings.Contains(theirs, "fully validated") == x.secure, "delv, %s: %s", x.file, clip(theirs))
	}
	c.note("com as duas âncoras ou só a nova, segura; só com a antiga, falsa; delv concorda")
}

// validateBadNSEC compares our verdicts with those of delv in the same zone with
// and without the defect. In both, the signatures are good.
func validateBadNSEC(c *C) {
	name := fmt.Sprintf("%s-lab-%d", network, os.Getpid())
	_, err := docker(c.ctx, "run", "-d", "--rm", "--label", label, "--name", name, image("bundle"), "sh", "-c", "dns-mock -lab -port 5533 >/tmp/lab")
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { _, _ = docker(context.Background(), "rm", "-f", name) })
	questions, script := []string{}, "sleep 1; sed -n 's/^anchor: //p' /tmp/lab >/tmp/a\n"
	theirs := ""
	for _, zone := range []string{"good.test", "badnsec.test"} {
		theirs += fmt.Sprintf("k=$(dig @127.0.1.1 -p 5533 +short DNSKEY %[1]s | sed 's/ /|/3; s/|/ \"/; s/$/\"/'); echo \"trust-anchors { %[1]s. static-key $k; };\" >/tmp/%[1]s\n", zone)
		for _, q := range []string{"www." + zone + " A", "none." + zone + " A", "www." + zone + " MX", zone + " TXT"} {
			questions = append(questions, q)
			script += fmt.Sprintf("echo '@@'; dns-validate -json -anchor /tmp/a -root 127.0.0.1 -port 5533 %s\n", q)
			theirs += fmt.Sprintf("echo '@@'; delv @127.0.1.1 -p 5533 -a /tmp/%[1]s +root=%[1]s %[2]s 2>&1\n", zone, q)
		}
	}
	out, err := docker(c.ctx, "exec", name, "sh", "-c", script)
	c.check(err == nil, "%v", err)
	ours := strings.Split(out, "@@")[1:]
	out, _ = docker(c.ctx, "run", "--rm", "--label", label, "--network", "container:"+name, "--entrypoint", "sh", bindImage, "-c", theirs)
	delv := strings.Split(out, "@@")[1:]
	if !c.check(len(ours) == len(questions) && len(delv) == len(questions), "%d and %d answers: %s", len(ours), len(delv), clip(out)) {
		return
	}
	for i, q := range questions {
		var r report
		if !c.check(json.Unmarshal([]byte(ours[i]), &r) == nil, "%s: %s", q, clip(ours[i])) {
			continue
		}
		good := !strings.Contains(q, "badnsec") || strings.HasPrefix(q, "www") && strings.HasSuffix(q, " A")
		c.check((r.status("answer.secure", "") == "PASS") == good, "%s: %s", q, clip(ours[i]))
		c.check(good || strings.Contains(r.failures(), "NSEC/NSEC3 records do not prove it"), "%s: another reason: %s", q, r.failures())
		c.check(strings.Contains(delv[i], "fully validated") == good, "delv %s: %s", q, clip(delv[i]))
	}
	c.note("%d respostas, 3 recusadas pela prova; delv concorda", len(questions))
}

func validateReal(c *C) {
	// In this order: delv also says that the resolution failed for a proven NXDOMAIN.
	theirs := [][2]string{{"fully validated", "secure"}, {"; unsigned answer", "insecure"}, {"resolution failed", "bogus"}}
	for _, name := range []string{"www.nic.br", "cloudflare.com", "google.com", "dnssec-failed.org", "missing-name-homologation.nic.br"} {
		res := c.run("dns-validate", "-json", "-4", name)
		var r struct {
			Results []struct{ ID, Detail string }
		}
		if !c.decode(res, &r) {
			continue
		}
		got := "?"
		for _, x := range r.Results {
			if x.ID == "answer.secure" {
				got = strings.FieldsFunc(x.Detail, func(r rune) bool { return r == ':' || r == ' ' || r == ',' })[0]
			}
		}
		// The checking-disabled queries of delv get the data whatever the resolver thinks of it.
		out, _ := bind(c, "delv", "-4", "@8.8.8.8", name, "A")
		want := "?"
		for _, v := range theirs {
			if strings.Contains(out, v[0]) {
				want = v[1]
				break
			}
		}
		c.check(got == want, "%s: %s, delv says %s (%s)", name, got, want, clip(out))
		c.note("%s %s", name, got)
	}
}

func keysDS(c *C) {
	files, _ := filepath.Glob(filepath.Join(workDir, "a", "Khomolog.test.*.key"))
	if !c.check(len(files) == 2, "%d keys", len(files)) {
		return
	}
	o := opts{dir: c.tempDir()}
	for _, f := range files {
		data, err := os.ReadFile(f)
		c.check(err == nil, "%v", err)
		ours, theirs := c.share(o, filepath.Base(f), string(data))
		res := c.runWith(o, "dns-keys", "-digests", "1,2,4", "-file", ours)
		c.exit(res, 0)
		for _, digest := range []string{"SHA-1", "SHA-256", "SHA-384"} {
			out, err := bind(c, "dnssec-dsfromkey", "-A", "-a", digest, theirs)
			c.check(err == nil, "%v", err)
			i := strings.Index(out, " IN DS ")
			if !c.check(i > 0, "dnssec-dsfromkey: %s", out) {
				continue
			}
			// Only this line: since 9.20.32, a warning about SHA-1 may follow it.
			record, _, _ := strings.Cut(out[i+7:], "\n")
			want := compact(record)
			c.check(want != "" && strings.Contains(compact(res.out), "ds"+want), "%s %s: want %s in %s", filepath.Base(f), digest, want, res)
		}
	}
	c.note("2 chaves, 3 resumos cada")
}

func keysNSEC3(c *C) {
	n := 0
	for _, p := range [][2]string{{"-", "0"}, {"AABBCCDD", "12"}, {"00", "150"}} {
		for _, name := range []string{"example.com", "WWW.Example.com", "*.a.b.example"} {
			out, err := bind(c, "nsec3hash", p[0], "1", p[1], name)
			c.check(err == nil, "%v", err)
			want, _, _ := strings.Cut(strings.TrimSpace(out), " ")
			o := c.run("dns-keys", "-nsec3hash", p[0]+" "+p[1], name)
			c.check(o.code == 0 && want != "" && strings.HasPrefix(strings.ToUpper(o.out), want), "%s %v: nsec3hash %s, %s", name, p, want, o)
			n++
		}
	}
	c.note("%d hashes", n)
}

// onlySilent reports whether all that is wrong with the keys is that a server did not
// answer. Servers with different keys are a FAIL, which is never asked again.
func onlySilent(r report) bool {
	for _, x := range r.Results {
		if x.Status == "FAIL" {
			return false
		}
	}
	return r.Inconclusive != "" || r.status("keys.consistent", "") == "WARN"
}

func keysDeadline(c *C) {
	for _, from := range [][]string{{"-root", "127.0.0.1", "-port", "9"}, {"-server", c.t.r.udp()}} {
		res := c.run("dns-keys", append(from, "-json", "-max-time", "1ns", "homolog.test")...)
		var r report
		c.exit(res, 1)
		if c.decode(res, &r) {
			c.check(len(r.Results) == 1 && r.status("keys.present", "") == "SKIP" && strings.Contains(res.out, "time limit of the whole run"), "%s", res)
		}
	}
	c.exit(c.run("dns-keys", "-max-time", "0s", "homolog.test"), 2)
	c.note("da raiz e com -server: inconclusivo, sem falhas")
}

func keysRoot(c *C) {
	// The root servers lose some queries, of dig too.
	const attempts = 3
	for i := 1; ; i++ {
		o := c.run("dns-keys", "-4", "-json", ".")
		var r report
		if !c.decode(o, &r) {
			return
		}
		if i < attempts && onlySilent(r) {
			why := r.Inconclusive
			for _, x := range r.Results {
				if x.ID == "keys.consistent" && x.Status == "WARN" {
					why = x.Detail
				}
			}
			c.note("repetida por falta de resposta (%s)", clip(why))
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		c.exit(o, 0)
		c.want(r, "PASS", "", "anchor.match", "keys.present", "keys.consistent", "keys.signed")
		break
	}
	out, err := dig(c.ctx, "@8.8.8.8", "+short", "+tcp", "DNSKEY", ".")
	c.check(err == nil, "%v", err)
	c.note("%d chaves publicadas", strings.Count(strings.TrimSpace(out), "\n")+1)
}

const goodZone = "$TTL 300\n@ SOA ns1 h 1 7200 3600 1209600 300\n@ NS ns1\n@ NS ns2\nns1 A 192.0.2.1\nns2 A 192.0.2.2\nwww A 192.0.2.80\n"

func zoneCheckzone(c *C) {
	zones := map[string]string{
		"good":              goodZone,
		"include-free ttl":  "$ORIGIN z.test.\n$TTL 1h\n" + strings.TrimPrefix(goodZone, "$TTL 300\n") + "$GENERATE 1-3 h$ A 192.0.2.$\n",
		"bad address":       goodZone + "x A 192.0.2.300\n",
		"unknown type":      goodZone + "x NOPE 1\n",
		"cname and other":   goodZone + "www CNAME ns1\n",
		"no soa":            strings.Replace(goodZone, "@ SOA ns1 h 1 7200 3600 1209600 300\n", "", 1),
		"no ns":             "$TTL 300\n@ SOA ns1 h 1 7200 3600 1209600 300\nwww A 192.0.2.80\n",
		"ns without addr":   goodZone + "@ NS ns3\n",
		"ns is a cname":     goodZone + "@ NS ns3\nns3 CNAME ns1\n",
		"mx to an address":  goodZone + "@ MX 10 192.0.2.1\n",
		"open parenthesis":  goodZone + "x TXT ( \"a\"\n",
		"label too long":    goodZone + strings.Repeat("a", 64) + " A 192.0.2.1\n",
		"delegation":        goodZone + "sub NS ns.sub\nns.sub A 192.0.2.9\n",
		"delegation noglue": goodZone + "sub NS ns.sub\n",
	}
	o := opts{dir: c.tempDir()}
	accepted := 0
	for name, text := range zones {
		ours, theirs := c.share(o, strings.ReplaceAll(name, " ", "-")+".zone", text)
		out, err := bind(c, "named-checkzone", "-i", "full", "-k", "fail", "z.test", theirs)
		res := c.runWith(o, "dns-zonecheck", "z.test", ours)
		c.check(res.code == 0 || res.code == 1, "%s: %s", name, res)
		// named-checkzone reports this one, but still accepts the zone.
		theirsOK := err == nil && !strings.Contains(out, "REQUIRED GLUE")
		c.check(theirsOK == (res.code == 0), "%s: named-checkzone says %s; %s", name, clip(out), res)
		if theirsOK {
			accepted++
		}
	}
	c.note("%d zonas, %d aceitas pelos dois", len(zones), accepted)
}

// zoneContents has records that can be read and do not work. BIND refuses only some of them,
// and only those may fail the zone here.
func zoneContents(c *C) {
	sum := strings.Repeat("ab", 32)
	records := map[string]struct {
		text, id, status string
	}{
		"null-mx":        {"@ MX 0 .", "record.mx", "PASS"},
		"null-mx-other":  {"@ MX 0 .\n@ MX 10 www", "record.mx", "FAIL"},
		"loopback":       {"a A 127.0.0.1", "record.a", "WARN"},
		"private":        {"a A 10.0.0.1", "record.a", "INFO"},
		"spf-all":        {`@ TXT "v=spf1 +all"`, "record.txt", "FAIL"},
		"dmarc":          {`_dmarc TXT "v=DMARC1; p=foo"`, "record.txt", "FAIL"},
		"caa-critical":   {`@ CAA 128 isue "ca.test"`, "record.caa", "FAIL"},
		"tlsa-length":    {"_443._tcp TLSA 3 1 1 abab", "record.tlsa", "FAIL"},
		"tlsa":           {"_443._tcp TLSA 3 1 1 " + sum, "record.tlsa", "INFO"},
		"sshfp":          {"a SSHFP 4 2 " + sum, "record.sshfp", "PASS"},
		"sshfp-length":   {"a SSHFP 4 2 abab", "record.sshfp", "FAIL"},
		"ds-length":      {"sub NS ns1\nsub DS 1 13 2 abab", "record.ds", "FAIL"},
		"https":          {"@ HTTPS 1 . alpn=h2 ipv4hint=192.0.2.7", "record.https", "PASS"},
		"https-required": {"@ HTTPS 1 . mandatory=port alpn=h2", "record.https", "FAIL"},
		"doh-no-path":    {"_dns SVCB 1 www alpn=h2", "record.svcb", "FAIL"},
		"naptr-regexp":   {`@ NAPTR 1 1 "U" "E2U+sip" "!^(a$!b!" .`, "record.naptr", "FAIL"},
		"naptr-both":     {`@ NAPTR 1 1 "U" "E2U+sip" "!a!b!" www`, "record.naptr", "FAIL"},
		"uri-empty":      {`_http._tcp URI 1 1 ""`, "record.uri", "FAIL"},
		"cds-no-key":     {"@ CDS 1 13 2 " + sum, "record.cds", "FAIL"},
		"zonemd-length":  {"@ ZONEMD 1 1 1 " + sum, "record.zonemd", "FAIL"},
		"resinfo-two":    {"@ RESINFO qnamemin\n@ RESINFO exterr=1", "record.resinfo", "FAIL"},
		"alias-nowhere":  {"old CNAME gone", "data.aliases", "WARN"},
		"final-dot":      {"www.z.test A 192.0.2.7", "data.final-dot", "WARN"},
	}
	o := opts{dir: c.tempDir()}
	refused := 0
	for name, r := range records {
		ours, theirs := c.share(o, name+".zone", goodZone+r.text+"\n")
		out, err := bind(c, "named-checkzone", "-i", "none", "-k", "warn", "z.test", theirs)
		res := c.runWith(o, "dns-zonecheck", "-json", "z.test", ours)
		c.check((err == nil) == (res.code == 0), "%s: named-checkzone says %s; %s", name, clip(out), res)
		var got report
		if !c.decode(res, &got) {
			continue
		}
		c.want(got, r.status, "", r.id)
		lowest := map[string][2]int{"FAIL": {0, 49}, "WARN": {50, 99}, "INFO": {100, 100}, "PASS": {100, 100}}[r.status]
		c.check(got.RecordScores.Lowest >= lowest[0] && got.RecordScores.Lowest <= lowest[1], "%s: the lowest score is %d with a %s", name, got.RecordScores.Lowest, r.status)
		if err != nil {
			refused++
		}
	}
	c.note("%d zonas com o achado esperado; %d recusadas pelos dois", len(records), refused)
}

// zoneFormats compares the bytes of records of many types, given with -record, with those
// of BIND.
func zoneFormats(c *C) {
	records := []string{
		"A 192.0.2.1", "AAAA 2001:db8::1", "MX 10 a.test.", "WKS 10.0.0.1 tcp smtp http", "APL 1:192.168.32.0/21 !2:FF00::/8",
		"IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG", "IPSECKEY 10 3 2 gw.a.test. AQNRU3mG", "HIP 2 200100107B1A74DF365639CC39F1D578 AwEA rvs.a.test.",
		"AMTRELAY 10 0 1 203.0.113.15", "AMTRELAY 128 1 3 a.test.", "CERT PKIX 65535 5 AAAA", "NSAP 0x47.0005.80", "GPOS -22.6882 116.8652 250.0",
		"TALINK a.test. b.test.", "EUI48 00-11-22-33-44-55", "LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m", `CAA 0 issue "ca.test"`,
		`NAPTR 100 50 "s" "SIP+D2U" "" _sip._udp.a.test.`, "HTTPS 1 . alpn=h2,h3 port=8443 ipv4hint=192.0.2.1", `URI 10 1 "https://a.test/"`,
	}
	o := opts{dir: c.tempDir()}
	same := 0
	generic := regexp.MustCompile(`\\# [0-9]+( [0-9A-Fa-f ]+)?`)
	for i, r := range records {
		_, theirs := c.share(o, fmt.Sprintf("record-%d", i), "IN "+r+"\n")
		out, err := bind(c, "sh", "-c", "named-rrchecker -u < "+theirs)
		res := c.runWith(o, "dns-zonecheck", "-json", "-record", "a.test. "+r)
		var got struct{ Generic string }
		if !c.decode(res, &got) {
			continue
		}
		flat := func(s string) string { return strings.ToUpper(strings.Join(strings.Fields(generic.FindString(s)), "")) }
		c.check(err == nil && res.code == 0 && flat(out) != "" && flat(out) == flat(got.Generic), "%s: named-rrchecker says %s; we say %s", r, clip(out), got.Generic)
		same++
	}
	c.note("%d registros iguais, byte a byte", same)
}

func zoneVerify(c *C) {
	signed, err := os.ReadFile(filepath.Join(workDir, "a", "homolog.test.zone.signed"))
	c.check(err == nil, "%v", err)
	nsec3, err := os.ReadFile(filepath.Join(workDir, "a", "nsec3.test.zone.signed"))
	c.check(err == nil, "%v", err)
	rrsig := regexp.MustCompile(`(?m)^\s+300\s+RRSIG\s+AAAA [^)]*\)\n`)
	nsec := regexp.MustCompile(`(?m)^\s+300\s+NSEC\s+alias[^\n]*\n|^[^\n]*NSEC\s+www[^\n]*\n`)
	ksk := regexp.MustCompile(`; KSK;[^\n]* key id = (\d+)`).FindSubmatch(signed)
	c.check(ksk != nil, "homolog.test has no KSK")
	if ksk == nil {
		return
	}
	byKSK := regexp.MustCompile(`(?m)^\s+300\s+RRSIG\s+DNSKEY [^(]*\(\n[^\n]*\s` + string(ksk[1]) + ` homolog\.test\.\n[^)]*\)\n`)
	o := opts{dir: c.tempDir()}
	zones := map[string]string{
		"homolog.test signed":        string(signed),
		"homolog.test idle ksk":      byKSK.ReplaceAllString(string(signed), ""),
		"homolog.test changed":       strings.Replace(string(signed), "192.0.2.80", "192.0.2.81", 1),
		"homolog.test sig removed":   rrsig.ReplaceAllString(string(signed), ""),
		"homolog.test nsec removed":  nsec.ReplaceAllString(string(signed), ""),
		"homolog.test extra name":    string(signed) + "extra.homolog.test. 300 IN A 192.0.2.1\n",
		"nsec3.test signed":          string(nsec3),
		"nsec3.test changed":         strings.Replace(string(nsec3), "192.0.2.80", "192.0.2.81", 1),
		"nsec3.test extra name":      string(nsec3) + "extra.nsec3.test. 300 IN A 192.0.2.1\n",
		"homolog.test another type":  string(signed) + "www.homolog.test. 300 IN TXT \"new\"\n",
		"homolog.test ttl differs":   strings.Replace(string(signed), "300\tIN A\t192.0.2.80", "299\tIN A\t192.0.2.80", 1),
		"homolog.test key not there": regexp.MustCompile(`(?m)DNSKEY\s+256`).ReplaceAllString(string(signed), "DNSKEY 0"),
	}
	good := 0
	for name, text := range zones {
		zone, _, _ := strings.Cut(name, " ")
		c.check(strings.HasSuffix(name, " signed") || text != string(signed) && text != string(nsec3), "%s: nothing changed", name)
		ours, theirs := c.share(o, strings.ReplaceAll(name, " ", "-"), text)
		out, err := bind(c, "dnssec-verify", "-o", zone, theirs)
		res := c.runWith(o, "dns-zonecheck", "-json", zone, ours)
		var r report
		if !c.decode(res, &r) {
			continue
		}
		var failed []string
		for _, x := range r.Results {
			// Without the DS of the parent, a KSK that does not sign is only a warning.
			if x.Status == "FAIL" && strings.HasPrefix(x.ID, "dnssec.") || x.Status == "WARN" && x.ID == "dnssec.entry" {
				failed = append(failed, x.ID)
			}
		}
		c.check((err == nil) == (len(failed) == 0), "%s: dnssec-verify says %s; we say %q", name, clip(out), failed)
		if err == nil {
			good++
		}
	}
	c.note("%d zonas com NSEC e NSEC3, %d aceitas pelos dois", len(zones), good)
}

func zoneDeadline(c *C) {
	o := opts{dir: c.tempDir()}
	ours, _ := c.share(o, "live.zone", goodZone+"sub NS ns.sub\nns.sub A 192.0.2.9\n@ MX 10 mail.example.\n")
	res := c.runWith(o, "dns-zonecheck", "-json", "-live", "-max-time", "1ns", "-root", "127.0.0.1", "-port", "9", "z.test", ours)
	var r report
	c.exit(res, 0)
	if c.decode(res, &r) {
		for _, id := range []string{"live.parent", "live.serial", "live.records", "live.children", "live.targets"} {
			c.check(r.status(id, "") == "SKIP", "%s is %s", id, r.status(id, ""))
		}
	}
	c.exit(c.runWith(o, "dns-zonecheck", "-live", "-max-time", "0s", "z.test", ours), 2)
	c.note("tudo o que faltou perguntar sai SKIP")
}

func zoneCompile(c *C) {
	o := opts{dir: c.tempDir()}
	n := 0
	for _, zone := range []string{"homolog.test", "nsec3.test"} {
		data, err := os.ReadFile(filepath.Join(workDir, "a", zone+".zone.signed"))
		c.check(err == nil, "%v", err)
		ours, theirs := c.share(o, zone, string(data))
		out, err := bind(c, "named-compilezone", "-i", "none", "-s", "full", "-o", "-", zone, theirs)
		c.check(err == nil, "%v", err)
		res := c.runWith(o, "dns-zonecheck", "-print", zone, ours)
		c.exit(res, 0)
		want := records(out, true)
		c.same(zone, records(res.out, true), want)
		n += len(want)
	}
	c.note("%d registros iguais", n)
}

func captureDnstap(c *C) {
	for i := 0; i < 5; i++ {
		_, err := dig(c.ctx, "@127.0.0.1", "+norec", "www.homolog.test", "A")
		c.check(err == nil, "%v", err)
	}
	time.Sleep(2 * time.Second) // named writes once a second
	o := opts{dir: c.tempDir()}
	data, err := os.ReadFile(filepath.Join(workDir, "a", "dnstap.out"))
	if !c.check(err == nil && len(data) > 0, "no dnstap: %v", err) {
		return
	}
	// Both read the same copy, since named goes on writing.
	ours, theirs := c.share(o, "copy.tap", string(data))
	res := c.runWith(o, "dns-capture", "-list", "-json", "-ports", "53,853,443", ours)
	out, _ := bind(c, "dnstap-read", theirs)
	got, want := map[string]int{}, map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(res.out), "\n") {
		var m struct{ Kind, Name, Type string }
		if json.Unmarshal([]byte(l), &m) == nil && m.Name != "" {
			got[m.Kind+" "+strings.ToLower(strings.TrimSuffix(m.Name, "."))+" "+m.Type]++
		}
	}
	line := regexp.MustCompile(`(AQ|AR) .* (\S+)/IN/(\S+)$`)
	total := 0
	for _, l := range strings.Split(out, "\n") {
		if m := line.FindStringSubmatch(l); m != nil {
			total++
			want[map[string]string{"AQ": "query", "AR": "response"}[m[1]]+" "+strings.ToLower(strings.TrimSuffix(m[2], "."))+" "+m[3]]++
		}
	}
	c.check(total >= 10 && want["query www.homolog.test A"] >= 5, "dnstap-read shows %d messages", total)
	for k, n := range want {
		c.check(got[k] == n, "%s: %d, dnstap-read %d", k, got[k], n)
	}
	c.note("%d mensagens iguais às do dnstap-read", total)
}

func captureLive(c *C) {
	name := network + "-capture"
	_, err := docker(c.ctx, "run", "-d", "--label", label, "--name", name, "-u", "0", "--cap-add", "NET_RAW", "--network", "container:"+network+"-b",
		image("dns-capture"), "-i", "any", "-duration", "8s", "-json", "-name", "live.homolog.test")
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { _, _ = sh(c.ctx, "", "docker", "rm", "-f", name) })
	time.Sleep(2 * time.Second)
	for i := 0; i < 4; i++ {
		for _, how := range []string{"+notcp", "+tcp"} {
			_, err := dig(c.ctx, "@"+net4+"12", "+norec", how, fmt.Sprintf("n%d.live.homolog.test", i))
			c.check(err == nil, "%v", err)
		}
	}
	_, err = docker(c.ctx, "wait", name)
	c.check(err == nil, "%v", err)
	out, err := docker(c.ctx, "logs", name)
	var v struct {
		Queries, Responses, Malformed int
		Tables                        map[string][]struct {
			Key   string
			Count int
		}
	}
	c.check(err == nil && json.Unmarshal([]byte(out), &v) == nil, "%v %s", err, clip(out))
	c.check(v.Queries == 8 && v.Responses == 8 && v.Malformed == 0, "%s", clip(out))
	c.check(len(v.Tables["transports"]) == 2 && v.Tables["transports"][0].Count == 4, "transports %+v", v.Tables["transports"])
	c.note("4 consultas por UDP e 4 por TCP, todas vistas uma vez")
}

// captureDrops freezes the capture while there is traffic. What does not fit in the
// buffer of the socket is lost, and must not pass for silence of the server.
func captureDrops(c *C) {
	name := network + "-drops"
	_, err := docker(c.ctx, "run", "-d", "--label", label, "--name", name, "-u", "0", "--cap-add", "NET_RAW", "--network", "container:"+network+"-b",
		image("dns-capture"), "-i", "lo", "-duration", "10s", "-json")
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { _, _ = sh(c.ctx, "", "docker", "rm", "-f", name) })
	time.Sleep(2 * time.Second)
	_, err = docker(c.ctx, "pause", name)
	c.check(err == nil, "%v", err)
	out, err := docker(c.ctx, "run", "--rm", "--label", label, "--network", "container:"+network+"-b",
		image("dns-bench"), "-qps", "2000", "-duration", "2s", "127.0.0.1", "www.homolog.test")
	c.check(err == nil, "%v %s", err, clip(out))
	_, err = docker(c.ctx, "unpause", name)
	c.check(err == nil, "%v", err)
	_, err = docker(c.ctx, "wait", name)
	c.check(err == nil, "%v", err)
	out, err = docker(c.ctx, "logs", name)
	var v struct {
		Queries int
		Capture struct {
			Dropped int `json:"kernel_drops"`
		}
	}
	c.check(err == nil && json.Unmarshal([]byte(out), &v) == nil, "%v %s", err, clip(out))
	c.check(v.Queries > 0 && v.Capture.Dropped > 0, "%d queries, %d dropped", v.Queries, v.Capture.Dropped)
	c.note("captura parada durante uma carga: descartes contados")
}

func mdnsDirect(c *C) {
	e, _, _, _ := c.mock()
	addr := e.udp()
	if c.t.docker { // -to takes an address
		out, err := docker(c.ctx, "inspect", "--format", "{{(index .NetworkSettings.Networks \""+network+"\").IPAddress}}", e.host)
		c.check(err == nil, "%v", err)
		addr = strings.TrimSpace(out) + ":" + strconv.Itoa(e.dns)
	}
	o := c.run("dns-mdns", "-to", addr, "-wait", "500ms", "www.example.test", "A")
	c.check(o.code == 0 && strings.Contains(o.out, "192.0.2.20"), "%s", o)
	o = c.run("dns-mdns", "-to", addr, "-wait", "300ms", "missing.example.test", "A")
	c.check(o.code == 1 && strings.Contains(o.err, "nothing answered"), "%s", o)
	c.note("sem multicast, que o Docker não repassa ao Mac")
}

func compareSubnets(c *C) {
	args := []string{"-json", "-norecurse", "-types", "A", "-subnets", "200.160.0.0/24,133.0.0.0/24"}
	o := c.run("dns-compare", append(args, "-servers", geoServer, geoName)...)
	var r struct {
		Results []struct {
			Got struct {
				Scope *int `json:"subnet_scope"`
			}
		}
	}
	if c.decode(o, &r) {
		c.check(len(r.Results) == 1 && r.Results[0].Got.Scope != nil, "no scope: %s", o)
		c.note("exit %d no servidor que usa a sub-rede", o.code)
	}
	o = c.run("dns-compare", append(args[1:], "-servers", c.t.a.udp(), "www.homolog.test")...)
	c.check(o.code == 0 && strings.Contains(o.out, "2 answer(s) with scope /0"), "%s", o)
	e, _, _, _ := c.mock()
	o = c.run("dns-compare", append(args[1:], "-servers", e.udp(), "www.example.test")...)
	c.check(o.code == 0 && strings.Contains(o.out, "without the client subnet option"), "%s", o)
}

func benchRamp(c *C) {
	o := c.run("dns-bench", "-json", "-norecurse", "-ramp", "4", "-qps", "400", "-duration", "4s", c.t.a.udp(), "www.homolog.test")
	var r struct {
		Held  int `json:"held_qps"`
		Steps []benchResult
	}
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.Held == 400 && len(r.Steps) == 4 && r.Steps[0].Sent == 100 && r.Steps[3].Sent == 400, "%s", o)
		c.note("4 degraus até %d/s; aviso quando só vêm erros", r.Held)
	}
	o = c.run("dns-bench", "-norecurse", "-ramp", "2", "-qps", "100", "-duration", "2s", c.t.a.udp(), "not-served.example")
	c.exit(o, 0)
	c.check(strings.Contains(o.out, "REFUSED 100") && strings.Contains(o.out, "answers were errors"), "%s", o)
}

func benchUpdates(c *C) {
	o := opts{dir: c.tempDir()}
	key, _ := c.share(o, "k.conf", keyFile)
	serial := func() int {
		out, err := dig(c.ctx, "@b", "+short", "+norec", "SOA", "keyed.test")
		f := strings.Fields(out)
		if !c.check(err == nil && len(f) > 2, "%v %s", err, out) {
			return 0
		}
		n, _ := strconv.Atoi(f[2])
		return n
	}
	before := serial()
	res := c.runWith(o, "dns-bench", "-json", "-qps", "20", "-duration", "3s", "-timeout", "5s", "-max-loss", "0", "-update-zone", "keyed.test", "-tsig-file", key, c.t.b.udp())
	var r struct {
		Sent, Answered int
		Leftover       string
		Rcodes         map[string]int
	}
	c.exit(res, 0)
	if c.decode(res, &r) {
		// Each update raises the serial by one, and so do the 4 removals.
		n := serial() - before
		c.check(r.Sent == 60 && r.Rcodes["NOERROR"] == 60 && r.Leftover == "" && n == 64, "%s; the serial rose by %d", res, n)
		out, err := dig(c.ctx, "@b", "-y", "hmac-sha256:"+keyName+":"+keySecret, "+noall", "+answer", "keyed.test", "AXFR")
		c.check(err == nil && !strings.Contains(out, "_dns-bench"), "left behind: %v %s", err, clip(out))
		c.note("%d atualizações; o serial subiu %d, com as 4 remoções", r.Sent, n)
	}
}
