package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// mcpCases check dns-mcp as an agent uses it.
func mcpCases() []testCase {
	return []testCase{
		{tool: "dns-mcp", name: "versão, ajuda e erros de uso", run: func(c *C) { usage(c, "dns-mcp") }},
		{tool: "dns-mcp", name: "stdio: lista, consulta igual à do dig, erro e fim", run: mcpStdio},
		{tool: "dns-mcp", name: "-call: consulta, zona com erro e transferência no BIND", run: mcpCalls},
		{tool: "dns-mcp", name: "HTTP com chave, Valkey, e histórico e monitor depois de reiniciar", only: "docker", why: dockerOnly, slow: true, run: mcpHTTP},
		{tool: "dns-mcp", name: "causa apontada em zonas defeituosas do laboratório", only: "docker", why: noLab, run: mcpLab},
		{tool: "dns-mcp", name: "CAA com conta e método, no BIND", run: mcpCAA},
		{tool: "dns-mcp", name: "registros defeituosos do BIND, com a nota", run: mcpRecords},
		{tool: "dns-mcp", name: "valor esperado, a mais e a menos, no BIND", run: mcpExpect},
		{tool: "dns-mcp", name: "ensaio da troca da chave da raiz, com âncoras próprias", only: "docker", why: noLab, run: mcpRollover},
		{tool: "dns-mcp", name: "dns_health de zona real com DNSSEC quebrado", internet: true, slow: true, run: mcpHealth},
		{tool: "dns-mcp", name: "chave da raiz em resolvedores públicos", internet: true, run: mcpRootKey},
	}
}

func rpc(id int, method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, id, method, params)
}

func mcpStdio(c *C) {
	cmd := c.command(opts{}, "dns-mcp", "-stdio")
	in, err := cmd.StdinPipe()
	if !c.check(err == nil, "%v", err) {
		return
	}
	out, err := cmd.StdoutPipe()
	if !c.check(err == nil, "%v", err) {
		return
	}
	if err := cmd.Start(); !c.check(err == nil, "%v", err) {
		return
	}
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, 4<<20)
	ask := func(id int, method, params string) string {
		fmt.Fprintln(in, rpc(id, method, params))
		for lines.Scan() {
			var m struct{ ID int }
			if !c.check(json.Unmarshal(lines.Bytes(), &m) == nil, "not a message: %s", clip(lines.Text())) {
				return ""
			}
			if m.ID == id {
				return lines.Text()
			}
		}
		c.check(false, "no answer to %s", method)
		return ""
	}
	c.check(strings.Contains(ask(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}`), `"2025-06-18"`), "initialize")
	fmt.Fprintln(in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	tools := strings.Count(ask(2, "tools/list", `{}`), `"inputSchema"`)
	c.check(tools >= 50, "%d tools", tools)
	want, err := dig(c.ctx, "@"+net4+"11", "+short", "www.homolog.test")
	got := ask(3, "tools/call", fmt.Sprintf(`{"name":"dns_query","arguments":{"name":"www.homolog.test","server":%q}}`, c.t.a.udp()))
	c.check(err == nil && strings.TrimSpace(want) != "" && strings.Contains(got, "A "+strings.TrimSpace(want)), "dig says %q (%v), the tool %s", want, err, clip(got))
	c.check(strings.Contains(ask(4, "tools/call", `{"name":"dns_query","arguments":{"name":"-h"}}`), `"isError":true`), "a name that looks like a flag passed")
	begun := time.Now()
	in.Close()
	err = cmd.Wait()
	c.check(err == nil && time.Since(begun) < 20*time.Second, "end: %v after %s", err, time.Since(begun))
	c.note("%d ferramentas; termina com a entrada", tools)
}

type mcpResult struct {
	Summary string
	Problem bool
	Results []struct{ Status string }
	Advice  []struct{ ID, Fix string }
	Records []string

	RecordScores struct{ Lowest int } `json:"record_scores"`
}

func (c *C) tool(name, args string, code int) mcpResult {
	var r mcpResult
	o := c.run("dns-mcp", "-call", name, "-args", args)
	if c.exit(o, code) {
		c.decode(o, &r)
	}
	return r
}

func mcpCalls(c *C) {
	a := c.t.a.udp()
	r := c.tool("dns_query", fmt.Sprintf(`{"name":"www.homolog.test","server":%q,"dnssec":true}`, a), 0)
	c.check(!r.Problem, "%+v", r)
	r = c.tool("dns_query", fmt.Sprintf(`{"name":"nothing.homolog.test","server":%q}`, a), 0)
	c.check(strings.Contains(r.Summary, "NXDOMAIN"), "%+v", r)
	zone := `$TTL 300\n@ SOA ns1 h 1 7200 3600 1209600 300\n@ NS ns1\n@ NS ns2\nns1 A 192.0.2.1\nns2 A 192.0.2.2\nwww CNAME x\nwww A 192.0.2.3\n`
	r = c.tool("dns_zonecheck", `{"zone":"a.test","text":"`+zone+`"}`, 1)
	c.check(r.Problem && len(r.Results) > 0 && len(r.Advice) > 0, "an alias with other data passed: %+v", r)
	r = c.tool("dns_transfer", fmt.Sprintf(`{"zone":"homolog.test","server":%q}`, a), 0)
	c.note("%s", r.Summary)
}

func mcpHTTP(c *C) {
	name := network + "-valkey"
	_, err := docker(c.ctx, "run", "-d", "--rm", "--name", name, "--label", label, "--network", network, "valkey/valkey:9-alpine")
	if !c.check(err == nil, "%v", err) {
		return
	}
	c.cleanup(func() { _, _ = sh(c.ctx, "", "docker", "rm", "-f", name) })
	script := `export DNS_MCP_LISTEN=127.0.0.1:8053 DNS_MCP_TOKEN=homologation-0123456789abcdef DNS_MCP_DATABASE=/tmp/d/h.db DNS_MCP_VALKEY=valkey://` + name + `
call() { wget -qO- --header "Authorization: Bearer $DNS_MCP_TOKEN" --header 'Content-Type: application/json' --post-data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}" http://127.0.0.1:8053/mcp; }
up() { dns-mcp 2>>/tmp/log & p=$!; until dns-mcp -health 2>/dev/null; do sleep 0.2; done; }
up
wget -qO- --post-data '{}' http://127.0.0.1:8053/mcp 2>&1 | grep -q 401 && echo "@refused"
Q='{"name":"www.homolog.test","server":"` + c.t.a.udp() + `"}'
call dns_query "$Q" | grep -q 192.0.2.80 && echo "@answer"
J=$(call dns_monitor '{"server":"` + c.t.a.udp() + `","names":["www.homolog.test"],"interval_s":5,"every_probe":true}' | sed 's/.*"job_id":"\([0-9a-f]*\)".*/\1/')
sleep 1; kill $p; wait $p; echo "@stopped $?"
up
call dns_query "$Q" | grep -q '"cached":true' && echo "@cached"
call dns_history_list '{}' | grep -q '"tool":"dns_query"' && echo "@history"
call dns_job_get "{\"job_id\":\"$J\",\"wait_seconds\":10}" | grep -q '"state":"working"' && echo "@monitor"
kill $p; wait $p
grep -c '"client_ip":"127.0.0.1"' /tmp/log`
	out, err := docker(c.ctx, "run", "--rm", "--label", label, "--network", network, image("bundle"), "sh", "-c", script)
	c.check(err == nil, "%v", err)
	for _, want := range []string{"@refused", "@answer", "@stopped 0", "@cached", "@history", "@monitor"} {
		c.check(strings.Contains(out, want), "no %s in %s", want, clip(out))
	}
	c.note("401 sem chave; cache no Valkey e histórico no SQLite sobrevivem ao reinício")
}

func mcpLab(c *C) {
	zones := []struct{ zone, id string }{{"good", ""}, {"lame", "ns.authoritative"}, {"dead", "ns.udp"}, {"noglue", "delegation.glue"}, {"badds", "dnssec.ds"}, {"expired", "dnssec.signatures"}, {"loop", "ns.address"}}
	script := "dns-mock -lab -port 5533 >/dev/null & sleep 1\n" +
		`echo '{"dns":{"root":"127.0.0.1","port":5533,"timeout":"700ms"}}' > /tmp/c.json` + "\n"
	for _, z := range zones {
		script += fmt.Sprintf("dns-mcp -config /tmp/c.json -call dns_delegation -args '{\"zone\":\"%s.test\"}' > /tmp/o; echo \"@@ %s\"; cat /tmp/o\n", z.zone, z.zone)
	}
	out, err := docker(c.ctx, "run", "--rm", "--label", label, image("bundle"), "sh", "-c", script)
	parts := strings.Split(out, "@@ ")
	if !c.check(err == nil && len(parts) == len(zones)+1, "%v: %d parts", err, len(parts)) {
		return
	}
	for i, z := range zones {
		_, body, _ := strings.Cut(parts[i+1], "\n")
		var r mcpResult
		err := json.Unmarshal([]byte(body), &r)
		found := z.id == "" && !r.Problem
		for _, a := range r.Advice {
			found = found || r.Problem && a.ID == z.id && a.Fix != ""
		}
		c.check(err == nil && found, "%s: no advice for %s: %v %s", z.zone, z.id, err, clip(body))
	}
	c.note("%d zonas, cada defeito com causa e correção", len(zones)-1)
}

func mcpHealth(c *C) {
	r := c.tool("dns_health", `{"name":"dnssec-failed.org"}`, 1)
	c.check(strings.Contains(r.Summary, "Root cause: DNSSEC"), "%+v", r)
	c.note("%s", clip(r.Summary))
}

func mcpRootKey(c *C) {
	for server, want := range map[string]string{"1.1.1.1": "PASS", "8.8.8.8": "INFO"} { // the second has no sentinel
		o := c.run("dns-mcp", "-call", "dns_resolver_check", "-args", fmt.Sprintf(`{"server":%q,"detail":"full"}`, server))
		var r struct {
			Results []struct{ ID, Status string }
		}
		if c.exit(o, 0) && c.decode(o, &r) {
			got := "missing"
			for _, x := range r.Results {
				if x.ID == "resolver.root-key" {
					got = x.Status
				}
			}
			c.check(got == want, "%s: %s, not %s", server, got, want)
		}
	}
	c.note("o 1.1.1.1 diz que confia na chave atual; o 8.8.8.8 não diz")
}

func mcpExpect(c *C) {
	for _, x := range []struct {
		expect string
		code   int
	}{
		{`"expect":["0 .","10 www.open.test"],"expect_exact":true`, 0},
		{`"expect":["0 ."]`, 0},
		{`"expect":["0 ."],"expect_exact":true`, 1}, // there is another
		{`"expect":["20 mx.open.test"]`, 1},
	} {
		r := c.tool("dns_probe", fmt.Sprintf(`{"server":%q,"names":["bad.open.test"],"record":"MX",%s}`, c.t.r.udp(), x.expect), x.code)
		c.check(r.Problem == (x.code == 1), "%s: %+v", x.expect, r)
	}
	c.note("2 respostas certas aceitas; um valor a mais e um que falta, acusados")
}

func mcpRollover(c *C) {
	script := `dns-mock -lab -root-rollover -port 5533 > /tmp/lab & sleep 1
old=$(sed -n 's/^anchor: //p' /tmp/lab | head -1); new=$(sed -n 's/^anchor: //p' /tmp/lab | tail -1)
for a in "$old\\n$new" "$new" "$old"; do
  dns-mcp -call dns_validate -args "{\"name\":\"www.good.test\",\"root_server\":\"127.0.0.1:5533\",\"trust_anchors\":\"$a\"}" > /tmp/o; echo "@@ $?"
done
`
	out, err := docker(c.ctx, "run", "--rm", "--label", label, image("bundle"), "sh", "-c", script)
	c.check(err == nil && strings.Join(strings.Fields(strings.ReplaceAll(out, "@@", "")), " ") == "0 0 1", "%v: %s", err, clip(out))
	c.note("segura com as duas âncoras e com a nova; falsa só com a antiga")
}

func mcpRecords(c *C) {
	r := c.tool("dns_query", fmt.Sprintf(`{"name":"bad.open.test","types":["TXT","A"],"server":%q}`, c.t.a.udp()), 1)
	c.check(r.Problem && strings.Contains(r.Summary, "40/100") && strings.Contains(r.Summary, "90/100"), "%+v", r)
	r = c.tool("dns_query", fmt.Sprintf(`{"name":"www.open.test","server":%q}`, c.t.a.udp()), 0)
	c.check(!r.Problem && !strings.Contains(r.Summary, "score"), "%+v", r)
	r = c.tool("dns_overview", fmt.Sprintf(`{"name":"bad.open.test","server":%q}`, c.t.r.udp()), 1)
	advised := map[string]bool{}
	for _, a := range r.Advice {
		advised[a.ID] = a.Fix != ""
	}
	c.check(r.Problem && advised["record.txt"] && advised["record.mx"] && r.RecordScores.Lowest == 40, "%+v", r)
	c.note("SPF e MX apontados com a correção, menor nota %d", r.RecordScores.Lowest)
}

func mcpCAA(c *C) {
	out, err := dig(c.ctx, "@"+net4+"13", "+short", "caa.open.test", "CAA")
	c.check(err == nil && strings.Contains(out, "validationmethods=dns-01"), "dig: %v %s", err, clip(out))
	for _, x := range []struct {
		name, account, method string
		code                  int
	}{
		{"caa.open.test", "https://ca.example.net/1", "dns-01", 0},
		{"www.caa.open.test", "https://ca.example.net/1", "dns-01", 0},
		{"caa.open.test", "https://ca.example.net/2", "dns-01", 1},
		{"caa.open.test", "https://ca.example.net/1", "http-01", 1},
		{"*.caa.open.test", "https://ca.example.net/1", "dns-01", 1}, // issuewild ";"
		{"badcaa.open.test", "", "dns-01", 1},                        // malformed: nobody
	} {
		r := c.tool("dns_caa", fmt.Sprintf(`{"name":%q,"server":%q,"authority":"ca.example.net","account":%q,"method":%q}`, x.name, c.t.r.udp(), x.account, x.method), x.code)
		advised := false
		for _, a := range r.Advice {
			advised = advised || a.ID == "caa.allowed" && a.Fix != ""
		}
		c.check(r.Problem == (x.code == 1) && advised == r.Problem, "%+v: %+v", x, r)
	}
	c.note("2 pedidos aceitos e 4 recusados, cada um com a correção")
}
