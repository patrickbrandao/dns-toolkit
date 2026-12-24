package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// address is the IP address of a reference server, since dns-amp-scan takes no
// names. last is the end of its address on the Docker network.
func (c *C) address(e endpoint, last int) string {
	if c.t.docker {
		return fmt.Sprintf("%s%d", net4, last)
	}
	return e.host
}

type ampScan struct {
	Vulnerable, Protected, Warnings, Silent int
	Interrupted                             bool
	Results                                 []struct {
		Address, State string
		Factor         float64 `json:"max_factor"`
		Probes         []struct {
			Question string
			EDNS     bool
			Request  int `json:"request_bytes"`
			Response int `json:"response_bytes"`
		}
	}
}

var msgSize = regexp.MustCompile(`MSG SIZE\s+rcvd: (\d+)`)

func ampScanBIND(c *C) {
	scan := func(want int, e endpoint, args ...string) (r ampScan) {
		o := c.run("dns-amp-scan", append([]string{"-json", "-port", strconv.Itoa(e.dns)}, args...)...)
		c.exit(o, want)
		c.decode(o, &r)
		return r
	}
	state := func(r ampScan, want string) {
		c.check(len(r.Results) == 1 && r.Results[0].State == want, "want %s: %+v", want, r)
	}
	a, b, r := c.address(c.t.a, 11), c.address(c.t.b, 12), c.address(c.t.r, 13)
	state(scan(1, c.t.r, "-name", "www.homolog.test", r), "open-resolver")
	state(scan(0, c.t.a, a), "protected")
	state(scan(0, c.t.a, "-name", "www.homolog.test", "-min-factor", "1000", a), "inconclusive")
	signed := scan(1, c.t.a, "-zone", "homolog.test", a)
	state(signed, "amplifier")
	state(scan(0, c.t.b, "-zone", "change.test", b), "protected")

	// The sizes are the ones that dig receives for the same questions.
	compared := 0
	for _, res := range signed.Results {
		for _, p := range res.Probes {
			name, typ, _ := strings.Cut(p.Question, " ")
			if !p.EDNS {
				continue
			}
			out, err := dig(c.ctx, "@"+net4+"11", "+notcp", "+ignore", "+dnssec", "+bufsize=4096", "+nocookie", name, typ)
			m := msgSize.FindStringSubmatch(out)
			if c.check(err == nil && m != nil, "dig %s: %v %s", p.Question, err, clip(out)) {
				c.check(m[1] == strconv.Itoa(p.Response), "%s: %d bytes, dig received %s", p.Question, p.Response, m[1])
				compared++
			}
		}
	}
	c.check(compared == 4, "%d sizes compared", compared)
	if len(signed.Results) == 1 {
		c.note("%d tamanhos iguais aos do dig; zona assinada até %.1fx", compared, signed.Results[0].Factor)
	}
	if c.t.docker { // several servers in one run
		many := scan(1, c.t.a, "-name", "www.homolog.test", "-min-factor", "1000", net4+"10/31", b, r, net4+"250")
		c.check(many.Vulnerable == 1 && many.Silent == 1 && len(many.Results) == 4, "%+v", many)
	}
}

func ampScanLimits(c *C) {
	e, host, _, _ := c.mock("-fault", "open-resolver")
	typ := "A"
	if c.t.docker { // from the Mac, the large answer does not reach the container of dig
		typ = "ANY"
	}
	out, err := dig(c.ctx, "@"+host, "-p", strconv.Itoa(e.dns), "+notcp", "+bufsize=4096", "example.com", typ)
	c.check(err == nil && strings.Contains(out, "status: NOERROR") && strings.Contains(out, "192.0.2.99"), "dig: %v %s", err, clip(out))
	addr := e.host
	if c.t.docker {
		out, err := docker(c.ctx, "inspect", "--format", "{{(index .NetworkSettings.Networks \""+network+"\").IPAddress}}", e.host)
		c.check(err == nil, "%v", err)
		addr = strings.TrimSpace(out)
	}
	o := c.run("dns-amp-scan", "-port", strconv.Itoa(e.dns), addr)
	c.check(o.code == 1 && strings.Contains(o.out, "open-resolver") && strings.Contains(o.out, "1 vulnerable"), "%s", o)

	o = c.run("dns-amp-scan", "192.0.2.1")
	c.check(o.code == 2 && strings.Contains(o.err, "-yes"), "%s", o)
	for _, args := range [][]string{{"10.0.0.0/21"}, {"dns.example"}, {"-rate", "201", addr}} {
		c.exit(c.run("dns-amp-scan", args...), 2)
	}
	// Nothing answers at 127.x of an unused port, and Ctrl-C ends it early.
	o = c.runWith(opts{after: time.Second, sig: os.Interrupt}, "dns-amp-scan", "-json", "-rate", "1", "-port", "1", "127.0.0.1", "127.0.0.2/31", "127.0.0.4/30", "127.0.0.8/29")
	var r ampScan
	if c.decode(o, &r) {
		c.check(o.code == 1 && r.Interrupted, "Ctrl-C: %s", o)
	}
	c.note("acima dos limites ou fora de rede privada sem -yes: recusado")
}
