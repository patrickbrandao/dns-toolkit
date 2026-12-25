package main

import (
	"fmt"
	"os/exec"
	"strings"
)

const inContainer = "as ferramentas de terceiros rodam em contêineres"

// The tools of others are not in our images, so these cases build images of their
// own, with our program next to the real tool. They are removed at the end.
func (c *C) withTool(name, base, install, program string) (tag string, ok bool) {
	arch, err := docker(c.ctx, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
	if !c.check(err == nil, "%v", err) {
		return "", false
	}
	tag = network + "-" + name
	file := fmt.Sprintf("FROM --platform=%s %s AS ours\nFROM %s\nUSER root\n%s\nCOPY --from=ours /usr/local/bin/%s /usr/local/bin/\nENTRYPOINT []\n",
		strings.TrimSpace(arch), image(program), base, install, program)
	out, err := sh(c.ctx, file, "docker", "build", "-q", "--label", label, "-t", tag, "-")
	c.cleanup(func() { _, _ = docker(c.ctx, "image", "rm", "-f", tag) })
	return tag, c.check(err == nil, "building %s: %v %s", tag, err, clip(out))
}

// inside runs a program in one of those images and returns only its stdout.
func (c *C) inside(args ...string) (string, error) {
	out, err := exec.CommandContext(c.ctx, "docker", append([]string{"run", "--rm", "--label", label, "-u", "65532", "-e", "HOME=/tmp"}, args...)...).Output()
	return string(out), err
}

const debianTools = "RUN apt-get update -q && apt-get install -qy --no-install-recommends dnsviz dnsperf ca-certificates"

type attached struct {
	External []struct {
		Tool, Notice, Status, Detail, Output, Version string
		Findings                                      []struct{ Severity, Code, Text string }
	}
}

func (c *C) attached(out, tool string) (a attached, ok bool) {
	ok = c.decode(output{out: out}, &a) && c.check(len(a.External) == 1 && a.External[0].Tool == tool && a.External[0].Notice != "", "%s", clip(out)) &&
		c.check(a.External[0].Status == "INFO", "%s: %s", a.External[0].Status, a.External[0].Detail)
	return a, ok
}

func externalDNSViz(c *C) {
	tag, ok := c.withTool("dnsviz", "debian:stable-slim", debianTools, "dns-delegation")
	if !ok {
		return
	}
	// The DS of this zone does not match its keys, on purpose.
	out, _ := c.inside(tag,
		"dns-delegation", "-4", "-json", "-timeout", "10s", "-external", "dnsviz", "dnssec-failed.org")
	if a, ok := c.attached(out, "dnsviz"); ok {
		found := false
		for _, f := range a.External[0].Findings {
			found = found || f.Severity == "error" && f.Code == "NO_SEP"
		}
		c.check(found, "no NO_SEP in %+v", a.External[0].Findings)
		c.note("%s em dnssec-failed.org", a.External[0].Detail)
	}
}

func externalZonemaster(c *C) {
	tag, ok := c.withTool("zonemaster", "--platform=linux/amd64 zonemaster/cli:latest", "", "dns-delegation")
	if !ok {
		return
	}
	out, _ := c.inside(tag,
		"dns-delegation", "-4", "-json", "-timeout", "10s", "-external", "zonemaster-cli", "-external-timeout", "6m", "iana.org")
	if a, ok := c.attached(out, "zonemaster-cli"); ok {
		c.check(len(a.External[0].Findings) > 0 && strings.Contains(a.External[0].Output, `"results"`), "%+v", a.External[0])
		c.note("%s em iana.org", a.External[0].Detail)
	}
}

func externalDNSPerf(c *C) {
	tag, ok := c.withTool("dnsperf", "debian:stable-slim", debianTools, "dns-bench")
	if !ok {
		return
	}
	out, err := c.inside("--network", network, tag,
		"dns-bench", "-json", "-qps", "200", "-duration", "3s", "-external", "dnsperf", c.t.a.udp(), "www.homolog.test")
	c.check(err == nil, "%v", err)
	if a, ok := c.attached(out, "dnsperf"); ok {
		c.check(strings.Contains(a.External[0].Detail, " sent, ") && strings.Contains(a.External[0].Detail, " 0 lost"), "%s", a.External[0].Detail)
		c.note("dnsperf %s: %s", a.External[0].Version, a.External[0].Detail)
	}
}
