package main

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type burnResult struct {
	Sent, Answered, Timeouts uint64
	Interrupted              bool    `json:"interrupted"`
	NoRecv                   bool    `json:"no_recv"`
	SentQPS                  float64 `json:"sent_qps"`
	Loss                     float64 `json:"loss_percent"`
	TXBytes                  uint64  `json:"tx_bytes"`
	Canary                   *struct {
		Probes, Answered uint64
	} `json:"canary"`
	Client struct {
		PeakAlloc float64 `json:"peak_alloc_mb"`
	} `json:"client"`
}

func burnCountAndProfiles(c *C) {
	srv, err := startCounter(0, 0)
	if !c.check(err == nil, "%v", err) {
		return
	}
	defer srv.conn.Close()
	target := fmt.Sprintf("%s:%d", c.t.host, srv.port)

	// Measured water-torture with exact count
	o := c.run("dns-resolver-burn", "-json", "-qps", "2000", "-count", "1000", "-workers", "2", "-sockets", "2", "-profile", "water-torture", "-max-loss", "2", target, "example.test")
	var r burnResult
	c.exit(o, 0)
	if c.decode(o, &r) {
		n := uint64(atomic.LoadInt64(&srv.received))
		c.check(r.Sent == 1000 && n >= r.Answered && r.Answered > 950, "sent %d, answered %d, server %d", r.Sent, r.Answered, n)
		c.note("water-torture: %d enviadas, %.0f/s, pico %.1f MB", r.Sent, r.SentQPS, r.Client.PeakAlloc)
	}

	// Fire-and-forget + canary at unlimited rate
	o = c.run("dns-resolver-burn", "-json", "-qps", "0", "-count", "1000", "-no-recv", "-canary", "50ms", "-workers", "2", target, "example.test")
	r = burnResult{}
	c.exit(o, 0)
	if c.decode(o, &r) {
		c.check(r.NoRecv && r.Sent == 1000 && r.TXBytes > 0 && r.Canary != nil && r.Canary.Answered > 0, "fire-and-forget: %+v", r)
	}
}

// burnSilence stops the load on a server that no longer answers: here, a port where
// nothing listens.
func burnSilence(c *C) {
	o := c.run("dns-resolver-burn", "-json", "-qps", "200", "-duration", "20s", "-timeout", "500ms", "-stop-on-latency", "200ms", c.t.a.host+":9", "example.test")
	var r struct {
		burnResult
		StopReason string `json:"stop_reason"`
	}
	c.exit(o, 1)
	if c.decode(o, &r) {
		c.check(strings.Contains(r.StopReason, "had no valid answer") && r.Answered == 0 && r.Sent < 2000, "%s", o)
		c.note("parou depois de %d consultas sem resposta, em vez de 4000", r.Sent)
	}
}

func burnBINDAndSafety(c *C) {
	r := c.t.r
	for _, s := range []string{r.udp(), r.tcp(), r.tls(), r.url()} {
		o := c.run("dns-resolver-burn", "-json", "-insecure", "-qps", "200", "-count", "50", "-workers", "2", "-max-loss", "0", s, "www.homolog.test")
		var b burnResult
		c.exit(o, 0)
		if c.decode(o, &b) {
			c.check(b.Sent == 50 && b.Answered == 50, "%s: %+v", s, b)
		}
	}
	// External addresses must be refused without -yes.
	for _, s := range []string{"192.0.2.53", "tcp://198.51.100.1", "https://203.0.113.9/dns-query"} {
		o := c.run("dns-resolver-burn", "-qps", "1", "-count", "1", s, "example.test")
		c.exit(o, 2)
		c.check(strings.Contains(o.err, "-yes") && !strings.Contains(o.err, "Burning"), "%s", o)
	}
	// Ctrl-C stops -forever cleanly and outputs partial JSON.
	o := c.runWith(opts{after: 1500 * time.Millisecond, sig: os.Interrupt}, "dns-resolver-burn", "-json", "-forever", "-qps", "200", c.t.a.udp(), "homolog.test")
	var inter burnResult
	c.exit(o, 1)
	if c.decode(o, &inter) {
		c.check(inter.Interrupted && inter.Sent > 20, "Ctrl-C: %+v", inter)
	}
	c.note("4 transportes no BIND, recusou externos sem -yes e tratou Ctrl-C")
}
