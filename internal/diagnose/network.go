package diagnose

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
)

// NetworkConfig is a run of Network.
type NetworkConfig struct {
	Roots    []iterate.Server
	Exchange iterate.Exchanger
	// Nobody is an address where there is no DNS server: an answer from it comes from
	// something on the way.
	Nobody netip.Addr
	// Public is a resolver that says who it is, Encrypted takes DoT and Date is a page
	// of someone with a good clock.
	Public    netip.Addr
	Encrypted string
	Date      string
	Now       func() time.Time
}

// DefaultNetwork tests the Internet.
func DefaultNetwork(ex iterate.Exchanger) NetworkConfig {
	return NetworkConfig{Roots: iterate.RootServers(), Exchange: ex, Nobody: netip.MustParseAddr("192.0.2.53"), Public: netip.MustParseAddr("9.9.9.9"),
		Encrypted: "9.9.9.9:853", Date: "https://www.iana.org/", Now: time.Now}
}

// Network judges the path from this computer to the DNS of the Internet.
func Network(ctx context.Context, cfg NetworkConfig) *report.Report {
	b := begin("network", "Network", ".")
	soa := client.QuerySpec{Name: ".", Type: dnsmsg.TypeSOA, EDNS: true}
	type reply struct {
		m   *dnsmsg.Message
		d   time.Duration
		err error
	}
	udp := make([]reply, len(cfg.Roots))
	tcp := make([]reply, min(4, len(cfg.Roots)))
	var nobody, big, public reply
	var dot, date error
	var clock time.Duration
	jobs := []func(){
		func() { nobody.m, nobody.d, nobody.err = cfg.Exchange(cfg.Nobody, "udp", soa) },
		func() {
			big.m, big.d, big.err = cfg.Exchange(cfg.Roots[0].Addr, "udp", client.QuerySpec{Name: ".", Type: dnsmsg.TypeDNSKEY, EDNS: true, DO: true, UDPSize: 4096})
		},
		func() {
			public.m, public.d, public.err = cfg.Exchange(cfg.Public, "udp", client.QuerySpec{Name: "id.server", Type: dnsmsg.TypeTXT, Class: dnsmsg.ClassCH})
		},
		func() { dot = dialTLS(ctx, cfg.Encrypted) },
		func() { clock, date = skew(ctx, cfg.Date, cfg.Now) },
	}
	for i := range udp {
		jobs = append(jobs, func() { r := &udp[i]; r.m, r.d, r.err = cfg.Exchange(cfg.Roots[i].Addr, "udp", soa) })
	}
	for i := range tcp {
		jobs = append(jobs, func() { r := &tcp[i]; r.m, r.d, r.err = cfg.Exchange(cfg.Roots[i].Addr, "tcp", soa) })
	}
	pool.Run(len(jobs), 12, func(i int) { jobs[i]() })

	count := func(rs []reply) (ok, notAA int, best time.Duration) {
		for _, r := range rs {
			if r.err != nil {
				continue
			}
			ok++
			if !r.m.AA() {
				notAA++
			}
			if best == 0 || r.d < best {
				best = r.d
			}
		}
		return
	}
	ok, notAA, best := count(udp)
	ref := report.None("RFC 1034 §5.3.3")
	const rootsTitle = "Root servers over UDP"
	switch {
	case ok == 0:
		b.add("network.root-udp", rootsTitle, "", fail, true, ref, "none of the %d answers: UDP port 53 to the outside is blocked. Tools that start from the root cannot work here; use a resolver", len(udp))
	case ok < len(udp)/2:
		b.add("network.root-udp", rootsTitle, "", warn, false, ref, "only %d of %d answer: packets are lost, or limited", ok, len(udp))
	default:
		b.add("network.root-udp", rootsTitle, "", pass, true, ref, "%d of %d answer, the nearest in %.1f ms", ok, len(udp), report.Millis(best))
	}
	okTCP, _, _ := count(tcp)
	if okTCP == 0 {
		b.add("network.root-tcp", "Root servers over TCP", "", fail, false, report.Must("RFC 7766 §5"), "none of %d answers: TCP port 53 is blocked, and large answers will fail", len(tcp))
	} else {
		b.add("network.root-tcp", "Root servers over TCP", "", pass, false, report.Must("RFC 7766 §5"), "%d of %d answer", okTCP, len(tcp))
	}
	const midTitle = "Nobody answers in the place of the servers"
	switch {
	case nobody.err == nil:
		b.add("network.interception", midTitle, "", fail, true, report.None("RFC 5737 §3"), "%s, where there is no server, answered: something on this network takes every DNS question. No test of a remote server made from here can be trusted", cfg.Nobody)
	case ok > 0 && notAA > 0:
		b.add("network.interception", midTitle, "", fail, true, report.None("RFC 1035 §4.1.1"), "%d root servers answered without authority (AA=0): it was not them who answered", notAA)
	case ok == 0:
		b.add("network.interception", midTitle, "", skip, false, report.None("RFC 5737 §3"), "nothing answers")
	default:
		b.add("network.interception", midTitle, "", pass, true, report.None("RFC 5737 §3"), "no sign of it")
	}
	ref = report.None("RFC 9715 §3")
	switch {
	case ok == 0:
	case big.err != nil:
		b.add("network.large-udp", "Large answers over UDP", "", warn, false, ref, "the keys of the root, with their signatures, did not arrive: fragments or large packets are lost")
	default:
		b.add("network.large-udp", "Large answers over UDP", "", pass, false, ref, "%d bytes arrived", len(big.m.Wire))
	}
	if public.err != nil {
		b.add("network.public-resolver", "A public resolver answers", "", warn, false, report.None("RFC 4892"), "%s: %v", cfg.Public, public.err)
	} else {
		id := "it does not say which instance"
		for _, rr := range public.m.Answers {
			if rr.Type == dnsmsg.TypeTXT {
				id = "instance " + client.Clean(lookup.Join(rr.Data))
			}
		}
		b.add("network.public-resolver", "A public resolver answers", "", pass, false, report.None("RFC 4892"), "%s in %.1f ms, %s", cfg.Public, report.Millis(public.d), id)
	}
	if dot != nil {
		b.add("network.dot", "DNS over TLS leaves the network", "", warn, false, report.None("RFC 7858 §3.1"), "port 853: %v", dot)
	} else {
		b.add("network.dot", "DNS over TLS leaves the network", "", pass, false, report.None("RFC 7858 §3.1"), "yes")
	}
	six := "no address of IPv6"
	if c, err := net.Dial("udp6", "[2001:500:200::b]:53"); err == nil { // sends nothing
		six = "from " + c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	b.add("network.ipv6", "IPv6", "", info, false, report.None("RFC 3596"), "%s", six)
	const clockTitle = "The clock is right"
	ref = report.Must("RFC 4035 §5.3.1")
	switch d := clock.Abs(); {
	case date != nil:
		b.add("network.clock", clockTitle, "", skip, false, ref, "%v", date)
	case d > 5*time.Minute:
		b.add("network.clock", clockTitle, "", fail, true, ref, "it is off by %s: signatures of DNSSEC, TSIG and certificates will look expired, or not valid yet", clock.Round(time.Second))
	default:
		b.add("network.clock", clockTitle, "", pass, true, ref, "off by less than %s", max(d.Round(time.Second), time.Second))
	}
	return b.end()
}

func dialTLS(ctx context.Context, addr string) error {
	host, _, _ := net.SplitHostPort(addr)
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second, Control: client.Control}, Config: &tls.Config{ServerName: host}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return errors.New(client.DescribeErr(err))
	}
	return c.Close()
}

// skew is how far the clock is from the Date of a web server.
func skew(ctx context.Context, url string, now func() time.Time) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	c := http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// The dates of the certificate must not count: a wrong clock is what is looked for.
		Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 4 * time.Second, Control: client.Control}).DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	res, err := c.Do(req)
	if err != nil {
		return 0, fmt.Errorf("the time could not be compared: %s", strings.TrimPrefix(err.Error(), "Head "))
	}
	res.Body.Close()
	t, err := http.ParseTime(res.Header.Get("Date"))
	if err != nil {
		return 0, errors.New("the page that was asked for the time does not give it")
	}
	return now().Sub(t), nil
}
