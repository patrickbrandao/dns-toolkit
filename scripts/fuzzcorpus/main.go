// Fuzzcorpus writes the packets that FuzzUnpack starts from: the answers of our
// own mock server and of its lab, in internal/dnsmsg/testdata/fuzz/FuzzUnpack.
//
//	go run ./scripts/fuzzcorpus
//
// The files are part of the repository, and "go test" reads them all. Run this
// again only when the mock learns to send something new: the signatures of the
// lab depend on the date, so every run changes some of the files.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

const dir = "internal/dnsmsg/testdata/fuzz/FuzzUnpack"

func main() {
	log.SetFlags(0)
	if _, err := os.Stat("go.mod"); err != nil {
		log.Fatal("run this in the root of the repository")
	}
	packets := map[string][]byte{}
	fromMock(packets)
	fromLab(packets)

	old, err := filepath.Glob(filepath.Join(dir, "mock-*"))
	check(err)
	for _, f := range old {
		check(os.Remove(f))
	}
	check(os.MkdirAll(dir, 0o755))
	names := make([]string, 0, len(packets))
	for name := range packets {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	for _, name := range names {
		if p := packets[name]; !seen[string(p)] {
			seen[string(p)] = true
			check(os.WriteFile(filepath.Join(dir, "mock-"+name), []byte(fmt.Sprintf("go test fuzz v1\n[]byte(%q)\n", p)), 0o644))
		}
	}
	fmt.Printf("%d packets in %s\n", len(seen), dir)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func query(name, typ string) []byte {
	t, ok := dnsmsg.TypeByName(typ)
	if !ok {
		log.Fatal("unknown type ", typ)
	}
	raw, _, err := client.BuildQuery(client.QuerySpec{Name: name, Type: t, RD: true, EDNS: true, DO: true, UDPSize: 4096})
	check(err)
	raw[0], raw[1] = 0, 7
	return raw
}

// fromMock asks the ordinary mock over UDP, so that the packets are those that
// it sends, with and without faults.
func fromMock(packets map[string][]byte) {
	for _, fault := range []string{"", "oversize", "badvers", "echo-flags", "always-opt", "open-resolver", "truncate"} {
		faults, err := mockdns.ParseFaults(fault)
		check(err)
		srv, err := mockdns.Start(mockdns.Options{UDP: true, Faults: faults})
		check(err)
		conn, err := net.Dial("udp", srv.UDPAddr)
		check(err)
		questions := [][2]string{{"example.test", "TXT"}}
		if fault == "" {
			for _, typ := range []string{"A", "AAAA", "NS", "SOA", "MX", "TXT", "CAA", "HTTPS", "SVCB", "DS", "DNSKEY", "ANY", "TYPE65280"} {
				questions = append(questions, [2]string{"example.test", typ})
			}
			questions = append(questions, [][2]string{{"alias.example.test", "A"}, {"_sip._tcp.example.test", "SRV"}, {"sip.example.test", "NAPTR"},
				{"_443._tcp.www.example.test", "TLSA"}, {"signed.example.test", "DNSKEY"}, {"signed.example.test", "A"}, {"big.example.test", "TXT"},
				{"nxdomain.example.test", "A"}, {"outside.invalid", "A"}}...)
		}
		for _, q := range questions {
			_, err := conn.Write(query(q[0], q[1]))
			check(err)
			check(conn.SetReadDeadline(time.Now().Add(2 * time.Second)))
			buf := make([]byte, 65535)
			n, err := conn.Read(buf)
			check(err)
			packets[label(fault, q)] = append([]byte(nil), buf[:n]...)
		}
		conn.Close()
		srv.Stop()
	}
}

// fromLab has referrals, signatures and NSEC, which the ordinary mock has not.
func fromLab(packets map[string][]byte) {
	lab := mockdns.Lab()
	for _, q := range []struct{ server, name, typ string }{
		{mockdns.LabRoot, ".", "DNSKEY"}, {mockdns.LabRoot, "www.good.test", "A"}, {"127.0.0.2", "www.good.test", "A"},
		{"127.0.0.2", "www.plain.test", "A"}, {"127.0.0.2", "www.outside.test", "A"}, {"127.0.0.2", "good.test", "DS"},
		{"127.0.0.2", "none.test", "A"}, {"127.0.1.1", "good.test", "DNSKEY"}, {"127.0.1.1", "www.good.test", "A"},
		{"127.0.1.1", "x.wild.good.test", "TXT"}, {"127.0.1.1", "alias.good.test", "A"}, {"127.0.1.1", "good.test", "NSEC"},
		{"127.0.1.1", "www.good.test", "MX"}, {"127.0.1.1", "a.b.none.good.test", "A"}, {"127.0.1.1", "none.badnsec.test", "A"},
	} {
		req, err := dnsmsg.Unpack(query(q.name, q.typ))
		check(err)
		raw, err := lab[q.server].Handle(req).Pack()
		check(err)
		packets[label("lab"+strings.TrimPrefix(q.server, "127.0"), [2]string{q.name, q.typ})] = raw
	}
}

func label(kind string, q [2]string) string {
	name := strings.Trim(kind+"-"+strings.TrimSuffix(q[0], ".")+"-"+q[1], "-")
	return strings.ToLower(strings.NewReplacer(".", "_", "--", "-").Replace(name))
}
