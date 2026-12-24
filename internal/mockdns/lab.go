package mockdns

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
)

// LabRoot is the address of the lab's root server.
const LabRoot = "127.0.0.1"

// Lab returns a small DNS tree with correct and broken delegations, as one
// Authority per server address:
//
//	good.test      correct, signed, with a DS record
//	plain.test     correct, not signed
//	lame.test      one of the servers does not serve the zone
//	dead.test      one of the servers does not exist
//	stale.test     the servers disagree on the serial and on www
//	mismatch.test  the parent and the zone list different servers
//	single.test    a single nameserver
//	noglue.test    the parent does not send the nameserver's address
//	badds.test     the DS record matches no key
//	expired.test   signed, with expired signatures
//	open.test      served by a server that claims to offer recursion
//	outside.test   nameservers named in another zone, without glue
//	loop.test      nameserver names that depend on loop2.test and vice versa
//	alias.test     a nameserver name that is a CNAME
//
// Every zone but dead ones has www A 192.0.2.80.
func Lab() map[string]*Authority {
	const ns1, ns2, ns3, absent = "127.0.1.1", "127.0.2.1", "127.0.3.1", "127.0.9.1"
	now := time.Now()
	key, rogue := labKey(1), labKey(2)

	tld := `
		@ SOA ns.test hostmaster.test 1 7200 3600 1209600 3600
		@ NS ns.test
		ns.test A 127.0.0.2
		outside.test NS ns1.plain.test
		outside.test NS ns2.plain.test
		loop.test NS ns.loop2.test
		loop2.test NS ns.loop.test
		noglue.test NS ns1.noglue.test
		noglue.test NS ns2.noglue.test
		single.test NS ns1.single.test
		ns1.single.test A ` + ns1 + `
		alias.test NS ns1.alias.test
		alias.test NS www.plain.test
		ns1.alias.test A ` + ns1 + "\n"
	for zone, addrs := range map[string][2]string{
		"good.test": {ns1, ns2}, "plain.test": {ns1, ns2}, "lame.test": {ns1, ns2}, "dead.test": {ns1, absent},
		"stale.test": {ns1, ns2}, "badds.test": {ns1, ns2}, "expired.test": {ns1, ns2}, "open.test": {ns1, ns3},
		"mismatch.test": {ns1, ns2},
	} {
		tld += fmt.Sprintf("%[1]s NS ns1.%[1]s\n%[1]s NS ns2.%[1]s\nns1.%[1]s A %[2]s\nns2.%[1]s A %[3]s\n", zone, addrs[0], addrs[1])
	}
	for zone, k := range map[string][]byte{"good.test": key, "expired.test": key, "badds.test": rogue} {
		digest, _ := dnsmsg.DSDigest(zone, k, 2)
		tld += fmt.Sprintf("%s DS %d %d 2 %s\n", zone, dnsmsg.KeyTag(k), k[3], hex.EncodeToString(digest))
	}

	plain := func(name string, serial int, addr2 string) Zone {
		return Zone{name, fmt.Sprintf(`
			@ SOA ns1.%[1]s hostmaster.%[1]s %[2]d 7200 3600 1209600 3600
			@ NS ns1.%[1]s
			@ NS ns2.%[1]s
			ns1.%[1]s A %[3]s
			ns2.%[1]s A %[4]s
			www.%[1]s A 192.0.2.80
			`, name, serial, ns1, addr2)}
	}
	signed := func(name string, expires time.Time) Zone {
		z := plain(name, 2026010101, ns2)
		z.Records += "@ DNSKEY 257 3 8 " + base64.StdEncoding.EncodeToString(key[4:]) + "\n"
		for _, t := range []uint16{dnsmsg.TypeSOA, dnsmsg.TypeDNSKEY} {
			z.Records += `@ RRSIG \# ` + labSignature(name, t, now.Add(-10*24*time.Hour), expires) + "\n"
		}
		return z
	}
	outside := Zone{"outside.test", `
		@ SOA ns1.plain.test hostmaster.plain.test 1 7200 3600 1209600 3600
		@ NS ns1.plain.test
		@ NS ns2.plain.test
		www.outside.test A 192.0.2.80`}
	alias := Zone{"alias.test", `
		@ SOA ns1.alias.test hostmaster.alias.test 1 7200 3600 1209600 3600
		@ NS ns1.alias.test
		@ NS www.plain.test
		ns1.alias.test A ` + ns1}
	single := Zone{"single.test", `
		@ SOA ns1.single.test hostmaster.single.test 1 7200 7200 3600 604800
		@ NS ns1.single.test
		ns1.single.test A ` + ns1 + `
		www.single.test A 192.0.2.80`}
	stale := plain("stale.test", 2026010102, ns2)
	stale.Records = strings.Replace(stale.Records, "192.0.2.80", "192.0.2.81", 1)
	mismatch := plain("mismatch.test", 1, ns2)
	mismatch.Records += "@ NS ns3.mismatch.test\nns3.mismatch.test A " + ns3
	// www.plain.test is a nameserver of alias.test through this alias.
	plainWWW := plain("plain.test", 1, ns2)
	plainWWW.Records = strings.Replace(plainWWW.Records, "www.plain.test A 192.0.2.80",
		"www.plain.test CNAME web.plain.test\nweb.plain.test A "+ns2, 1)

	good, badds := signed("good.test", now.Add(30*24*time.Hour)), signed("badds.test", now.Add(30*24*time.Hour))
	expired := signed("expired.test", now.Add(-24*time.Hour))
	servers := map[string][]Zone{
		LabRoot:     {{".", "@ SOA a.root hostmaster.root 1 7200 3600 1209600 3600\n@ NS a.root\na.root A " + LabRoot + "\ntest NS ns.test\nns.test A 127.0.0.2"}},
		"127.0.0.2": {{"test", tld}},
		ns1: {good, plainWWW, plain("lame.test", 1, ns2), plain("dead.test", 1, absent), plain("stale.test", 2026010101, ns2),
			badds, expired, plain("open.test", 1, ns3), mismatch, single, outside, alias},
		ns2: {good, plainWWW, stale, badds, expired, mismatch, outside, alias},
		ns3: {plain("open.test", 1, ns3), mismatch},
	}
	out := map[string]*Authority{}
	for addr, zones := range servers {
		a, err := NewAuthority(zones...)
		if err != nil {
			panic("mockdns: lab data: " + err.Error())
		}
		out[addr] = a
	}
	out[ns3].RA = true
	return out
}

// LabExchange answers queries from the lab in memory, for tests on systems
// without the addresses StartLab needs. Other addresses give an error.
func LabExchange() func(netip.Addr, string, client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	lab := Lab()
	return func(addr netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		a, ok := lab[addr.String()]
		if !ok {
			return nil, 0, fmt.Errorf("no server at %s", addr)
		}
		return a.Exchange(spec)
	}
}

// Exchange answers spec in memory, through the wire format.
func (a *Authority) Exchange(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	raw, _, err := client.BuildQuery(spec)
	if err != nil {
		return nil, 0, err
	}
	req, err := dnsmsg.Unpack(raw)
	if err != nil {
		return nil, 0, err
	}
	out, err := a.Handle(req).Pack()
	if err != nil {
		return nil, 0, err
	}
	m, err := dnsmsg.Unpack(out)
	return m, time.Millisecond, err
}

// StartLab serves the lab over UDP and TCP on port, one listener per address.
func StartLab(port int) ([]*Server, error) {
	lab := Lab()
	addrs := make([]string, 0, len(lab))
	for addr := range lab {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	var out []*Server
	for _, addr := range addrs {
		s, err := Start(Options{Host: addr, UDP: true, TCP: true, UDPPort: port, TCPPort: port, Handler: lab[addr].Handle})
		if err != nil {
			for _, s := range out {
				s.Stop()
			}
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// labKey is DNSKEY RDATA with filler instead of a real public key.
func labKey(fill byte) []byte {
	key := []byte{1, 1, 3, 8}
	for i := 0; i < 64; i++ {
		key = append(key, fill)
	}
	return key
}

// labSignature is RRSIG RDATA with real dates and a filler signature.
func labSignature(zone string, covered uint16, from, to time.Time) string {
	b := binary.BigEndian.AppendUint16(nil, covered)
	b = append(b, 8, byte(strings.Count(zone, ".")+1))
	b = binary.BigEndian.AppendUint32(b, 300)
	b = binary.BigEndian.AppendUint32(b, uint32(to.Unix()))
	b = binary.BigEndian.AppendUint32(b, uint32(from.Unix()))
	b = binary.BigEndian.AppendUint16(b, dnsmsg.KeyTag(labKey(1)))
	b = append(b, nameData(zone)...)
	return hex.EncodeToString(append(b, make([]byte, 64)...))
}
