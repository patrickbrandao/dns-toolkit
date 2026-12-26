package mockdns

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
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
//	sibling.test   its nameserver is in sibling2.test and vice versa, and only the
//	               glue of the parent makes them work
//	alias.test     a nameserver name that is a CNAME
//	forged.test    signed, but www was changed after signing
//	badnsec.test   signed, but the NSEC records of its negative answers, although
//	               well signed, are about other names
//
// The root and test are signed too, so LabAnchor validates the whole tree.
// good.test also has a wildcard and an alias to an unsigned zone.
//
// Every zone but dead ones has www A 192.0.2.80.
func Lab() map[string]*Authority { return lab(false) }

// LabRollover is Lab on a day like 11 January 2027 for the root of the Internet: a new
// KSK signs the keys, and the old one, which Lab uses alone, is revoked (RFC 5011) and
// signs too, as a revocation needs. A ZSK signs the rest.
func LabRollover() map[string]*Authority { return lab(true) }

func lab(rollover bool) map[string]*Authority {
	const ns1, ns2, ns3, absent = "127.0.1.1", "127.0.2.1", "127.0.3.1", "127.0.9.1"
	now := time.Now()
	valid := func(seed string) *dnssec.Signer {
		return dnssec.NewSigner(seed, now.Add(-10*24*time.Hour), now.Add(30*24*time.Hour))
	}
	key, rogue := valid("child"), valid("rogue")
	expiredKey := dnssec.NewSigner("child", now.Add(-10*24*time.Hour), now.Add(-24*time.Hour))

	tld := `
		@ SOA ns.test hostmaster.test 1 7200 3600 1209600 3600
		@ NS ns.test
		ns.test A 127.0.0.2
		outside.test NS ns1.plain.test
		outside.test NS ns2.plain.test
		loop.test NS ns.loop2.test
		loop2.test NS ns.loop.test
		sibling.test NS ns.sibling2.test
		sibling2.test NS ns.sibling.test
		ns.sibling.test A ` + ns1 + `
		ns.sibling2.test A ` + ns1 + `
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
		"mismatch.test": {ns1, ns2}, "forged.test": {ns1, ns2}, "badnsec.test": {ns1, ns2},
	} {
		tld += fmt.Sprintf("%[1]s NS ns1.%[1]s\n%[1]s NS ns2.%[1]s\nns1.%[1]s A %[2]s\nns2.%[1]s A %[3]s\n", zone, addrs[0], addrs[1])
	}
	for zone, k := range map[string]*dnssec.Signer{"good.test": key, "expired.test": key, "forged.test": key, "badnsec.test": key, "badds.test": rogue} {
		tld += zone + " DS " + dsText(zone, k.Key) + "\n"
	}

	plain := func(name string, serial int, addr2 string) Zone {
		return Zone{Name: name, Records: fmt.Sprintf(`
			@ SOA ns1.%[1]s hostmaster.%[1]s %[2]d 7200 3600 1209600 3600
			@ NS ns1.%[1]s
			@ NS ns2.%[1]s
			ns1.%[1]s A %[3]s
			ns2.%[1]s A %[4]s
			www.%[1]s A 192.0.2.80
			`, name, serial, ns1, addr2)}
	}
	signed := func(name string, signer *dnssec.Signer) Zone {
		z := plain(name, 2026010101, ns2)
		z.Signer = signer
		return z
	}
	outside := Zone{Name: "outside.test", Records: `
		@ SOA ns1.plain.test hostmaster.plain.test 1 7200 3600 1209600 3600
		@ NS ns1.plain.test
		@ NS ns2.plain.test
		www.outside.test A 192.0.2.80`}
	sibling := func(name, other string) Zone {
		return Zone{Name: name, Records: fmt.Sprintf(`
		@ SOA ns.%[2]s hostmaster.%[2]s 1 7200 3600 1209600 3600
		@ NS ns.%[2]s
		ns.%[1]s A %[3]s
		www.%[1]s A 192.0.2.80`, name, other, ns1)}
	}
	alias := Zone{Name: "alias.test", Records: `
		@ SOA ns1.alias.test hostmaster.alias.test 1 7200 3600 1209600 3600
		@ NS ns1.alias.test
		@ NS www.plain.test
		ns1.alias.test A ` + ns1}
	single := Zone{Name: "single.test", Records: `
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

	good, badds := signed("good.test", key), signed("badds.test", key)
	good.Records += "*.wild.good.test TXT from the wildcard\nalias.good.test CNAME www.plain.test\n"
	expired, forged := signed("expired.test", expiredKey), signed("forged.test", key)
	badnsec := signed("badnsec.test", key)
	badnsec.WrongProof = true
	root := Zone{Name: ".", Signer: valid("root")}
	if rollover {
		root.KeySigners = []*dnssec.Signer{valid(newRoot), valid("root").WithFlags(dnssec.FlagZone | dnssec.FlagSEP | dnssec.FlagRevoke)}
		root.Signer = valid("root-zsk").WithFlags(dnssec.FlagZone)
	}
	root.Records = "@ SOA a.root hostmaster.root 1 7200 3600 1209600 3600\n@ NS a.root\na.root A " + LabRoot +
		"\ntest NS ns.test\nns.test A 127.0.0.2\ntest DS " + dsText("test", valid("test").Key)
	servers := map[string][]Zone{
		LabRoot:     {root},
		"127.0.0.2": {{Name: "test", Records: tld, Signer: valid("test")}},
		ns1: {good, plainWWW, plain("lame.test", 1, ns2), plain("dead.test", 1, absent), plain("stale.test", 2026010101, ns2),
			badds, expired, forged, badnsec, plain("open.test", 1, ns3), mismatch, single, outside, alias,
			sibling("sibling.test", "sibling2.test"), sibling("sibling2.test", "sibling.test")},
		ns2: {good, plainWWW, stale, badds, expired, forged, badnsec, mismatch, outside, alias},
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
	for _, addr := range []string{ns1, ns2} {
		www := out[addr].zones["forged.test"]["www.forged.test"]
		for i := range www {
			if www[i].Type == dnsmsg.TypeA {
				www[i].Data = []byte{192, 0, 2, 66}
			}
		}
	}
	return out
}

// newRoot is the seed of the key that LabRollover changes to.
const newRoot = "root-new"

// LabNewAnchor is the DS record of the new key of LabRollover. LabAnchor is the old one.
func LabNewAnchor() string {
	return ". DS " + dsText(".", dnssec.NewSigner(newRoot, time.Time{}, time.Time{}).Key)
}

// LabAnchor is the DS record of the lab's root key, which is always the same.
func LabAnchor() string {
	return ". DS " + dsText(".", dnssec.NewSigner("root", time.Time{}, time.Time{}).Key)
}

func dsText(zone string, k dnssec.Key) string {
	digest, _ := dnsmsg.DSDigest(zone, k.Raw, 2)
	return fmt.Sprintf("%d %d 2 %X", k.Tag, k.Algorithm, digest)
}

// LabExchange answers queries from the lab in memory, for tests on systems
// without the addresses StartLab needs. Other addresses give an error.
func LabExchange() func(netip.Addr, string, client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	return Exchange(Lab())
}

// Exchange is LabExchange for other servers.
func Exchange(lab map[string]*Authority) func(netip.Addr, string, client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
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

// StartLab serves Lab or LabRollover over UDP and TCP on port, one listener per address.
func StartLab(lab map[string]*Authority, port int) ([]*Server, error) {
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
