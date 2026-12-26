package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The reference servers are BIND 9 containers in a network of their own:
//
//	parent  the root and test zones
//	a, b    authoritative for the zones below test; only "a" has every zone
//	r       a validating resolver that starts at parent
const (
	network   = "dnstk-homologation"
	label     = "dnstk-homologation"
	bindImage = "internetsystemsconsortium/bind9:9.20"
	net4      = "172.31.253."
	net6      = "fd00:53:53::"
)

// published is where a (0), b (1) and r (2) listen on this computer.
func published(i int) endpoint { return endpoint{"127.0.0.1", 15310 + i, 18530 + i, 14430 + i} }

const soa = "$TTL 300\n@ SOA ns1 hostmaster 2026010101 7200 3600 1209600 300\n"

var nameservers = "@ NS ns1\n@ NS ns2\nns1 A " + net4 + "11\nns1 AAAA " + net6 + "11\nns2 A " + net4 + "12\nns2 AAAA " + net6 + "12\n"

func bindFiles() map[string]string {
	delegation := func(z string) string {
		return strings.NewReplacer("@", z, "ns1", "ns1."+z, "ns2", "ns2."+z).Replace(nameservers)
	}
	options := `options { directory "/work"; pid-file none; listen-on { any; }; listen-on-v6 { any; };
	listen-on port 853 tls ephemeral { any; }; listen-on port 443 tls ephemeral http default { any; };
	allow-query { any; }; `
	zone := func(name, extra string) string {
		return fmt.Sprintf("zone %q { type primary; file %q; %s };\n", name, strings.TrimSuffix(name, ".")+".zone", extra)
	}
	drift := soa + nameservers + "www A 192.0.2.80\nmail A 192.0.2.25\nmoved NS old.example.net.\nkept NS same.example.net.\n"
	return map[string]string{
		"parent/named.conf": options + "recursion no; };\n" + `zone "." { type primary; file "root.zone"; };` + "\n" + zone("test", ""),
		"parent/root.zone": "$TTL 300\n. SOA a.root. h.root. 1 7200 3600 1209600 300\n. NS a.root.\na.root. A " + net4 + "10\na.root. AAAA " + net6 + "10\n" +
			"test. NS ns.test.\nns.test. A " + net4 + "10\nns.test. AAAA " + net6 + "10\n",
		"parent/test.zone": "$TTL 300\n@ SOA ns h 1 7200 3600 1209600 300\n@ NS ns\nns A " + net4 + "10\nns AAAA " + net6 + "10\n" +
			delegation("homolog") + delegation("drift") + delegation("bogus") +
			"open NS ns1.homolog\nchange NS ns2.homolog\n$INCLUDE dsset-homolog.test.\n",
		"a/named.conf": options + `recursion no; dnstap { auth; }; dnstap-output file "/work/dnstap.out"; };` + "\n" + `zone "nsec3.test" { type primary; file "nsec3.test.zone.signed"; };` + "\n" + `zone "homolog.test" { type primary; file "homolog.test.zone.signed"; };` + "\n" +
			zone("drift.test", "") + zone("bogus.test", "") + zone("open.test", "allow-transfer { any; };"),
		"b/named.conf": options + "recursion no; };\n" + `zone "homolog.test" { type primary; file "homolog.test.zone.signed"; };` + "\n" +
			zone("drift.test", "") + zone("bogus.test", "") + zone("change.test", "allow-update { 127.0.0.1; };") +
			keyFile + zone("keyed.test", fmt.Sprintf("allow-update { key %q; }; allow-transfer { key %q; };", keyName, keyName)) +
			zone("policy.test", fmt.Sprintf("update-policy { grant %s name only.policy.test. TXT; };", keyName)) +
			`zone "still.test" { type primary; file "still.test.zone"; allow-transfer { key "` + keyName + `"; }; };` + "\n",
		"a/nsec3.test.zone":  soa + nameservers + "www A 192.0.2.80\n*.wild A 192.0.2.7\na.b.c TXT deep\n",
		"b/still.test.zone":  soa + nameservers + "www A 192.0.2.80\nwww TXT \"a b\" c\n@ MX 10 mail.example.\n",
		"b/policy.test.zone": soa + nameservers,
		"b/keyed.test.zone":  soa + nameservers + "www A 192.0.2.80\nwww TXT \"a b\" c\n@ MX 10 mail.example.\n",
		"a/homolog.test.zone": soa + nameservers + `www A 192.0.2.80
www AAAA 2001:db8::80
alias CNAME www
all A 192.0.2.1
all A 192.0.2.2
all AAAA 2001:db8::1
all MX 10 mail
all TXT "v=spf1 -all" "second string"
all SRV 10 20 5060 sip
all CAA 0 issue "ca.example.net"
all NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:info@example.net!" .
all TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
all SVCB 1 svc alpn="h2" port=8443
all HTTPS 1 . alpn="h2,h3" ipv4hint=192.0.2.1
loop A 127.0.0.1
*._tcp.loop TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
*._tcp.ns1 TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
big TXT "` + strings.Repeat("x", 250) + `" "` + strings.Repeat("y", 250) + `" "` + strings.Repeat("z", 250) + `" "` +
			strings.Repeat("w", 250) + `" "` + strings.Repeat("v", 250) + `" "` + strings.Repeat("u", 250) + `"
`,
		"a/drift.test.zone": drift,
		"b/drift.test.zone": strings.NewReplacer("2026010101", "2026010102", "192.0.2.80", "192.0.2.81", "old.example", "new.example").Replace(drift),
		"a/bogus.test.zone": soa + nameservers + "www A 192.0.2.80\n",
		"b/bogus.test.zone": soa + nameservers + "www A 192.0.2.80\n",
		"a/open.test.zone": soa + "@ NS ns1.homolog.test.\nwww A 192.0.2.80\nns1 A 192.0.2.53\n" +
			"caa CAA 0 issue \"ca.example.net; accounturi=https://ca.example.net/1; validationmethods=dns-01\"\ncaa CAA 0 issuewild \";\"\n" +
			"badcaa CAA 0 issue \"ca.example.net; validationmethods=dns-01;\"\n" +
			"bad TXT \"v=spf1 +all\"\nbad TXT \"other\"\nbad MX 0 .\nbad MX 10 www\nbad A 127.0.0.1\n_dmarc.bad TXT \"v=DMARC1; p=foo\"\n",
		"b/change.test.zone":  "$TTL 2\n@ SOA ns2.homolog.test. h 1 7200 3600 1209600 2\n@ NS ns2.homolog.test.\nmac A 192.0.2.1\ndocker A 192.0.2.1\nmacsave A 192.0.2.1\ndockersave A 192.0.2.1\n",
		"r/root.hints":        ". 3600 NS a.root.\na.root. 3600 A " + net4 + "10\na.root. 3600 AAAA " + net6 + "10\n",
		"r/named.conf.before": options + "recursion yes; allow-recursion { any; }; dnssec-validation yes; };\n" + `zone "." { type hint; file "root.hints"; };` + "\n",
	}
}

func docker(ctx context.Context, args ...string) (string, error) {
	return sh(ctx, "", "docker", args...)
}

var workDir string

// claimNetwork creates the network, which only one run at a time can have. The
// addresses are the same in every run, so Docker refuses a second one even when
// both start together.
func claimNetwork(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		return err
	}
	out, err := docker(ctx, "network", "ls", "-q", "--filter", "name="+network)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "" {
		return fmt.Errorf("network %[1]s already exists: another run is active. If none is, a run was killed; clean up with:\n"+
			"  docker rm -f $(docker ps -aq --filter label=%[2]s); docker network rm %[1]s", network, label)
	}
	_, err = docker(ctx, "network", "create", "--label", label, "--ipv6", "--subnet", net4+"0/24", "--subnet", net6+"/64", network)
	return err
}

func startServers(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if _, err := docker(ctx, "image", "inspect", bindImage); err != nil {
		return fmt.Errorf("this needs the image; run: docker pull %s", bindImage)
	}
	var err error
	if workDir, err = os.MkdirTemp("", "homologation-bind-"); err != nil {
		return err
	}
	for name, content := range bindFiles() {
		p := filepath.Join(workDir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o777); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(content), 0o666); err != nil {
			return err
		}
	}
	// Sign homolog.test, publish its DS in the parent and trust it in the resolver.
	if _, err := docker(ctx, "run", "--rm", "--label", label, "-v", workDir+":/work", "-w", "/work/a", "--entrypoint", "sh", bindImage, "-ec", `
dnssec-keygen -q -a ECDSAP256SHA256 -f KSK homolog.test
dnssec-keygen -q -a ECDSAP256SHA256 homolog.test
dnssec-signzone -q -S -o homolog.test homolog.test.zone
dnssec-keygen -q -a ED25519 -f KSK nsec3.test
dnssec-keygen -q -a ED25519 nsec3.test
dnssec-signzone -q -S -3 AABB -H 1 -o nsec3.test nsec3.test.zone
cp homolog.test.zone.signed ../b/; cp dsset-homolog.test. ../parent/
chmod -R a+rwX /work`); err != nil {
		return err
	}
	ds, err := os.ReadFile(filepath.Join(workDir, "a", "dsset-homolog.test."))
	if err != nil {
		return err
	}
	m := regexp.MustCompile(`DS\s+(\d+) (\d+) 2 ([0-9A-F ]+)`).FindSubmatch(ds)
	if m == nil {
		return fmt.Errorf("unexpected DS file %q", ds)
	}
	anchors := fmt.Sprintf("trust-anchors { homolog.test. static-ds %s %s 2 %q; bogus.test. static-ds 1 13 2 %q; };\n",
		m[1], m[2], strings.ReplaceAll(string(m[3]), " ", ""), strings.Repeat("00", 32))
	conf := bindFiles()["r/named.conf.before"] + anchors
	if err := os.WriteFile(filepath.Join(workDir, "r", "named.conf"), []byte(conf), 0o666); err != nil {
		return err
	}
	for i, s := range []string{"parent", "a", "b", "r"} {
		args := []string{"run", "-d", "--rm", "--label", label, "--name", network + "-" + s, "--network", network, "--network-alias", s,
			"--ip", fmt.Sprintf("%s%d", net4, 10+i), "--ip6", fmt.Sprintf("%s%d", net6, 10+i), "-v", filepath.Join(workDir, s) + ":/work"}
		if i > 0 {
			e := published(i - 1)
			for _, p := range []string{fmt.Sprintf("%d:53/udp", e.dns), fmt.Sprintf("%d:53/tcp", e.dns), fmt.Sprintf("%d:853/tcp", e.dot), fmt.Sprintf("%d:443/tcp", e.doh)} {
				args = append(args, "-p", "127.0.0.1:"+p)
			}
		}
		if _, err := docker(ctx, append(args, "--entrypoint", "named", bindImage, "-g", "-c", "/work/named.conf")...); err != nil {
			return err
		}
	}
	for {
		out, err := dig(ctx, "@"+net4+"13", "+short", "+time=1", "+tries=1", "www.homolog.test")
		if strings.TrimSpace(out) == "192.0.2.80" {
			return nil
		}
		select {
		case <-ctx.Done():
			logs, _ := docker(context.Background(), "logs", "--tail", "15", network+"-r")
			return fmt.Errorf("the resolver does not answer: %s %v; log: %s", out, err, logs)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// stopServers removes only what carries this program's label.
func stopServers() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if out, err := docker(ctx, "ps", "-aq", "--filter", "label="+label); err == nil && strings.TrimSpace(out) != "" {
		_, _ = docker(ctx, append([]string{"rm", "-f"}, strings.Fields(out)...)...)
	}
	if out, _ := docker(ctx, "network", "ls", "-q", "--filter", "label="+label); strings.TrimSpace(out) != "" {
		_, _ = docker(ctx, "network", "rm", network)
	}
	if workDir != "" {
		os.RemoveAll(workDir)
	}
}

// dig runs BIND's dig in the "a" container.
func dig(ctx context.Context, args ...string) (string, error) {
	out, err := docker(ctx, append([]string{"exec", network + "-a", "dig"}, args...)...)
	// When dig repeats a lost query it says so even with +short.
	return digRetry.ReplaceAllString(out, ""), err
}

var digRetry = regexp.MustCompile(`(?m)^;; communications error to .*: timed out\n`)

// update changes the address of name.change.test, on b.
func update(ctx context.Context, name, addr string) error {
	name += ".change.test."
	_, err := sh(ctx, fmt.Sprintf("server 127.0.0.1\nzone change.test\nupdate delete %[1]s A\nupdate add %[1]s 2 A %[2]s\nsend\n", name, addr),
		"docker", "exec", "-i", network+"-b", "nsupdate")
	return err
}
