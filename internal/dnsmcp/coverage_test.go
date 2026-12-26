package dnsmcp

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"dnstoolkit/internal/programs"
)

// everywhere are the flags that no tool offers, in any program, and why.
var everywhere = map[string]string{
	"format": "the tools always read JSON", "json": "the same", "jsonl": "the same", "color": "the same", "no-color": "the same", "short": "the same",
	"version": "server_status has it",
	"4":       "dns.ipv4_only, of the operator", "6": "the same", "source": "the network of the server is of the operator", "ca": "files of the operator", "pin": "the same",
	"tls-server-name": "the server is given by its name", "tsig": "the secret would be seen by the agent, which only knows names of keys",
}

// leftOut are the flags of a program that dns-mcp does not offer, and why.
var leftOut = map[string]map[string]string{
	"dns-amp-scan":   {"all": "detail=full", "file": "targets", "mdns-port": "for tests", "name": "what is right by default", "parallel": "rate", "port": "what is right by default", "retries": "what is right by default"},
	"dns-bench":      {"external": "programs of others", "file": "names", "in-flight": "qps", "insecure": "load goes to servers of the user", "noedns": "dns_query has it", "timeout": "what is right by default", "tsig-file": "goes with update-zone", "update-zone": "it writes to a zone"},
	"dns-capture":    {"list": "tables are what an agent can read"},
	"dns-compare":    {"all": "detail=full", "file": "names", "insecure": "comparing needs servers that are who they say", "parallel": "the default is polite", "replay-ports": "captured_server", "ttl-tolerance": "check_ttl"},
	"dns-compliance": {"samples": "the default is enough"},
	"dns-delegation": {"external": "programs of others", "external-timeout": "the same"},
	"dns-keys": {"digests": "dns_calc", "dir": "files of keys are of the operator", "file": "dns_calc", "insecure": "keys need a server that is who it says",
		"nsec3hash": "dns_calc", "offline": "goes with dir", "period": "goes with dir"},
	"dns-mdns": {"i": "every interface", "strict": "finding nothing is not a problem", "to": "for tests"},
	"dns-mock": {"cert-out": "tools have insecure", "key-out": "the same", "doh-port": "the first event has the ports", "tcp-port": "the same", "tls-port": "the same", "port": "the same",
		"no-doh": "it does no harm", "no-dot": "the same", "no-tcp": "the same", "no-udp": "the same"},
	"dns-monitor": {"config": "a call by server", "quiet": "the events are the result", "syslog": "the job has the events", "webhook": "the same", "doh-url": "transport",
		"insecure": "watching needs a server that is who it says"},
	"dns-propagation": {"atlas-id": "history has the results", "atlas-private": "the account is of the operator", "atlas-wait": "the default is enough", "insecure": "public resolvers have certificates",
		"interval": "wait_minutes", "list": "the result has them", "resolvers-file": "resolvers"},
	"dns-query": {"aa": "of little use, and dns_compliance tests the header", "ad": "dnssec", "z": "dns_compliance", "edns": "dns_compliance", "opt": "dns_compliance", "opcode": "it would write to others: NOTIFY", "expire": "of little use",
		"keepalive": "of little use", "padding": "of little use", "hex": "the answer comes decoded", "doh-get": "dns_compliance", "expect-rcode": "the result has the RCODE", "file": "a name by call",
		"parallel": "the same", "pipeline": "the same", "strict": "problem tells failures", "tries": "the default is right"},
	"dns-resolver-burn": {"all-types": "profile", "canary-name": "the first name", "case-rand": "profile", "cd": "profile", "cookie": "profile", "count": "duration_s", "dnssec": "profile", "edns-size": "profile", "file": "names",
		"forever": "there must be an end", "in-flight": "qps", "insecure": "load goes to servers of the user", "interval": "the result has the totals", "max-loss": "stop_on_loss", "no-recv": "without answers there is no result",
		"noedns": "profile", "norecurse": "the target is a resolver", "payload-pad": "profile", "prefix": "profile", "prefix-file": "profile", "random-depth": "profile", "random-mode": "profile",
		"random-sub": "profile", "seed": "of little use", "shard": "one computer", "socket-buf": "the default is right", "sockets": "the default is right", "start-qps": "wave", "stop-on-servfail": "the result has the RCODEs",
		"timeout": "the default is right", "tsig-file": "resolvers do not ask for it", "types": "profile", "wave-period": "the default is right", "workers": "the default is right", "www": "names", "zipf": "profile"},
	"dns-update":    {"file": "add and delete", "insecure": "changes need a server that is who it says", "ttl": "each record has its own", "test": "dns_update_check does it: it is the default"},
	"dns-validate":  {"insecure": "validating needs a server that is who it says"},
	"dns-zonecheck": {"insecure": "a zone comes from a server that is who it says", "print": "dns_record_check shows a record so"},
}

// A flag of a program is in a tool, or somebody decided that it should not be. So nothing
// new stays out of dns-mcp by forgetting.
func TestEveryFlagIsOfferedOrLeftOut(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	source := ""
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			source += string(raw)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	flagLine := regexp.MustCompile(`(?m)^  -([0-9A-Za-z-]+)`)
	for _, name := range programs.Names() {
		help, _ := exec.Command(self, "run", name, "-h").CombinedOutput()
		flags := []string{}
		for _, m := range flagLine.FindAllStringSubmatch(string(help), -1) {
			flags = append(flags, m[1])
		}
		if len(flags) < 5 {
			t.Errorf("%s: only %d flags in its help", name, len(flags))
		}
		if !strings.Contains(source, `"`+name+`"`) {
			t.Errorf("no tool uses %s", name)
		}
		for _, f := range flags {
			_, out := leftOut[name][f]
			_, never := everywhere[f]
			// c.opt(&flags, "argument", "flag"), "-flag", "-flag=" or a map to the flag.
			offered := strings.Contains(source, `"-`+f+`"`) || strings.Contains(source, `"-`+f+`=`) || strings.Contains(source, `"`+f+`"`)
			if !out && !never && !offered {
				t.Errorf("%s -%s: offer it in a tool, or say in leftOut why not", name, f)
			}
		}
		for f := range leftOut[name] {
			if !slices.Contains(flags, f) {
				t.Errorf("%s has no flag -%s", name, f)
			}
		}
	}
}
