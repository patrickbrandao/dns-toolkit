package dnsmcp

import (
	"context"
	"embed"
	"fmt"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/diagnose"
	"dnstoolkit/internal/mcp"
)

//go:embed knowledge
var knowledge embed.FS

func read(path string) string {
	b, err := knowledge.ReadFile("knowledge/" + path)
	if err != nil {
		panic(err) // it is in the binary, or this does not build
	}
	return string(b)
}

const markdown = "text/markdown"

// playbooks, with what each is for.
var playbooks = [][2]string{
	{"servfail", "names that do not resolve: SERVFAIL, NXDOMAIN, timeouts"},
	{"dnssec", "DNSSEC incident: how to restore first, and what broke"},
	{"key-rollover", "change of DNSSEC keys, algorithm or signed provider without an outage"},
	{"migration", "move of a zone to other servers or provider"},
	{"propagation", "changes that do not show up: caches and TTLs"},
	{"intermittent", "failures that come and go, or that only some see"},
	{"resolver", "resolvers that are slow, wrong or unsafe"},
	{"mail", "mail rejected or in spam: SPF, DKIM, DMARC, reverse name, blocklists"},
	{"security", "security audit of a domain"},
}

type reference struct {
	name, about string
	text        func() string
}

// references are tables; those without a file are made from what dns_explain knows.
var references = []reference{
	{"timers", "values that are usually right, for TTLs, SOA, signatures and limits", func() string { return read("reference/timers.md") }},
	{"checks", "every check of the tools that may fail: cause, repair and next tool", func() string {
		b := strings.Builder{}
		b.WriteString("# Checks\n\n| Check | Usual cause | What to do | Next tool |\n|---|---|---|---|\n")
		for _, id := range sortedKeys(advice) {
			t := advice[id]
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", id, t.Cause, t.Fix, t.Next)
		}
		return b.String()
	}},
	{"extended-errors", "codes of the extended errors (EDE) and what they mean", func() string {
		b := strings.Builder{}
		b.WriteString("# Extended errors (RFC 8914)\n\n| Code | Name | Meaning |\n|---|---|---|\n")
		for i := 0; diagnose.EDEName(i) != "unassigned"; i++ {
			fmt.Fprintf(&b, "| %d | %s | %s |\n", i, diagnose.EDEName(i), edeHelp[i])
		}
		return b.String()
	}},
	{"record-types", "record types and what each is for", func() string { return table("Record types", typeHelp) }},
	{"glossary", "RCODEs, flags and terms", func() string { return table("Glossary", terms) }},
}

func table(title string, m map[string]string) string {
	b := strings.Builder{}
	b.WriteString("# " + title + "\n\n")
	for _, k := range sortedKeys(m) {
		b.WriteString("- **" + k + "**: " + m[k] + "\n")
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) instructions() string { return read("instructions.md") }

func skills() []mcp.Skill {
	files := map[string]string{}
	list := strings.Builder{}
	for _, p := range playbooks {
		files["references/"+p[0]+".md"] = read("playbook/" + p[0] + ".md")
		fmt.Fprintf(&list, "- [%s](references/%s.md): %s\n", p[0], p[0], p[1])
	}
	for _, r := range references {
		files["references/"+r.name+".md"] = r.text()
		fmt.Fprintf(&list, "- [%s](references/%s.md): %s\n", r.name, r.name, r.about)
	}
	files["SKILL.md"] = strings.NewReplacer("{{instructions}}", strings.TrimSpace(read("instructions.md")), "{{list}}", list.String()).Replace(read("skill.md"))
	return []mcp.Skill{{Name: "dns-engineer", Files: files,
		Description: "Diagnose and repair DNS, DNSSEC, resolver and mail-record problems with the dns-mcp tools. Use when a domain does not resolve, gives SERVFAIL or NXDOMAIN, " +
			"resolves only sometimes, a DNS change does not show up, mail is rejected, a certificate is refused by CAA, or to audit, migrate or sign a zone."}}
}

// resources gives the playbooks, the tables and the results kept.
type resources struct{ s *Server }

func (resources) List(*mcp.Principal) []mcp.Resource {
	out := []mcp.Resource{}
	for _, p := range playbooks {
		out = append(out, mcp.Resource{URI: "dns://playbook/" + p[0], Name: p[0], Title: "Playbook: " + p[0], Description: p[1], MIME: markdown, Size: len(read("playbook/" + p[0] + ".md"))})
	}
	for _, r := range references {
		out = append(out, mcp.Resource{URI: "dns://reference/" + r.name, Name: r.name, Title: "Reference: " + r.name, Description: r.about, MIME: markdown, Size: len(r.text())})
	}
	return out
}

func (resources) Templates() []mcp.Template {
	return []mcp.Template{{URI: resultURI + "{id}", Name: "result", Title: "Result of a call", Description: "the complete result of an earlier call, by its result_id or job_id", MIME: "application/json"}}
}

func (r resources) Read(ctx context.Context, p *mcp.Principal, uri string) (text, mime string, fresh time.Duration, ok bool) {
	if name, is := strings.CutPrefix(uri, "dns://playbook/"); is {
		for _, x := range playbooks {
			if x[0] == name {
				return read("playbook/" + name + ".md"), markdown, 24 * time.Hour, true
			}
		}
	}
	if name, is := strings.CutPrefix(uri, "dns://reference/"); is {
		for _, x := range references {
			if x.name == name {
				return x.text(), markdown, 24 * time.Hour, true
			}
		}
	}
	id, is := strings.CutPrefix(uri, resultURI)
	if !is || len(id) != 16 {
		return "", "", 0, false
	}
	if j := r.s.find(p, id); j != nil && j.running() {
		return string(encode(r.s.jobInfo(j))), "application/json", 0, true
	}
	e, err := r.s.saved(ctx, p, id)
	if err != nil {
		return "", "", 0, false
	}
	if len(e.Result) == 0 {
		return string(encode(map[string]any{"id": e.ID, "tool": e.Tool, "state": e.State, "summary": e.Summary})), "application/json", 0, true
	}
	return string(e.Result), "application/json", time.Hour, true
}

func (j *job) running() bool {
	select {
	case <-j.done:
		return false
	default:
		return true
	}
}

// prompt is a piece of work that is asked for often, and the playbook that it follows.
func prompt(name, title, desc, book, text string, args ...mcp.Argument) *mcp.Prompt {
	return &mcp.Prompt{Name: name, Title: title, Description: desc, Arguments: args, Text: func(v map[string]string) string {
		pairs := []string{}
		for _, a := range args {
			x := strings.TrimSpace(clip(v[a.Name], 2000))
			if x == "" {
				x = "(not said)"
			}
			pairs = append(pairs, "{"+a.Name+"}", x)
		}
		return strings.NewReplacer(pairs...).Replace(text) +
			"\n\nWork by yourself with the tools until there is a conclusion. End with: conclusion in one sentence, root cause with evidence, repair in order and ready to copy, when it takes effect, and what was not checked." +
			"\n\nFollow this playbook:\n\n" + read("playbook/"+book+".md")
	}}
}

func prompts() []*mcp.Prompt {
	domain := mcp.Argument{Name: "domain", Description: "domain, such as example.com", Required: true}
	symptom := mcp.Argument{Name: "symptom", Description: "what was seen, by whom and since when"}
	return []*mcp.Prompt{
		prompt("diagnose", "Diagnose a domain", "Finds the root cause of a domain that does not work", "servfail",
			"The domain {domain} has a DNS problem. Symptom: {symptom}\n\nStart with dns_health, and go down only where it points.", domain, symptom),
		prompt("dnssec-incident", "DNSSEC incident", "Restores a zone that DNSSEC took down", "dnssec",
			"{domain} may be down because of DNSSEC. Symptom: {symptom}\n\nSay first how to restore the service, and then what broke.", domain, symptom),
		prompt("intermittent", "Failures that come and go", "Finds why a name fails only sometimes or only for some", "intermittent",
			"{domain} fails only sometimes, or only for some. Symptom: {symptom}", domain, symptom),
		prompt("mail-deliverability", "Mail that does not arrive", "Finds why mail of a domain is rejected or goes to spam", "mail",
			"Mail of {domain} is rejected or goes to spam. Address that sends: {ip}. DKIM selectors: {selectors}. Text of the rejection: {rejection}", domain,
			mcp.Argument{Name: "ip", Description: "address of the server that sends"}, mcp.Argument{Name: "selectors", Description: "DKIM selectors in use"}, mcp.Argument{Name: "rejection", Description: "text of the error"}),
		prompt("propagation", "A change that does not show up", "Tells who still has the old answer, and until when", "propagation",
			"The record {type} of {domain} was changed to {value}, and some still see the old one. Resolver of who complains: {resolver}", domain,
			mcp.Argument{Name: "type", Description: "record type", Values: []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT"}}, mcp.Argument{Name: "value", Description: "new value"}, mcp.Argument{Name: "resolver", Description: "their resolver"}),
		prompt("migration", "Plan a migration", "Plans and checks the move of a zone to another provider", "migration",
			"Plan the move of the zone {domain} to {target}. Read its state now with the tools (TTLs, DNSSEC, delegation, records), and write a plan with times taken from these TTLs.", domain, mcp.Argument{Name: "target", Description: "new provider or servers"}),
		prompt("key-rollover", "Plan a key rollover", "Plans a change of DNSSEC keys with the times of the zone", "key-rollover",
			"Plan the change of DNSSEC keys of {domain}. Reason: {reason}. Use the real TTLs, tags and algorithms from dns_keys.", domain, mcp.Argument{Name: "reason", Description: "why the keys change"}),
		prompt("resolver-audit", "Audit a resolver", "Judges a recursive resolver", "resolver",
			"Audit the resolver {server}. Complaint: {symptom}", mcp.Argument{Name: "server", Description: "address of the resolver", Required: true}, symptom),
		prompt("security-audit", "Security audit", "Looks for what lets others control a domain, its mail or its names", "security",
			"Audit the security of {domain}. Order what you find by severity.", domain),
	}
}
