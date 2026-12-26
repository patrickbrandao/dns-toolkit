package dnsmcp

import "dnstoolkit/internal/mcp"

// Groups of tools, which the operator turns on and off, and gives to the keys.
var groups = map[string]string{
	"query":     "questions to servers and the path of a name",
	"zone":      "delegation, DNSSEC, zone files and what a zone publishes",
	"server":    "how a DNS server behaves: standards, resolvers, performance of one question",
	"mail":      "SPF, DKIM, DMARC, MX and what goes with them",
	"network":   "this computer's own path to the DNS",
	"external":  "services of third parties over HTTP: RDAP, RIPEstat, certificate logs, Globalping",
	"load":      "load and exposure tests, only to private networks by default",
	"capture":   "analysis of traffic captures",
	"lab":       "local servers for tests",
	"monitor":   "watching servers",
	"reference": "decoding, calculations and explanations, without the network",
	"jobs":      "jobs, history and the state of the server",
	"write":     "changes to zones by dynamic update",
	"local":     "the local network of the server: multicast DNS and live capture",
}

// offByDefault are the groups that the operator must turn on.
var offByDefault = map[string]bool{"write": true, "local": true}

// groupOf is the group of each tool.
var groupOf map[string]string

func knownTool(name string) bool {
	return name == "all" || groups[name] != "" || groupOf[name] != ""
}

// catalog lists the tools in the order that a client sees: first what answers most
// questions.
func catalog() []*tool {
	var all []*tool
	for _, list := range [][]*tool{healthTools(), queryTools(), zoneTools(), serverTools(), mailTools(), netTools(),
		externalTools(), referenceTools(), captureTools(), monitorTools(), loadTools(), writeTools(), jobTools()} {
		all = append(all, list...)
	}
	return all
}

// Arguments that many tools have.

const nameLike = `^[^\s\-@/][^\s]{0,253}$|^\.$`

func argName(desc string) *mcp.Schema { return mcp.Str(desc).Max(255).Match(nameLike) }

func argZone() *mcp.Schema { return argName("zone, such as example.com").Eg("example.com") }

func argServer(desc string) *mcp.Schema {
	return mcp.Str(desc+": host[:port], tcp://host, dot://host or https://host/dns-query").Max(300).Match(`^[^\s\-][^\s]*$`).Eg("1.1.1.1", "dot://9.9.9.9")
}

func argType(desc string) *mcp.Schema {
	return mcp.Str(desc).Max(20).Match(`^[A-Za-z0-9\-]+$`).Eg("A", "MX")
}

func argTypes(desc string) *mcp.Schema {
	s := mcp.Strs(desc, 20)
	s.Items.Max(20).Match(`^[A-Za-z0-9\-]+$`)
	return s
}

func argNames(desc string, max int) *mcp.Schema {
	s := mcp.Strs(desc, max)
	s.Items.Max(255).Match(nameLike)
	return s
}

func argServers(desc string, max int) *mcp.Schema {
	s := mcp.Strs(desc, max)
	s.Items.Max(300).Match(`^[^\s\-,][^\s,]*$`)
	return s
}

type props = map[string]*mcp.Schema
