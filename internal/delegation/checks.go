package delegation

import (
	"time"

	"dnstoolkit/internal/report"
)

const (
	groupDelegation  = "Delegation"
	groupNameservers = "Nameservers"
	groupConsistency = "Consistency"
	groupSOA         = "SOA"
	groupDNSSEC      = "DNSSEC"
)

// check identifies one check. ID is a stable public identifier that appears
// in the JSON report: never rename or reuse one. Title may change freely.
type check struct {
	ID, Group, Title string
	Required         bool // contributes to the default exit code
	Ref              report.Ref
}

var (
	chkParent     = check{"delegation.parent", groupDelegation, "Zone is delegated by its parent", true, report.None("RFC 1034 §4.2.1")}
	chkParentSame = check{"delegation.parent-consistent", groupDelegation, "Parent servers agree on the delegation", false, report.None("RFC 1034 §4.2.2")}
	chkNSCount    = check{"delegation.ns-count", groupDelegation, "At least two nameservers", false, report.None("RFC 1034 §4.1")}
	chkGlue       = check{"delegation.glue", groupDelegation, "Glue for nameservers inside the zone", true, report.Must("RFC 9471 §3.1")}
	chkGlueMatch  = check{"delegation.glue-match", groupDelegation, "Glue matches the zone's own addresses", false, report.None("RFC 1034 §4.2.2")}
	chkSibling    = check{"delegation.sibling-glue", groupDelegation, "Works without glue of sibling zones", false, report.None("RFC 9471 §3.2")}
	chkDiversity  = check{"delegation.diversity", groupDelegation, "Nameservers in different networks", false, report.None("RFC 2182 §3.1")}

	chkAddress       = check{"ns.address", groupNameservers, "Nameserver name has an address", true, report.None("RFC 1034 §4.2.1")}
	chkCNAME         = check{"ns.cname", groupNameservers, "Nameserver name is not an alias", false, report.None("RFC 2181 §10.3")}
	chkIPv6          = check{"ns.ipv6", groupNameservers, "Nameservers over IPv6", false, report.None("RFC 3596")}
	chkUDP           = check{"ns.udp", groupNameservers, "Answers over UDP", true, report.Must("RFC 1035 §4.2.1, RFC 7766 §5")}
	chkTCP           = check{"ns.tcp", groupNameservers, "Answers over TCP", true, report.Must("RFC 7766 §5")}
	chkAuthoritative = check{"ns.authoritative", groupNameservers, "Authoritative for the zone (not lame)", true, report.None("RFC 1912 §2.8")}
	chkRecursion     = check{"ns.recursion", groupNameservers, "Does not offer recursion", false, report.Should("RFC 5358 §4")}

	chkParentChild = check{"consistency.parent-child", groupConsistency, "Parent and zone list the same nameservers", false, report.None("RFC 1034 §4.2.2")}
	chkNSSet       = check{"consistency.ns-set", groupConsistency, "Servers return the same NS records", false, report.None("RFC 1034 §4.2.2")}
	chkSerial      = check{"consistency.serial", groupConsistency, "Servers have the same serial", false, report.None("RFC 1034 §4.3.5")}
	chkSOASame     = check{"consistency.soa", groupConsistency, "Servers have the same SOA parameters", false, report.None("RFC 1034 §4.3.5")}

	chkTimers  = check{"soa.timers", groupSOA, "Refresh, retry and expire make sense", false, report.None("RFC 1912 §2.2")}
	chkMinimum = check{"soa.negative-ttl", groupSOA, "Negative caching of at most one day", false, report.None("RFC 2308 §5")}

	chkDS         = check{"dnssec.ds", groupDNSSEC, "DS record matches a key of the zone", false, report.Should("RFC 4035 §2.4, §5.2")}
	chkSignatures = check{"dnssec.signatures", groupDNSSEC, "Signatures are present and within their dates", false, report.Must("RFC 4035 §5.3.1")}
)

// checks lists every check, for documentation and uniqueness tests.
var checks = []check{
	chkParent, chkParentSame, chkNSCount, chkGlue, chkGlueMatch, chkSibling, chkDiversity,
	chkAddress, chkCNAME, chkIPv6, chkUDP, chkTCP, chkAuthoritative, chkRecursion,
	chkParentChild, chkNSSet, chkSerial, chkSOASame, chkTimers, chkMinimum, chkDS, chkSignatures,
}

// IDs lists every check.
func IDs() []string {
	ids := make([]string, len(checks))
	for i, ck := range checks {
		ids[i] = ck.ID
	}
	return ids
}

// variant names the kind of problem of the last result, for the profiles.
func variant(r *report.Report, kind string) { r.Results[len(r.Results)-1].Variant = kind }

// add records the outcome of ck; name is the nameserver it is about, if any.
func add(r *report.Report, ck check, name string, status report.Status, detail string, lat time.Duration) {
	r.Add(report.Result{
		ID: ck.ID, Group: ck.Group, Check: ck.Title, Name: name, Status: status,
		Required: ck.Required, Detail: detail, RFC: ck.Ref.RFC, Level: ck.Ref.Level,
		Latency: lat, LatencyMS: report.Millis(lat), HasTime: lat > 0,
	})
}
