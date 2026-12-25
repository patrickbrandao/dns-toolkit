package profile

import (
	"fmt"
	"maps"

	"dnstoolkit/internal/report"
)

const (
	fail = report.StatusFail
	warn = report.StatusWarn
	info = report.StatusInfo
)

// zonemaster follows the specifications in docs/public/specifications/tests and the
// levels of the default profile of github.com/zonemaster/zonemaster and
// zonemaster-engine. The message that each rule stands for is in docs/PERFIS.md.
var zonemaster = &Profile{
	Name: "zonemaster", Suite: "the test cases of Zonemaster v2026.1.2",
	cases: zonemasterCases,
	rules: map[string]Rule{
		// dns-compliance
		"transport.udp":               {Case: "Connectivity01, Basic02", Status: warn, All: fail},
		"transport.header":            {Case: "Basic02", Status: fail},
		"transport.rcode":             {Case: "Basic02", Status: fail},
		"transport.tcp":               {Case: "Connectivity02", Status: warn},
		"protocol.case-echo":          {Case: "Nameserver08", Status: warn},
		"protocol.case-echo/changed":  {Case: "Nameserver08", Status: warn},
		"edns.support":                {Case: "Nameserver02", Status: warn},
		"edns.badvers":                {Case: "Nameserver10", Status: warn},
		"edns.unknown-option":         {Case: "Nameserver11", Status: warn},
		"edns.unknown-flag":           {Case: "Nameserver12", Status: warn},
		"types.aaaa":                  {Case: "Nameserver05", Status: fail},
		"types.aaaa/nxdomain":         {Case: "Nameserver05", Status: warn},
		"security.axfr":               {Case: "Nameserver03", Status: info},
		"security.version-bind":       {Case: "Nameserver15", Status: info},
		"security.open-resolver":      {Case: "Nameserver01", Status: warn},
		"security.open-resolver/open": {Case: "Nameserver01", Status: fail},

		// dns-delegation
		"delegation.parent":                    {Case: "Basic01", Status: fail},
		"delegation.parent-consistent":         {Case: "Consistency05", Status: warn},
		"delegation.parent-consistent/missing": {Case: "Basic01", Status: fail},
		"delegation.ns-count":                  {Case: "Delegation01", Status: fail},
		"delegation.glue":                      {Case: "Consistency05", Status: warn},
		"delegation.glue-match":                {Case: "Consistency05", Status: fail},
		"delegation.glue-match/extra":          {Case: "Consistency05", Status: info},
		"delegation.diversity":                 {Case: "Connectivity04", Status: warn},
		"ns.address":                           {Case: "Nameserver06, Basic02", Status: fail},
		"ns.address/glue-only":                 {Case: "Consistency05", Status: info},
		"ns.cname":                             {Case: "Delegation05", Status: fail},
		"ns.ipv6":                              {Case: "Delegation01", Status: info},
		"ns.udp":                               {Case: "Connectivity01, Basic02", Status: warn, All: fail},
		"ns.tcp":                               {Case: "Connectivity02", Status: warn},
		"ns.authoritative":                     {Case: "Basic02, Delegation04, Delegation06", Status: fail},
		"ns.recursion":                         {Case: "Nameserver01", Status: warn}, // RA=1 alone does not prove it
		"consistency.parent-child":             {Case: "Delegation07", Status: fail},
		"consistency.parent-child/extra":       {Case: "Delegation07", Status: info},
		"consistency.ns-set":                   {Case: "Consistency04", Status: info},
		"consistency.serial":                   {Case: "Consistency01", Status: warn},
		"consistency.soa":                      {Case: "Consistency02, Consistency03, Consistency06", Status: info},
		"soa.timers":                           {Case: "Zone05", Status: warn},
		"soa.timers/retry":                     {Case: "Zone03", Status: info},
		"soa.negative-ttl":                     {Case: "Zone06", Status: info},
		"dnssec.ds":                            {Case: "DNSSEC02, DNSSEC11", Status: fail},
		"dnssec.ds/no-ds":                      {Case: "DNSSEC07", Status: warn},
		"dnssec.signatures":                    {Case: "DNSSEC09", Status: fail},
	},
}

// icannRST follows zonemaster-test-policies.yaml of github.com/icann/rst-test-specs:
// the cases of Zonemaster that the Registry System Testing skips are left out, and
// the messages that it raises to ERROR or CRITICAL are failures here.
var icannRST = &Profile{
	Name: "icann-rst", Suite: "the DNS and DNSSEC tests of ICANN's Registry System Testing v2.0, as published in December 2026",
	cases: append(without(zonemasterCases, "Basic01", "Basic02", "Basic03", "Connectivity04", "Consistency01", "Delegation06",
		"DNSSEC07", "DNSSEC11", "DNSSEC12", "DNSSEC15", "DNSSEC16", "DNSSEC17", "DNSSEC18", "Nameserver03", "Nameserver07",
		"Nameserver15", "Syntax01", "Syntax02", "Syntax03", "Syntax04", "Syntax08", "Zone01", "Zone02", "Zone03", "Zone04",
		"Zone05", "Zone06", "Zone08", "Zone09", "Zone11"),
		"dns-zz-idna2008-compliance", "dns-zz-consistency", "dnssec-91", "dnssec-92", "dnssec-93",
		"dnssecOps01", "dnssecOps02", "dnssecOps03"),
	other: "EPP, RDAP, RDE, IDN and every other test that is not about DNS",
	rules: with(zonemaster.rules, map[string]Rule{
		"transport.udp":       {Case: "Connectivity01", Status: fail},
		"transport.header":    {Case: "Connectivity01", Status: fail},
		"transport.rcode":     {Case: "Connectivity01", Status: fail},
		"transport.tcp":       {Case: "Connectivity02", Status: fail},
		"edns.support":        {Case: "Nameserver02", Status: fail},
		"edns.badvers":        {Case: "Nameserver10", Status: fail},
		"edns.unknown-option": {Case: "Nameserver11", Status: fail},
		"edns.unknown-flag":   {Case: "Nameserver12", Status: fail},
		"types.aaaa/nxdomain": {Case: "Nameserver05", Status: fail},

		"delegation.parent":                    {Status: fail}, // not a case: the others need it
		"delegation.parent-consistent":         {Case: "Consistency05", Status: fail},
		"delegation.parent-consistent/missing": {Case: "Consistency05", Status: fail},
		"delegation.glue":                      {Case: "Consistency05", Status: fail},
		"delegation.glue-match/extra":          {Case: "Consistency05", Status: fail},
		"ns.address":                           {Case: "Nameserver06", Status: fail},
		"ns.address/glue-only":                 {Case: "Consistency05", Status: fail},
		"ns.ipv6/none":                         {Case: "Delegation01", Status: fail},
		"ns.udp":                               {Case: "Connectivity01", Status: fail},
		"ns.tcp":                               {Case: "Connectivity02", Status: fail},
		"ns.authoritative":                     {Case: "Connectivity01, Delegation04", Status: fail},
		"consistency.ns-set":                   {Case: "Consistency04", Status: fail},
		"consistency.soa":                      {Case: "Consistency02, Consistency03, Consistency06", Status: fail},
		"dnssec.ds":                            {Case: "DNSSEC02", Status: fail},
		"dnssec.ds/unsigned":                   {Case: "DNSSEC03", Status: fail},
	}, "security.axfr", "security.version-bind", "delegation.diversity", "consistency.serial",
		"soa.timers", "soa.timers/retry", "soa.negative-ttl", "dnssec.ds/no-ds"),
}

var zonemasterCases = numbered(
	"Address", 3, "Basic", 3, "Connectivity", 4, "Consistency", 6, "DNSSEC", 18, "Delegation", 7,
	"Nameserver", 13, "Nameserver", -15, "Syntax", 8, "Zone", 11)

// numbered names the cases of each module: a positive number is how many there are,
// from 01 on, and a negative one is a single case.
func numbered(modules ...any) []string {
	var out []string
	for i := 0; i < len(modules); i += 2 {
		first, last := 1, modules[i+1].(int)
		if last < 0 {
			first, last = -last, -last
		}
		for n := first; n <= last; n++ {
			out = append(out, fmt.Sprintf("%s%02d", modules[i], n))
		}
	}
	return out
}

func without(cases []string, drop ...string) []string {
	var out []string
	for _, c := range cases {
		if !contains(drop, c) {
			out = append(out, c)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// with returns base changed by the rules in change and without the ones in drop.
func with(base, change map[string]Rule, drop ...string) map[string]Rule {
	out := maps.Clone(base)
	maps.Copy(out, change)
	for _, key := range drop {
		delete(out, key)
	}
	return out
}
