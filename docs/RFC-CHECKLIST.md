# RFC checklist

Map from each check to its normative source. "Req" = contributes to the
default exit code; optional findings are reported but do not fail a run unless
`--strict` is used. How strongly the RFC states each one is in
[Level of each requirement](#level-of-each-requirement), for every program with a report.

## Transport

| Check | RFC | Req |
|---|---|---|
| UDP query answered; ordinary queries leave EDNS out when the server only answers without it | RFC 1035 §4.2.1, RFC 7766 §5, RFC 6891 §7 | yes |
| TCP query answered, with a valid response to the question; WARN, and an inconclusive verdict, when it is only an error that UDP does not give | RFC 1035 §4.2.2, RFC 7766 §5, RFC 1035 §4.1.1 | yes |
| Response header QR/opcode/question echo/RCODE | RFC 1035 §4.1.1 | yes |
| Server answers for the test name (NOERROR/NXDOMAIN, and not only a referral to other servers); otherwise the verdict is inconclusive | RFC 1035 §4.1.1 | no |
| TCP connection reuse (2 queries, 1 connection) | RFC 7766 §6.2.1 | no |
| DoT handshake + query; WARN when it is only an error that UDP does not give, as in both DoH methods | RFC 7858 §3.1, RFC 1035 §4.1.1 | no |
| DoT ALPN `dot` | RFC 7858 (IANA ALPN registry) | no |
| DoT certificate verification | RFC 8310 §8.1 | no |
| DoH POST + query | RFC 8484 §4.1 | no |
| DoH GET (`?dns=`) | RFC 8484 §4.1 | no |
| DoH media type `application/dns-message` | RFC 8484 §4.2 | no |
| Recursion bit behaviour | RFC 1035 §4.1.1 | no |

## Protocol

| Check | RFC | Req |
|---|---|---|
| TC=1 when answer exceeds 512-byte buffer | RFC 1035 §4.2.1, RFC 2181 §9 | no (FAIL if violated) |
| Full answer after TC over TCP, and not an error or an answer to something else | RFC 1035 §4.2.1, RFC 7766 §5, RFC 1035 §4.1.1 | no |
| ANY minimal answer; INFO when refused | RFC 8482 §3, §4 | no |
| 0x20 QNAME case echo | draft-vixie-dnsext-dns0x20 (informational) | no |

## EDNS0

| Check | RFC | Req |
|---|---|---|
| OPT pseudo-record present | RFC 6891 §6.1.1 | no (WARN) |
| Advertised UDP payload size ≥ 512 | RFC 6891 §6.2.5 | no |
| BADVERS for unsupported EDNS version | RFC 6891 §6.1.3 | no |
| Unknown option ignored | RFC 6891 §6.1.2 | no |
| Unknown flag ignored, and not copied to the answer | RFC 6891 §6.1.4 | no |
| Query without EDNS answered without an OPT record | RFC 6891 §7 | no |

The version, option and flag checks give INFO when the server answers the ordinary EDNS query
with the same error: nothing about them was exercised, and `edns.support` already shows it.
| NSID | RFC 5001 | no |
| DNS Cookies | RFC 7873 §4, §5.2.3, §5.3 | no |

## Record types

| Check | RFC | Req |
|---|---|---|
| Per-type query/response (A, AAAA, CNAME, MX, NS, SOA, TXT, SRV, CAA, NAPTR, TLSA, DS, DNSKEY, SVCB, HTTPS) | RFC 1035 §3.2.2 and the type's own RFC | no |
| NODATA is NOERROR + empty answer; a referral is INFO | RFC 2308 §2.2 | no |

## Negative answers

| Check | RFC | Req |
|---|---|---|
| NXDOMAIN for nonexistent name; INFO when the answer is NOERROR, which is correct with a wildcard | RFC 2308 §2, RFC 4592 | no |
| SOA/NSEC in authority for NXDOMAIN (TCP retry when TC=1) | RFC 2308 §3, RFC 4035 §3.1.3 | no |
| NODATA semantics (TCP retry when TC=1) | RFC 2308 §2.2 | no |
| CNAME chain handling | RFC 1034 §4.3.2 | no |

## DNSSEC (informational)

| Check | RFC | Req |
|---|---|---|
| DO bit echoed in OPT | RFC 3225 §3 | no |
| DNSKEY + RRSIG present (TCP retry when TC=1) | RFC 4035 §2.2 | no |
| AD flag with DO=1 | RFC 4035 §3.2.3 | no |
| SERVFAIL under DO=1 noted | RFC 4035 §3.2 | no |

## Security

| Check | RFC | Req |
|---|---|---|
| AXFR of the zone that holds the name refused | RFC 5936 §5 (policy) | no (FAIL if exposed) |
| version.bind disclosure | RFC 4892 §2 (informational) | no |
| Resolves names that are not its own (WARN on a public address, INFO on a private one) | RFC 5358 | no |
| Measured size of the UDP answers against the question | RFC 5358 | no |

## Check IDs

Stable identifiers used in the JSON report (`id`). Record types use
`types.<type>`, for example `types.aaaa`.

| ID | Check |
|---|---|
| `transport.udp` | UDP query (A) |
| `transport.header` | Response header (QR/opcode/question/RCODE) |
| `transport.rcode` | Response code consistency |
| `transport.tcp` | TCP query (A) |
| `transport.tcp-reuse` | TCP connection reuse (2 queries, 1 conn) |
| `transport.dot` | DNS-over-TLS (853) |
| `transport.dot-alpn` | DoT ALPN "dot" |
| `transport.dot-cert` | DoT certificate verification |
| `transport.doh-post` | DoH POST (RFC 8484) |
| `transport.doh-post-response` | DoH POST response validation |
| `transport.doh-get` | DoH GET (RFC 8484) |
| `transport.doh-get-response` | DoH GET response validation |
| `transport.recursion` | Recursion behaviour (RD=0 vs RA) |
| `protocol.truncation` | UDP truncation (TC at 512B) |
| `protocol.truncation-tcp` | Truncated answer retried over TCP |
| `protocol.any` | ANY query (RFC 8482) |
| `protocol.case-echo` | 0x20 case echo |
| `edns.support` | EDNS0 support (OPT record) |
| `edns.udp-size` | EDNS0 advertised UDP size |
| `edns.badvers` | EDNS version negotiation (BADVERS) |
| `edns.unknown-option` | Unknown EDNS option ignored |
| `edns.unknown-flag` | Unknown EDNS flag ignored |
| `edns.no-opt` | Query without EDNS gets a plain answer |
| `edns.nsid` | NSID (server identifier) |
| `edns.cookies` | DNS Cookies (RFC 7873) |
| `negative.nxdomain` | NXDOMAIN for nonexistent name |
| `negative.nxdomain-soa` | NXDOMAIN carries SOA/NSEC |
| `negative.nodata` | NODATA response (NAPTR) |
| `negative.cname` | CNAME chain handling |
| `dnssec.dnskey-query` | DNSKEY query with DO=1 |
| `dnssec.do-bit` | DO bit in response OPT |
| `dnssec.dnskey` | DNSKEY + RRSIG |
| `dnssec.ad-flag` | DNSSEC AD flag (validating resolver) |
| `security.axfr` | Zone transfer refused (AXFR/TCP) |
| `security.version-bind` | version.bind disclosure |
| `security.open-resolver` | Open resolver exposure |
| `security.amplification-response` | UDP amplification (measured) |

## Level of each requirement

Every result has a `level`: how strongly the cited section states what was checked, in
the words of RFC 2119. It was read in the text of each section.

- **`MUST`** includes MUST NOT, SHALL and REQUIRED. **`SHOULD`** includes SHOULD NOT and
  RECOMMENDED. **`MAY`** includes OPTIONAL.
- **`NONE`** means that the section does not use those words for what was checked, as in the
  RFCs from before RFC 2119, or that the result only informs. The requirement may still matter.
- It is not the severity, and has nothing to do with `Required`, which only says whether a
  failure changes the default exit code.
- Some requirements are for clients or resolvers. The text says so.

When there is more than one level, the first is the usual one. A warning or failure for
another reason has the other, so that `level` is MUST or SHOULD in a WARN or FAIL only when
the result goes against the cited section.

### dns-compliance

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `transport.udp` | MUST | RFC 1035 §4.2.1, RFC 7766 §5 | implementations MUST support both UDP and TCP |
| `transport.header` | NONE | RFC 1035 §4.1.1 | before RFC 2119 |
| `transport.rcode` | NONE | RFC 1035 §4.1.1, RFC 2308 §2.2 | describes the codes |
| `transport.tcp` | MUST, NONE | RFC 1035 §4.2.2, RFC 7766 §5 | implementations MUST support both UDP and TCP; NONE when TCP answers, but with an invalid message or only an error (RFC 1035 §4.1.1) |
| `transport.tcp-reuse` | SHOULD | RFC 7766 §6.2.1 | clients and servers SHOULD support connection reuse |
| `transport.dot` | MUST, NONE | RFC 7858 §3.1 | a server that supports it MUST listen on port 853; NONE when it is not offered, which is allowed, or only gives an error that UDP does not (RFC 1035 §4.1.1) |
| `transport.dot-alpn` | NONE | RFC 7858 (IANA ALPN registry) | the name comes from the registry |
| `transport.dot-cert` | MUST, NONE | RFC 8310 §8.1 | clients MUST verify the certification path; NONE with -insecure |
| `transport.doh-post` | MUST, NONE | RFC 8484 §4.1 | servers MUST implement both POST and GET; NONE when neither works, because offering DoH is optional |
| `transport.doh-post-response` | NONE | RFC 1035 §4.1.1 | before RFC 2119 |
| `transport.doh-get` | MUST, NONE | RFC 8484 §4.1 | the same as POST |
| `transport.doh-get-response` | NONE | RFC 1035 §4.1.1 | before RFC 2119 |
| `transport.recursion` | NONE | RFC 1035 §4.1.1 | only informs |
| `protocol.truncation` | NONE | RFC 1035 §4.2.1, RFC 2181 §9 | both use the words in lower case, without RFC 2119 |
| `protocol.truncation-tcp` | MUST, NONE | RFC 1035 §4.2.1, RFC 7766 §5 | authoritative servers MUST support TCP, so as not to limit the size of responses; NONE when TCP answers, but with an invalid message or only an error (RFC 1035 §4.1.1) |
| `protocol.any` | MAY, NONE | RFC 8482 §4.1 | the server MAY answer with a subset; NONE for answers without records |
| `protocol.case-echo` | NONE | draft-vixie-dnsext-dns0x20 | only informs |
| `edns.support` | MUST, NONE | RFC 6891 §6.1.1 | responders MUST include an OPT record when the query has one; NONE when there was no answer to judge, or a FORMERR without OPT, which §7 asks of servers without EDNS |
| `edns.udp-size` | NONE | RFC 6891 §6.2.5 | the MUST is for who receives a value below 512, not for who sends it |
| `edns.badvers` | MUST | RFC 6891 §6.1.3 | MUST respond with BADVERS |
| `edns.unknown-option` | MUST | RFC 6891 §6.1.2 | unknown options MUST be ignored |
| `edns.unknown-flag` | NONE | RFC 6891 §6.1.4 | "set to zero by senders and ignored by receivers", without a keyword |
| `edns.no-opt` | MUST, NONE | RFC 6891 §7 | the responder MUST NOT include an OPT record; NONE when there was no answer |
| `edns.nsid` | NONE | RFC 5001 | the server chooses whether to answer |
| `edns.cookies` | MUST, NONE | RFC 7873 §5.2.3, §5.3 | a wrong length or client cookie MUST be discarded; NONE when cookies are not used |
| `types.any` | NONE, MUST | RFC 1035 §3.2.2 | stands for every `types.<type>`; MUST only when an answer with TC cannot be had over TCP (RFC 7766 §5) |
| `negative.nxdomain` | NONE | RFC 2308 §2 | describes the answers |
| `negative.nxdomain-soa` | MUST | RFC 2308 §3 | authoritative servers MUST include the SOA record |
| `negative.nodata` | NONE | RFC 2308 §2.2 | describes the answers |
| `negative.cname` | NONE | RFC 1034 §4.3.2 | before RFC 2119 |
| `dnssec.dnskey-query` | NONE, MUST | RFC 4035 §4.1 | the section is about resolvers; MUST when an answer with TC cannot be had over TCP (RFC 7766 §5) |
| `dnssec.do-bit` | MUST, NONE | RFC 3225 §3 | the DO bit MUST be copied in the response; NONE when the response has no OPT record |
| `dnssec.dnskey` | MUST, NONE | RFC 4035 §2.2 | every set of a signed zone MUST have an RRSIG; NONE when the zone is not signed or did not answer |
| `dnssec.ad-flag` | NONE | RFC 4035 §3.2.3 | only informs the value |
| `security.axfr` | SHOULD, NONE | RFC 5936 §5 | the default policy SHOULD NOT be open to all; NONE when the policy was not seen |
| `security.version-bind` | NONE | RFC 4892 §2 | informational RFC |
| `security.open-resolver` | SHOULD | RFC 5358 §4 | SHOULD NOT offer recursion to external networks |
| `security.amplification-response` | NONE | RFC 5358 | it sets no limit of size |

### dns-delegation

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `delegation.parent` | NONE | RFC 1034 §4.2.1 | before RFC 2119 |
| `delegation.parent-consistent` | NONE | RFC 1034 §4.2.2 | before RFC 2119 |
| `delegation.ns-count` | NONE | RFC 1034 §4.1 | before RFC 2119 |
| `delegation.glue` | MUST | RFC 9471 §3.1 | a referral MUST include the glue of in-domain servers |
| `delegation.glue-match` | NONE | RFC 1034 §4.2.2 | before RFC 2119 |
| `delegation.sibling-glue` | NONE | RFC 9471 §3.2 | warns that zones that depend on each other may fail without that glue |
| `delegation.diversity` | NONE | RFC 2182 §3.1 | "must" in lower case, without RFC 2119 |
| `ns.address` | NONE | RFC 1034 §4.2.1 | before RFC 2119 |
| `ns.cname` | NONE | RFC 2181 §10.3 | "must not" in lower case, without RFC 2119 |
| `ns.ipv6` | NONE | RFC 3596 | only informs |
| `ns.udp` | MUST | RFC 1035 §4.2.1, RFC 7766 §5 | implementations MUST support both UDP and TCP |
| `ns.tcp` | MUST, NONE | RFC 7766 §5 | authoritative servers MUST support TCP; NONE when TCP answers, but without authority for a zone that the server has over UDP (RFC 1035 §4.1.1) |
| `ns.authoritative` | NONE | RFC 1912 §2.8 | before RFC 2119 |
| `ns.recursion` | SHOULD | RFC 5358 §4 | SHOULD NOT offer recursion to external networks |
| `consistency.parent-child` | NONE | RFC 1034 §4.2.2 | before RFC 2119 |
| `consistency.ns-set` | NONE | RFC 1034 §4.2.2 | before RFC 2119 |
| `consistency.serial` | NONE | RFC 1034 §4.3.5 | before RFC 2119 |
| `consistency.soa` | NONE | RFC 1034 §4.3.5 | before RFC 2119 |
| `soa.timers` | NONE | RFC 1912 §2.2 | before RFC 2119 |
| `soa.negative-ttl` | NONE | RFC 2308 §5 | more than one day "found to be problematic", without a keyword |
| `dnssec.ds` | SHOULD | RFC 4035 §2.4, §5.2 | a DS SHOULD point to a DNSKEY of the zone, which SHOULD sign the key set |
| `dnssec.signatures` | MUST | RFC 4035 §5.3.1 | the time MUST be between inception and expiration |

### dns-validate

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `chain.zone` | MUST | RFC 4035 §5, §5.2 | what the resolver MUST verify in the keys |
| `chain.algorithms` | MUST, NONE | RFC 9904 §3, RFC 9905 §2 | algorithms marked MUST NOT for signing; NONE when only the key is short (RFC 6781 §3.4.2) |
| `answer.secure` | MUST | RFC 4035 §5.3, §5.4 | conditions that the signature MUST meet and proofs that the resolver MUST verify |
| `answer.nsec3` | MUST, SHOULD | RFC 9276 §3.1 | an iterations count of 0 MUST be used; SHOULD when there is only a salt |
| `answer.expires` | NONE | RFC 6781 §4.4.2 | the RFC says that it does not use RFC 2119 |
| `resolver.verdict` | MUST, SHOULD, NONE | RFC 4035 §3.2.3, §5.5 | MUST NOT set AD without validating, and MUST answer SERVFAIL to a bogus answer; SHOULD set AD when it is valid; NONE when it refuses a good answer |
| `dane.tlsa` | MUST, NONE | RFC 6698 §4.1 | a TLSA set that is not secure MUST be considered unusable; NONE when there is no record |
| `dane.certificate` | MUST | RFC 6698 §2.1.1, §4.1; RFC 7672 §2.2 | the certificate MUST match, or the client MUST abort; secure TLSA records MUST NOT be published for an SMTP server without STARTTLS |

### dns-keys

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `keys.present` | MUST | RFC 4035 §2.1 | the top of a signed zone MUST have a DNSKEY |
| `keys.consistent` | NONE | RFC 1034 §4.3.5 | before RFC 2119 |
| `keys.flags` | MUST | RFC 4034 §2.1.1, §2.1.2 | the protocol MUST be 3, and a key without the zone flag MUST NOT verify signatures |
| `keys.algorithms` | MUST, NONE | RFC 9904 §3, RFC 9905 §2 | algorithms marked MUST NOT for signing; NONE when only the key is short or a tag is repeated |
| `keys.signed` | MUST, NONE | RFC 4035 §2.2 | every set MUST have a good RRSIG; NONE when another signature is bad |
| `keys.revoked` | NONE | RFC 5011 §2.1 | only informs |
| `ds.present` | SHOULD | RFC 4035 §2.4 | a DS SHOULD be present when the child zone is signed |
| `ds.consistent` | NONE | RFC 1034 §4.3.5 | before RFC 2119 |
| `ds.match` | SHOULD | RFC 4035 §2.4, §5.2 | a DS SHOULD point to a DNSKEY of the zone, which SHOULD sign the key set |
| `ds.digest` | MUST | RFC 9904 §4, RFC 9905 §2 | SHA-1 MUST NOT be used for new DS records |
| `cds.valid` | MUST | RFC 7344 §4, §4.1 | CDS and CDNSKEY MUST match, and MUST NOT break the delegation |
| `cds.consistent` | MUST | RFC 9975 §3.1 | the parent MUST ask all the servers, and MUST do nothing when they do not agree |
| `cds.signed` | MUST | RFC 7344 §4.1 | MUST be signed with a key that the DS has |
| `cds.state` | NONE | RFC 7344 §4.1 | only informs |
| `anchor.match` | MUST | RFC 4035 §5 | the resolver MUST find the anchor among the keys that sign |
| `anchor.new` | NONE | RFC 5011 §2.2 | only warns of a change |
| `anchor.stale` | NONE | RFC 5011 §2.1 | only informs |
| `coverage.signing` | NONE | RFC 6781 §4.1 | the RFC says that it does not use RFC 2119 |
| `coverage.prepublish` | NONE | RFC 7583 §3.2 | informational RFC |
| `coverage.published` | NONE | RFC 7583 §3.1 | informational RFC |

### dns-zonecheck

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `zone.syntax` | NONE | RFC 1035 §5 | before RFC 2119 |
| `zone.soa` | NONE | RFC 1035 §5.2 | before RFC 2119 |
| `zone.ns` | NONE | RFC 1034 §4.2.1 | before RFC 2119 |
| `zone.ns-count` | NONE | RFC 2182 §5 | does not use RFC 2119 |
| `zone.outside` | NONE | RFC 1035 §5.2 | before RFC 2119 |
| `zone.timers` | NONE | RFC 1912 §2.2 | before RFC 2119 |
| `zone.digest` | MUST | RFC 8976 §4 | without a match, the verification MUST NOT be considered successful |
| `data.cname` | NONE | RFC 2181 §10.1 | does not use RFC 2119 |
| `data.ns-target` | NONE | RFC 1035 §3.3.11 | before RFC 2119 |
| `data.glue` | NONE | RFC 1034 §4.2.1 | before RFC 2119 |
| `data.targets` | NONE | RFC 2181 §10.3 | "must" in lower case, without RFC 2119 |
| `data.occluded` | NONE | RFC 2136 §7.18 | does not use RFC 2119 |
| `data.duplicates` | NONE | RFC 2181 §5 | does not use RFC 2119 |
| `data.ttl-equal` | NONE | RFC 2181 §5.2 | "must" in lower case, without RFC 2119 |
| `data.ttl-range` | NONE | RFC 1912 §2.2 | before RFC 2119 |
| `data.hostnames` | NONE | RFC 1123 §2.1 | the MUST is for the software that reads names |
| `data.wildcards` | NONE | RFC 4592 §4 | "discouraged, but not barred" |
| `data.aliases` | NONE | RFC 1034 §3.6.2 | before RFC 2119 |
| `data.final-dot` | NONE | RFC 1035 §5.1 | describes relative names; the zone twice is only a sign of a mistake |
| `data.place` | MUST, NONE | RFC 7344 §4.1, RFC 7477 §2, RFC 8976 §2.1, RFC 4034 §2.1.1, RFC 4035 §2.4 | CDS, CDNSKEY and CSYNC MUST be at the apex; NONE for NSEC3PARAM (RFC 5155 §4) |
| `data.types` | NONE | RFC 6895 §3.1 | describes the kinds of types |
| `data.mail` | MUST, NONE | RFC 7208 §3.1, §3.2 | a name MUST NOT have several SPF records, which MUST be TXT; NONE for a zone without MX (RFC 5321 §5.1) |
| `record.any` | NONE, MUST, SHOULD | the RFC of each type | stands for every `record.<type>`; the usual one is NONE, because it is where the content is described. A problem has the level of the section that it breaks |
| `dnssec.signed` | NONE | RFC 4035 §2 | signing is optional |
| `dnssec.keys` | MUST | RFC 4034 §2.1.1, §2.1.2 | the protocol MUST be 3, and the owner MUST be a zone |
| `dnssec.algorithms` | MUST, NONE | RFC 9904 §3, RFC 9905 §2 | algorithms marked MUST NOT for signing; NONE when only the key is short (RFC 6781 §3.4.2) |
| `dnssec.signatures` | MUST | RFC 4035 §2.2, §5.3 | every set MUST have an RRSIG, which MUST meet the conditions of validation |
| `dnssec.entry` | NONE | RFC 4034 §2.1.1 | the SEP flag is only a hint, and validators MUST NOT change their behavior because of it |
| `dnssec.stray` | MUST | RFC 4035 §2.2, §2.3, §2.4 | glue, delegations and RRSIG MUST NOT be signed; NSEC MUST NOT be alone; DS MUST NOT be at the top |
| `dnssec.signature-ttl` | MUST | RFC 4034 §3 | the TTL MUST match that of the set |
| `dnssec.expires` | NONE | RFC 6781 §4.4.2 | the RFC says that it does not use RFC 2119 |
| `dnssec.chain` | MUST | RFC 4035 §2.3, RFC 5155 §7.1 | every name with data MUST have an NSEC or NSEC3, with the types it has |
| `dnssec.denial-ttl` | MUST | RFC 9077 §3 | MUST be the lesser of the SOA's TTL and MINIMUM |
| `dnssec.nsec3` | MUST, SHOULD | RFC 9276 §3.1 | an iterations count of 0 MUST be used; SHOULD when there is only a salt |
| `dnssec.delegations` | SHOULD, MUST | RFC 4035 §2.4 | a DS SHOULD be present when the child is signed; MUST when the only digest is SHA-1 (RFC 9905 §2) |
| `live.serial` | NONE | RFC 1034 §4.3.5 | before RFC 2119 |
| `live.records` | NONE | RFC 1034 §4.3.5 | before RFC 2119 |
| `live.parent` | NONE, SHOULD | RFC 1034 §4.2.2, RFC 4035 §2.4 | the first is before RFC 2119; SHOULD when the DS is of a key that does not sign: the key set SHOULD be signed by it |
| `live.children` | SHOULD, NONE | RFC 4035 §2.4, §5.2 | a DS SHOULD point to a DNSKEY of the zone; NONE when a child only does not answer |
| `live.targets` | NONE | RFC 1912 §2.4 | before RFC 2119 |

### dns-update

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `update.accepted` | NONE | RFC 2136 §3.3 | does not use RFC 2119 |
| `update.add` | NONE | RFC 2136 §3.4.2.2 | does not use RFC 2119 |
| `update.visible` | NONE | RFC 2136 §3.5 | does not use RFC 2119 |
| `update.prerequisite` | NONE | RFC 2136 §3.2 | does not use RFC 2119 |
| `update.delete` | NONE | RFC 2136 §3.4.2.3 | does not use RFC 2119 |
| `update.gone` | NONE | RFC 2136 §3.5 | does not use RFC 2119 |
| `update.unsigned` | MUST | RFC 3007 §3 | by default, a principal MUST NOT be permitted to change anything |

### dns-mcp

The checks that only `dns-mcp` has. Its other results come from the programs above.

| ID | Level | RFC | What the text says |
|---|---|---|---|
| `resolver.answers` | NONE | RFC 1035 §7 | describes a resolver |
| `resolver.tcp` | MUST | RFC 7766 §5 | implementations MUST support both UDP and TCP |
| `resolver.nxdomain` | NONE | RFC 2308 §2.1 | describes the answer |
| `resolver.dnssec` | MUST | RFC 4035 §5.5 | the server MUST return RCODE 2 when the signatures do not validate |
| `resolver.root-key` | NONE | RFC 8509 §3 | describes the test |
| `resolver.ede` | NONE | RFC 8914 §2 | describes the option |
| `resolver.cache` | NONE | RFC 1034 §5.3.3 | does not use RFC 2119 |
| `resolver.identity` | NONE | RFC 5001, RFC 4892 | informs |
| `resolver.egress` | NONE | RFC 1034 §5.3.1 | informs |
| `resolver.subnet` | NONE | RFC 7871 §11.1 | explains the loss of privacy |
| `resolver.minimisation` | NONE | RFC 9156 §2 | describes the method |
| `resolver.dns64` | NONE | RFC 7050 §3 | informs |
| `resolver.canary` | NONE | Mozilla canary domain | not an RFC |
| `resolver.ddr` | NONE | RFC 9462 §4 | informs |
| `cache.current` | NONE | RFC 1034 §5.3.3, RFC 2308 §5 | an old answer in a cache breaks no rule until its TTL ends |
| `path.udp-size` | NONE | RFC 9715 §3 | "should" in lower case, without RFC 2119 |
| `path.tcp` | MUST | RFC 7766 §5 | implementations MUST support both UDP and TCP |
| `network.root-udp` | NONE | RFC 1034 §5.3.3 | does not use RFC 2119 |
| `network.root-tcp` | MUST | RFC 7766 §5 | implementations MUST support both UDP and TCP |
| `network.interception` | NONE | RFC 5737 §3, RFC 1035 §4.1.1 | addresses that should not answer |
| `network.large-udp` | NONE | RFC 9715 §3 | "should" in lower case, without RFC 2119 |
| `network.public-resolver` | NONE | RFC 4892 | informs |
| `network.dot` | NONE | RFC 7858 §3.1 | informs |
| `network.ipv6` | NONE | RFC 3596 | informs |
| `network.clock` | MUST | RFC 4035 §5.3.1 | the current time MUST be inside the dates of the signature |
| `name.exists` | NONE | RFC 1034 §4.3.2 | does not use RFC 2119 |
| `name.dnssec` | NONE, SHOULD | RFC 4035 §2, §2.4 | the parent SHOULD have the DS of a signed zone; not signing is a choice |
| `name.wildcard` | NONE | RFC 4592 | informs |
| `name.address` | NONE | RFC 1918 §5 | from before RFC 2119 |
| `https.hints` | NONE | RFC 9460 §7.3 | does not say that hints must match the addresses |
| `caa.records` | MUST | RFC 8659 §3 | an authority MUST check for the records before it issues |
| `caa.allowed` | MUST | RFC 8659 §3 | it MUST NOT issue unless the records allow it |
| `caa.syntax` | MUST | RFC 8659 §4.2 | a malformed value MUST be treated as one without an authority |
| `caa.parameters` | MUST | RFC 8657 §3, §4 | the authority MUST only take a record whose account and method match |
| `caa.critical` | MUST | RFC 8659 §4.1 | it MUST NOT issue when a critical tag is unknown |
| `dangling.none` | NONE | RFC 1912 §2.4 | does not use RFC 2119 |
| `dangling.cname` | NONE | RFC 1912 §2.4 | does not use RFC 2119 |
| `dangling.ns` | NONE | RFC 1912 §2.4 | does not use RFC 2119 |
| `dangling.mx` | NONE | RFC 1912 §2.4 | does not use RFC 2119 |
| `enumeration.names` | NONE | RFC 5155 §1.1, RFC 9276 §2, RFC 4470 | explains that NSEC lets anyone list the zone |
| `lookalikes.registered` | NONE | ICANN UDRP | not an RFC |
| `blocklist.listed` | NONE | RFC 5782 §2 | describes the lists |
| `blocklist.usable` | NONE | RFC 5782 §2 | describes the lists |
| `change.syntax` | NONE | RFC 1035 §5 | does not use RFC 2119 |
| `change.none` | NONE | RFC 1034 §4.3.5 | does not use RFC 2119 |
| `change.serial` | NONE | RFC 1982 §3.2, RFC 1034 §4.3.5 | do not use RFC 2119 |
| `change.ttl` | NONE | RFC 1034 §5.3.3 | does not use RFC 2119 |
| `change.ns` | NONE | RFC 1034 §4.2.2 | does not use RFC 2119 |
| `change.dnssec` | NONE | RFC 6781 §4.1, §4.3 | operational advice |
| `change.mail` | NONE | RFC 5321 §5.1, RFC 7208, RFC 6376, RFC 9989 | informs |
| `change.caa` | MUST | RFC 8659 §3 | an authority MUST check for the records before it issues |
| `change.cname` | NONE | RFC 2181 §10.1 | does not use RFC 2119 |
| `change.target` | NONE | RFC 1912 §2.4 | does not use RFC 2119 |
| `change.wildcard` | NONE | RFC 4592 | informs |
| `mail.mx` | NONE | RFC 5321 §5.1, RFC 7505 §3 | a domain without MX, or with a null one, is allowed |
| `mail.mx-address` | NONE | RFC 5321 §5.1 | describes how the addresses are found |
| `mail.mx-cname` | NONE | RFC 2181 §10.3 | "must not" in lower case, without RFC 2119 |
| `spf.record` | MUST, NONE | RFC 7208 §3.2, §4.5, §4.6 | a domain MUST NOT have more than one record; errors of syntax are described without a keyword |
| `spf.lookups` | MUST | RFC 7208 §4.6.4 | over 10 terms, the result MUST be permerror |
| `spf.void` | SHOULD | RFC 7208 §4.6.4 | implementations SHOULD limit void lookups to two |
| `spf.includes` | NONE | RFC 7208 §5.2 | describes the results |
| `spf.ptr` | SHOULD | RFC 7208 §5.5 | the mechanism SHOULD NOT be published |
| `spf.size` | SHOULD | RFC 7208 §3.4 | the answer SHOULD fit in 512 octets |
| `spf.all` | NONE | RFC 7208 §5.1, §8 | informs of what the domain asks |
| `spf.order` | MUST | RFC 7208 §5.1 | what comes after `all` MUST be ignored |
| `dkim.key` | MUST | RFC 6376 §3.6.1 | the definition MUST be used for the text of a key |
| `dkim.size` | SHOULD | RFC 8301 §3.2 | signers SHOULD use RSA keys of at least 2048 bits |
| `dkim.testing` | MUST | RFC 6376 §3.6.1 | mail of a domain in test MUST NOT be treated differently from unsigned mail |
| `dmarc.record` | NONE | RFC 9989 §4.7, §4.10 | many records are all discarded, said without a keyword |
| `dmarc.policy` | NONE, SHOULD, MUST | RFC 9989 §4.7, §4.10.1 | `p` is RECOMMENDED; an invalid one MUST count as `none`, with `rua`; which policy to have is a choice |
| `dmarc.subdomains` | NONE | RFC 9989 §4.7 | the policy is a choice |
| `dmarc.obsolete` | NONE | RFC 9989 §C.5.2 | lists the tags that were removed |
| `dmarc.unknown` | MUST | RFC 9989 §4.7 | unknown tags MUST be ignored |
| `dmarc.reports` | MUST, NONE | RFC 9990 §4, RFC 9989 §4.7 | an address that did not authorize it MUST be ignored; reports are optional |
| `mta-sts.policy` | MUST, SHOULD | RFC 8461 §3.1, §3.2 | the record and the policy MUST have the format; clients SHOULD cache it |
| `tls-rpt.record` | NONE | RFC 8460 §3 | informs |
| `bimi.record` | NONE | draft-brand-indicators-for-message-identification | not an RFC |

## Known gaps

These are about `dns-compliance`; other programs cover some of them, as shown in
[EQUIVALENCIAS.md](EQUIVALENCIAS.md).

- No QNAME minimisation, 0x20 enforcement, DNS64, EDNS Client Subnet,
  keepalive (RFC 7828), or padding (RFC 7830) probes.
- No DNS over QUIC (RFC 9250): Go's standard library (1.27) has no public QUIC transport.
- No multi-message AXFR analysis (only the first message is inspected).
- DoH/DoT availability depends on the deployment and is therefore optional.
