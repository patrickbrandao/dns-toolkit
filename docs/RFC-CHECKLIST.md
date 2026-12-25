# RFC checklist

Map from each check to its normative source. "Req" = contributes to the
default exit code; optional findings are reported but do not fail a run unless
`--strict` is used.

## Transport

| Check | RFC | Req |
|---|---|---|
| UDP query answered | RFC 1035 §4.2.1 | yes |
| TCP query answered | RFC 1035 §4.2.2; RFC 7766 | yes |
| Response header QR/opcode/question echo/RCODE | RFC 1035 §4.1.1 | yes |
| Server answers for the test name (NOERROR/NXDOMAIN, and not only a referral to other servers); otherwise the verdict is inconclusive | RFC 1035 §4.1.1 | no |
| TCP connection reuse (2 queries, 1 connection) | RFC 7766 §6.2.1 | no |
| DoT handshake + query | RFC 7858 | no |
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
| Full answer after TC over TCP | RFC 1035 §4.2.1, RFC 7766 | no |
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
| NSID | RFC 5001 | no |
| DNS Cookies | RFC 7873 | no |

## Record types

| Check | RFC | Req |
|---|---|---|
| Per-type query/response (A, AAAA, CNAME, MX, NS, SOA, TXT, SRV, CAA, NAPTR, TLSA, DS, DNSKEY, SVCB, HTTPS) | RFC 1035 §3.2.2 and the type's own RFC | no |
| NODATA is NOERROR + empty answer; a referral is INFO | RFC 2308 §2.2 | no |

## Negative answers

| Check | RFC | Req |
|---|---|---|
| NXDOMAIN for nonexistent name; INFO when the answer is NOERROR, which is correct with a wildcard | RFC 2308 §2, RFC 4592 | no |
| SOA/NSEC in authority for NXDOMAIN | RFC 2308 §3, RFC 4035 §3.1.3 | no |
| NODATA semantics | RFC 2308 §2.2 | no |
| CNAME chain handling | RFC 1034 §4.3.2 | no |

## DNSSEC (informational)

| Check | RFC | Req |
|---|---|---|
| DO bit echoed in OPT | RFC 3225, RFC 4035 §3.2.1 | no |
| DNSKEY + RRSIG present (TCP retry when TC=1) | RFC 4034, RFC 4035 | no |
| AD flag with DO=1 | RFC 4035 §3.2.3 | no |
| SERVFAIL under DO=1 noted | RFC 4035 §3.2 | no |

## Security

| Check | RFC | Req |
|---|---|---|
| AXFR of the zone that holds the name refused | RFC 5936 (policy) | no (FAIL if exposed) |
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

## Known gaps

These are about `dns-compliance`; other programs cover some of them, as shown in
[EQUIVALENCIAS.md](EQUIVALENCIAS.md).

- No QNAME minimisation, 0x20 enforcement, DNS64, EDNS Client Subnet,
  keepalive (RFC 7828), or padding (RFC 7830) probes.
- No DNS over QUIC (RFC 9250): Go's standard library has no QUIC.
- Results say whether they are required, but not whether the RFC says MUST or SHOULD.
- No multi-message AXFR analysis (only the first message is inspected).
- DoH/DoT availability depends on the deployment and is therefore optional.
