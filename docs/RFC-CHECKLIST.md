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
| TCP connection reuse (2 queries, 1 connection) | RFC 7766 §6.2.1 | no |
| DoT handshake + query | RFC 7858 | no |
| DoT ALPN `dot` | RFC 7858 §3.1 | no |
| DoT certificate verification | RFC 7858 §4.1 | no |
| DoH POST + query | RFC 8484 §4.1 | no |
| DoH GET (`?dns=`) | RFC 8484 §4.1 | no |
| DoH media type `application/dns-message` | RFC 8484 §4.2 | no |
| Recursion bit behaviour | RFC 1035 §4.1.1 | no |

## Protocol

| Check | RFC | Req |
|---|---|---|
| TC=1 when answer exceeds 512-byte buffer | RFC 1035 §4.2.1, RFC 2181 §9 | yes (when observed) |
| Full answer after TC over TCP | RFC 1035 §4.2.1, RFC 7766 | no |
| ANY minimal answer / refusal | RFC 8482 | no |
| 0x20 QNAME case echo | draft-vixie-dnsext-dns0x20 (informational) | no |

## EDNS0

| Check | RFC | Req |
|---|---|---|
| OPT pseudo-record present | RFC 6891 §6.1.1 | no (WARN) |
| Advertised UDP payload size ≥ 512 | RFC 6891 §6.2.5 | no |
| BADVERS for unsupported EDNS version | RFC 6891 §6.1.3 | no |
| Unknown option ignored | RFC 6891 §6.1.2 | no |
| NSID | RFC 5001 | no |
| DNS Cookies | RFC 7873 | no |

## Record types

| Check | RFC | Req |
|---|---|---|
| Per-type query/response (A, AAAA, CNAME, MX, NS, SOA, TXT, SRV, CAA, NAPTR, TLSA, DS, DNSKEY, SVCB, HTTPS) | RFC 1035 §3.2.2 and the type's own RFC | no |
| NODATA is NOERROR + empty answer | RFC 2308 §2.2 | no |

## Negative answers

| Check | RFC | Req |
|---|---|---|
| NXDOMAIN for nonexistent name | RFC 2308 §2 | no |
| SOA/NSEC in authority for NXDOMAIN | RFC 2308 §3, RFC 4035 §3.1.3 | no |
| NODATA semantics | RFC 2308 §2.2 | no |
| CNAME chain handling | RFC 1034 §4.3.2 | no |

## DNSSEC (informational)

| Check | RFC | Req |
|---|---|---|
| DO bit echoed in OPT | RFC 3225, RFC 4035 §3.2.1 | no |
| DNSKEY + RRSIG present | RFC 4034, RFC 4035 | no |
| AD flag with DO=1 | RFC 4035 §3.2.2 | no |
| SERVFAIL under DO=1 noted | RFC 4035 §3.2 | no |

## Security

| Check | RFC | Req |
|---|---|---|
| AXFR refused | RFC 5936 (policy) | no (FAIL if exposed) |
| version.bind disclosure | RFC 1035 §3.2.3 (informational) | no |

## Known gaps

- No QNAME minimisation, 0x20 enforcement, DNS64, EDNS Client Subnet,
  keepalive (RFC 7828), or padding (RFC 7830) probes.
- No multi-message AXFR analysis (only the first message is inspected).
- DoH/DoT availability depends on the deployment and is therefore optional.
