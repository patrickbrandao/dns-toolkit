# Values that are usually right

| What | Value | Why |
|---|---|---|
| TTL of A, AAAA, CNAME | 300 s to 1 h | time to react against load |
| TTL of NS, MX | 1 h to 1 day | change little |
| TTL before a change | 300 s | set one old TTL before |
| SOA refresh | 1 to 24 h | NOTIFY does the rest |
| SOA retry | 15 min to 2 h | less than refresh |
| SOA expire | 2 to 4 weeks | a secondary survives long without the primary |
| SOA minimum | 5 min to 1 h | for how long NXDOMAIN is kept |
| RRSIG validity | 14 days or more, renewed with a week left | time to notice that the signer stopped |
| EDNS UDP size | 1232 | fits in any IPv6 path |
| NSEC3 | 1 0 0 - | RFC 9276 |
| DNSSEC algorithm | 13 (ECDSAP256SHA256) | RFC 8624 |
| DS digest | 2 (SHA-256) | SHA-1 is not accepted any more |
| DKIM key | RSA 2048 | 1024 is weak |
| SPF lookups | up to 10, 2 void | RFC 7208 §4.6.4 |

Limits: name of 255 bytes, label of 63, 255 bytes for each string of a TXT.
