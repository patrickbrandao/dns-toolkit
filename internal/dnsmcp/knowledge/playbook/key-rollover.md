# Key rollover

Rule: in every cache, at every moment, there must be a chain that works. So each step waits for the longest TTL of what it replaces. Read the TTLs before you start (`dns_overview` for DNSKEY and DS, `dns_keys` for the rest).

## KSK, or CSK (double KSK)
1. Publish the new key in the DNSKEY set, signed also by the old key. Wait: TTL of DNSKEY + time of transfers.
2. `dns_keys`: every server has both keys? Then change the DS at the registrar to the new one (with CDS, if the registry reads it).
3. Confirm that **all** servers of the parent have the new DS (`dns_delegation`). Wait: TTL of the DS.
4. Take the old key out. Check with `dns_validate`.

## ZSK (pre-publication)
1. Publish the new key. Wait: TTL of DNSKEY + transfers.
2. Sign with it. Wait: largest TTL of the zone + transfers.
3. Take the old one out.

## Change of algorithm
Each algorithm in the DS must sign the whole zone. Order: sign with the new algorithm too; publish its key; put the new DS and take the old one out; wait for the TTL of the DS; take the old key out; take its signatures out.

## Change of DNS provider with DNSSEC on
Without cooperation: take the DS out, wait for its TTL, move, sign, publish the new DS. There is a time without protection, but no outage.
With cooperation (RFC 8901): each provider publishes the keys of the other in its DNSKEY set, both DS are at the parent, the NS change, and only then the old ones go.

Never change the NS to a provider with other keys while the old DS is at the parent. It is a very common outage of DNSSEC.

## The key of the root
The new key of the root (38696) signs alone since 11 October 2026, so a resolver that validates and does not trust it already fails for everything. On 11 January 2027 the old one (20326) is revoked. `dns_resolver_check` tells whether a resolver trusts the new one (38696), if it has the sentinel of RFC 8509. To see beforehand what happens: `dns_mock` with lab=true and root_rollover=true, and then `dns_keys` of "." and `dns_validate` of good.test, with root_server and trust_anchors (the two anchors are in the event of dns_mock with line=summary). With only the old anchor, everything there is bogus.
