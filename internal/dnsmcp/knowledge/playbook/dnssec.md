# DNSSEC incident

A zone that is *bogus* does not exist for the users of resolvers that validate (among them the large public ones). First restore, then investigate.

1. `dns_validate` name, types A and SOA: `secure`, `insecure` or `bogus`, the zone where it breaks and the reason.
2. `dns_keys` zone: DS at the parent against the DNSKEY of the zone, and the dates of the signatures.

| What you see | Cause | Repair |
|---|---|---|
| no DS matches a DNSKEY | keys changed, or the DNS provider changed, with the old DS at the registrar | publish the DS that `dns_keys` shows, or take the DS out |
| signatures expired | the signer stopped: job, HSM, disk, or a secondary that does not transfer | run the signer; check `consistency.serial` |
| signatures in the future | a clock is wrong | NTP, and sign again |
| only some servers without RRSIG | a secondary with an old or unsigned zone | transfer again |
| NSEC or NSEC3 proof fails | broken signer, a proxy that changes answers, a balancer that makes up NXDOMAIN | serve from the signer; see `dns_compliance` |
| breaks above the zone | the parent has the fault | tell the registry |

## Emergency exit
If the right DS cannot be published in minutes: **remove the DS at the registrar**. The zone becomes *insecure* (works, without protection) when the TTL of the DS ends, often between 1 hour and 1 day. Do **not** remove the DNSKEY, nor stop signing, before that TTL ends: it would make things worse.

Resolvers of others can be flushed only by who runs them; the large public ones have pages for it.

## Afterwards
Watch the dates of the signatures (`dns_monitor`), use a signer that renews by itself, algorithm 13, NSEC3 with 0 iterations and no salt, and write down who can change the DS.
