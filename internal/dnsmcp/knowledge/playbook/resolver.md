# Resolver that is slow, wrong or unsafe

1. `dns_resolver_check` server: answers this client? invents addresses? validates? TCP?
2. `dns_network_check`: does the network let DNS out, without interception?
3. `dns_bench` against another resolver, first with names in cache, then with new ones. Only the new ones are slow: the way out, fragments, or IPv6 that does not work and is tried first.
4. `dns_path_mtu` server = an authoritative one, authoritative=true.
5. A single name fails: it is the name, not the resolver. Playbook servfail.

## Good configuration
- Recursion only for your networks; authoritative servers apart.
- Validation on, trust anchors kept by the software (RFC 5011). KSK-2024 (tag 38696) signs the root since October 2026: a resolver that only has the old key (20326) answers SERVFAIL for everything.
- EDNS 1232, TCP open, QNAME minimisation, aggressive NSEC, serve-stale (RFC 8767) for some hours.
- Protection against rebinding: private addresses refused in public names, with exceptions for your own zones.
- At least two resolvers that do not fail together; clients try the second only after seconds.
- Statistics: rate of SERVFAIL, of cache hits, and time of recursion.

Everything answers SERVFAIL after a restart? Clock (`network.clock`), trust anchor, or port 53 to the outside.
