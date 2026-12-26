# SERVFAIL and names that do not resolve

SERVFAIL is what a resolver says when it could not get a usable answer. It hides three very different causes; find which one in two questions.

1. `dns_query` name, server = the resolver that fails. Look at the extended errors (EDE): 6-12 is DNSSEC, 22-23 is unreachable servers, 15-18 is blocking on purpose.
2. The same with `checking_disabled=true`.
   - **Works now**: DNSSEC. `dns_validate` tells at which zone and why. Go to the playbook dnssec.
   - **Still fails**: delegation or servers. Go on.
3. `dns_delegation` on the zone. Read in this order:
   - `delegation.parent` fails: the domain is not in the parent. `rdap_lookup`: expired? `clientHold` or `serverHold`? no nameservers?
   - `delegation.glue`, `ns.address`: nobody can find the servers.
   - `ns.udp` on all: servers down, or a firewall. Confirm with `dns_global_check` (resolver = the nameserver).
   - `ns.authoritative` (lame): the server answers REFUSED or without AA: zone not loaded, or expired in the secondary.
4. If the delegation is healthy, `dns_trace` on the full name and type. Look for: a CNAME to a broken zone (the fault is of another domain), a loop, or a delegated child that is lame.
5. Only one resolver fails? Then it is that resolver: `dns_resolver_check`. Its cache may keep a failure for some minutes; a flush proves it.

NXDOMAIN is different: a server said with authority that the name does not exist. Check the spelling, whether the record is in the right zone (view, provider account), a missing final dot in the zone file (`www.example.com.example.com`), and negative caching (up to the last field of the SOA).

## Answer
Say the level (registry, delegation, server, DNSSEC, record), the evidence, the repair and when it takes effect.
