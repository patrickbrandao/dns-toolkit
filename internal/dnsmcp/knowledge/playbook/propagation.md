# "Propagation" and caches

Nothing propagates: old answers end. The time is known before the change.

- Changed record: up to the **old** TTL of the record, counted from the last question of each resolver.
- New record: up to the last field of the SOA (or its TTL, if smaller), if someone asked before it existed.
- Nameservers: TTL of the NS at the parent (`dns_delegation`), often 1 to 2 days; and the registry may take minutes to hours to publish.
- DS: its TTL at the parent.

1. All the authoritative servers have the new data? `dns_propagation` asks them and public resolvers. If they do not, it is not cache: transfer or serial.
2. The one who complains: `dns_cache_check` server = their resolver: how long is left.
3. Beyond the resolver: the operating system, the browser and programs that ask once and never again (old Java, proxies, databases). `dns_query` right and program wrong: restart the program.
4. In a hurry: large public resolvers have a page to flush a name. Those of the provider do not.

Next time: lower the TTL to 300 one old TTL before, change, check, raise.
