# Fails only sometimes, or only for some

Something has more than one version. Find what: server, place, size of the answer, transport or cache.

1. **One bad nameserver**: `dns_delegation`. With 1 of 4 servers down, users see delays, not always errors. Different serials: a secondary stopped.
2. **Different answers**: `dns_compare` between all the nameservers. Geographic answers, views and balancers may do it on purpose: ask before calling it a fault.
3. **Place**: `dns_global_check` for name and type; then with resolver = each nameserver. Fails in one network: route or filter. `ip_info` on the servers (same AS? RPKI invalid?). `dns_query` with nsid=true tells which anycast instance answered.
4. **Size**: only names with DNSSEC, or many records, fail: `dns_path_mtu` against the nameserver. Fragments lost, and TCP blocked.
5. **Cache**: `dns_cache_check` on the resolver of who complains; `dns_query` with no_recursion=true shows what it has without going to look for it. Behind one address there may be several caches with different ages.
6. **IPv6**: a broken AAAA delays or fails only for who has IPv6. `tls_check` on each address.
7. **Rate limiting**: fails under load. The server truncates answers on purpose; who does not use TCP fails.
8. Leave `dns_monitor` watching with a short interval, and read with `dns_job_get` when it changed.
