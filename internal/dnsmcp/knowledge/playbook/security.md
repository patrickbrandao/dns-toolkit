# Security audit of a domain

1. **Who controls it**: `rdap_lookup`: expiry, transfer locks (clientTransferProhibited; serverTransferProhibited for the important ones), registrar.
2. **Servers**: `dns_compliance` on each nameserver: `security.axfr`, `security.open-resolver`, ANY, amplification.
3. **Names forgotten**: `cert_transparency`, then `dns_dangling` with those names: aliases to services that were turned off can be taken by others. Fix these first: who takes one can get certificates and cookies for it.
4. **DNSSEC**: `dns_validate`; `dns_nsec_walk` if the list of names is sensitive.
5. **Certificates**: `dns_caa`; limit also by account and method (`accounturi`, `validationmethods`, RFC 8657), and check that `caa.parameters` passes: an error there stops the renewal.
6. **Mail**: `mail_health`: p=reject, SPF without +all, MTA-STS. Domains that do not send mail need SPF and DMARC too.
7. **Dynamic update**: unsigned updates refused (`dns_update_check`).
8. **Imitations**: `dns_lookalikes`: those with MX first.

Severity: control of the zone or of mail by others (dangling NS or MX, open update) is critical; takeover of a name is high; open resolver and zone transfer, medium; version shown, low.

Use `dns_amp_scan` and `dns_resolver_burn` only on your own addresses, with authorization.
