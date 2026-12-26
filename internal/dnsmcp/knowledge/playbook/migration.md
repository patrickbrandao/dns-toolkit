# Migration of a zone to other servers or provider

## Before (at least one old TTL ahead)
1. `dns_health`: keep the result_id of the state before.
2. Get the whole zone: `dns_transfer` if allowed, or the export of the provider. `cert_transparency` helps to find forgotten names.
3. `dns_zonecheck` on the new file, and `dns_change_review` between old and new. Correct every record with a score below 50 before you go on: it does not work.
4. Look for what does not travel: ALIAS/ANAME, redirects, geographic answers, dynamic names, DNSSEC keys, delegations of subzones.
5. Lower the TTLs of what will change (300 s) and wait for the old TTL.
6. DNSSEC on? See the playbook key-rollover: DS out first, or a joint move.

## Change
7. Load the zone in the new servers and compare each record: `dns_compare` between an old and a new server.
8. Change the nameservers at the registrar **and** in the zone, on both sides, old and new.
9. Keep the old servers answering, with the same data, for the TTL of the NS at the parent (often 48 h) plus the old one.

## After
10. `dns_delegation`, `dns_propagation`, `dns_global_check`, `mail_health`. `dns_history_compare` against the state before.
11. DNSSEC: publish the new DS. Raise the TTLs. Then turn the old servers off.

Way back: while the old servers still answer, going back is changing the NS again. After they are off there is none.
