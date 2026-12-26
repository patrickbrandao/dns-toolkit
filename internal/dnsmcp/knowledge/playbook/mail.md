# Mail that is rejected or goes to spam

1. `mail_health` domain. DKIM selectors come from the header `DKIM-Signature: ... s=<selector>` of a message; without them, a missing DKIM proves nothing.
2. Ask for the text of the rejection and the address that sent it. `mail_spf_test` ip, sender (envelope: Return-Path), helo.
3. `ip_info` ip: the reverse name must exist and lead back to the address; large providers refuse mail without it.
4. `mail_blocklist` ip and domain. A list that says "refused" says nothing: ask from a resolver of your own.
5. Receiving fails: `mail_servers` domain (port 25, STARTTLS, certificate).

## How DMARC decides
A message passes when SPF **or** DKIM passes **and** its domain is aligned with that of the header From. So:
- forwarding breaks SPF, and DKIM saves it;
- a marketing service passes SPF for its own domain: not aligned, so it needs DKIM of your domain.

## Rejections
| Text | Look at |
|---|---|
| 5.7.26, unauthenticated | SPF, DKIM and alignment |
| permerror | more than 10 lookups, two SPF records, include without SPF |
| 5.7.25, PTR | reverse name |
| listed, blocked using | blocklist: first find who sent spam |
| 4.x.x, greylisted | temporary: the server must try again |

## Road to p=reject
p=none with rua; read the reports for some weeks; DKIM on every service that sends; quarantine; reject; sp and np too. A domain that sends no mail: `v=spf1 -all`, DMARC reject, null MX.
