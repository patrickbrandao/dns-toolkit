# Equivalência com outras ferramentas

Os pacotes de DNS do guia de instalação do Alpine usado pelo projeto são `unbound`,
`bind-tools`, `bind-dnssec-tools`, `dnssec-tools`, `dnssec-root`, `dnstop`, `dnsfunnel`,
`mdnsd`, `geodns`, `dnsperf`, `dnstracer` e `knot-utils`. Esta página mostra qual comando
nosso faz cada **teste ou verificação** que eles fazem, e o que ficou de fora.

"Comparado" diz se os dois foram executados sobre os mesmos dados e deram o mesmo resultado
([HOMOLOGACAO.md](HOMOLOGACAO.md)).

## bind-tools e bind-dnssec-tools

| Ferramenta | Comando | Comparado |
|---|---|---|
| `dig`, `host`, `nslookup` | [`dns-query`](DNS-QUERY.md) | com o `dig` |
| `dig +trace` | [`dns-trace`](DNS-TRACE.md) | sim |
| `dig +nssearch`, `host -C` | [`dns-delegation`](DNS-DELEGATION.md) | não |
| `mdig` | `dns-query -file`, `-parallel`, `-pipeline` | não |
| `arpaname` | `dns-query <endereço>` | sim |
| `nsupdate` | [`dns-update`](DNS-UPDATE.md) | sim |
| `delv` | [`dns-validate`](DNS-VALIDATE.md) | sim |
| `named-checkzone` | [`dns-zonecheck`](DNS-ZONECHECK.md) | sim |
| `named-compilezone` | `dns-zonecheck -print` | sim |
| `named-rrchecker` | `dns-zonecheck -record` | não |
| `dnssec-verify` | `dns-zonecheck` | sim |
| `dnssec-dsfromkey` | [`dns-keys -file`](DNS-KEYS.md) | sim |
| `dnssec-checkds`, `dnssec-cds` | `dns-keys <zona>` | não |
| `dnssec-coverage` | `dns-keys -dir` | não |
| `nsec3hash` | `dns-keys -nsec3hash` | sim |
| `dnstap-read` | [`dns-capture -list`](DNS-CAPTURE.md) | sim |

## knot-utils

| Ferramenta | Comando | Comparado |
|---|---|---|
| `kdig`, `khost` | `dns-query` | com o `kdig` |
| `knsupdate` | `dns-update` | com o `nsupdate` |
| `kzonecheck` | `dns-zonecheck` | sim |
| `knsec3hash` | `dns-keys -nsec3hash` | sim |

## dnssec-tools

| Ferramenta | Comando | Comparado |
|---|---|---|
| `dt-validate`, `dt-getaddr`, `dt-gethost`, `dt-getname`, `dt-getquery`, `dt-getrrset` | `dns-validate`, `dns-query` | não |
| `dt-danechk` | `dns-validate -dane` | não |
| `dnssec-check` | `dns-validate -server` | não |
| `donuts` | `dns-zonecheck`, também com `-live` | não |
| `expchk` | `dns-zonecheck -expires` | não |
| `getds`, `getdnskeys`, `lsdnssec`, `trustman`, `tachk` | `dns-keys` | não |
| `dnspktflow` | `dns-capture`, tabela `flows` | não |
| `maketestzone` | [`dns-mock -lab`](DNS-MOCK.md), zonas com defeitos conhecidos | não |

## Demais pacotes

| Ferramenta | Comando | Comparado |
|---|---|---|
| `unbound-host` | `dns-validate` | com o `delv` |
| `unbound-anchor`, `dnssec-root` | `dns-keys .` confere a âncora com a raiz publicada | não |
| `dnstop` | [`dns-capture`](DNS-CAPTURE.md) | sim, sobre UDP: esta compilação do `dnstop` não contou o TCP |
| `dnstracer` | `dns-trace` | sim |
| `dnsperf` | [`dns-bench`](DNS-BENCH.md); atualizações com `-update-zone`; `-external dnsperf` roda os dois | sim, nas consultas |
| `resperf` | `dns-bench -ramp` | não |
| `mquery`, `mdnsd` | [`dns-mdns`](DNS-MDNS.md) | com `mdnsd` e Avahi, em multicast |
| `unbound`, `dnsfunnel` (servidores) | [`dns-compliance`](RFC-CHECKLIST.md), `dns-monitor`, `dns-bench` os testam | não |
| `geodns` (servidor) | `dns-compare -subnets` compara a resposta por sub-rede | com um servidor público |

## ampscan

O [ampscan](https://github.com/gondimcodes/ampscan) não é um pacote do guia; ele procura portas
que amplificam ataques.

| Sonda | Comando | Comparado |
|---|---|---|
| DNS, 53/udp | [`dns-amp-scan`](DNS-AMP-SCAN.md) | com o `dig`, não com o ampscan |
| mDNS, 5353/udp | `dns-amp-scan -mdns` | não |
| As outras 25, como NTP e SNMP | nenhum: não são DNS | |

## dns-stress

O [dns-stress](https://github.com/patrickbrandao/dns-stress) é uma ferramenta anterior do mesmo
autor (em C, 2014) para gerar alto volume de consultas contra um servidor DNS.

| Recurso | Comando | Comparado |
|---|---|---|
| Listas de domínios, prefixos, `www`, todos os tipos (`ALL`/`LEGACY`), contagem, laço contínuo e modo sem leitura | [`dns-resolver-burn`](DNS-RESOLVER-BURN.md) — reescrito em Go com zero alocações no caminho crítico, perfis de estresse (`water-torture`, `mixed-chaos`, etc.), ondas, sonda canário e `-shard` | com `dns-mock` e BIND |

## Ferramentas da web e WHOIS

O [`dns-mcp`](DNS-MCP.md) tem verificações que os outros programas não têm. Elas também funcionam sem
um agente, com `dns-mcp -call <ferramenta>`.

| Ferramenta | Comando | Comparado |
|---|---|---|
| Páginas de "saúde do domínio" | `dns_health`, `dns_overview` | não |
| Testes de SPF, DKIM, DMARC, MTA-STS e listas de bloqueio | `mail_health`, `mail_spf_test`, `mail_blocklist`, `mail_servers` | não |
| `whois`, clientes RDAP | `rdap_lookup`, `whois_lookup`, `ip_info` | não |
| `openssl s_client`, consultas ao crt.sh | `tls_check`, `cert_transparency` | não |
| `dnstwist` | `dns_lookalikes` | não |
| `ldns-walk`, `dnsrecon` por NSEC | `dns_nsec_walk`, só os primeiros nomes | não |
| Mapas de propagação | `dns_global_check`, com sondas do Globalping | não |

## O que não tem equivalente

O conjunto testa e verifica; não administra servidores nem zonas.

- **Gerar e trocar chaves, assinar zonas:** `dnssec-keygen`, `dnssec-signzone`,
  `dnssec-settime`, `dnssec-revoke`, `dnssec-importkey`, `keymgr`, `zonesigner`, `rollerd` e
  semelhantes. O resultado delas é conferido por `dns-keys` e `dns-zonecheck`.
- **Conferir o arquivo de configuração da própria ferramenta:** `named-checkconf`,
  `unbound-checkconf`, `dtconfchk`, `rollchk`. Só fazem sentido com o servidor respectivo.
- **Controlar servidores e ler seus arquivos internos:** `rndc`, `unbound-control`,
  `named-journalprint`, `named-nzd2nzf`.
- **Gráficos:** `mapper`, `drawvalmap`, `resperf-report`. Os dados saem em `-json` e `-jsonl`.
- **Protocolos e algoritmos fora da biblioteca padrão do Go:** DNS sobre QUIC, GSS-TSIG,
  SIG(0), e assinaturas DSA, GOST e Ed448.
- **Ferramentas de rede do mesmo guia que não são de DNS**, como `mtr`, `fping` e `tcpdump`.
