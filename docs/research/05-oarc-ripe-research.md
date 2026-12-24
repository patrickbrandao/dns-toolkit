# 05 — Ferramentas de teste DNS de OARC, RIPE, ICANN, IETF e implementações

Data da coleta: 2026-12-11
Escopo: ferramentas de conformidade, carga, captura, fuzzing e validação de zona ligadas a
organizações de pesquisa/operadores (DNS-OARC, RIPE NCC, ICANN/IANA, IETF/IRTF) e aos
toolkits dos principais servidores (NLnet Labs, PowerDNS, BIND, Knot, Unbound, CoreDNS).

---

## 1. Metodologia

1. Busca web em 18 consultas distintas (ferramentas DNS-OARC; compliance/DNSCheck; RIPE Atlas
   e DNSMON; name collision/ICANN; IETF hackathon/dnstest; NLnet Labs; PowerDNS; BIND;
   Knot/Unbound; CoreDNS/queryperf; DNSViz/Zonemaster; Zonecheck/DNSDoctor/DNSlint;
   validns/ldns/ZKT/OpenDNSSEC/dnssec-tools; fuzzing DNS/DNSAFL; dnspython/ZKT; TAHI;
   dnsjit/drool; DNSAFL específico).
2. Leitura de páginas primárias: dns-oarc.net (software, tools, dnsperf, dnscap, dsc,
   dnsmeter, dnstap, dnsjit, drool, dnscheck, cmdns, tahi), docs oficiais
   (PowerDNS, BIND ReadTheDocs, Knot DNS, Unbound, dnsdist, CoreDNS), GitHub/Codeberg
   dos projetos, ICANN (NCO, RST, test-root, resolver-testbed), RIPE NCC (Atlas, DNSMON),
   IETF Datatracker/wiki.
3. Regra de evidência: só afirmo licença/linguagem/atividade quando a fonte primária ou o
   repositório declararam. O que não foi possível confirmar está marcado **“(não confirmado)”**.
4. Nada foi instalado nem executado; nenhum binário foi rodado.

Limitações: páginas de repositório no GitHub sofrem rate-limit (API 429 em uma consulta);
alguns projetos antigos só têm documentação em man pages de distribuição; “DNSAFL” não foi
localizado como projeto canônico (ver §10).

---

## 2. Como ler as tabelas

- **Categoria**: conformidade · carga/benchmark · captura/telemetria · replay · fuzzing ·
  validação de zona/DNSSEC · harness/biblioteca de teste.
- **Tipo**: CLI, biblioteca, serviço web, suíte, corpus, especificação.
- **Transportes**: UDP, TCP, DoT (853/TLS), DoH (HTTPS), DoQ (QUIC), XFR.
- **Relevância para `dnscompliance`**: Alta = referência direta de comportamento, casos de
  teste ou padrão de transporte que o projeto deveria cobrir; Média = útil para
  observabilidade/geração de carga ou comparação; Baixa = domínio adjacente (assinatura,
  Windows, legado).
- `dnscompliance` (contexto): Go stdlib, codec próprio em `internal/dnsmsg`, checa
  UDP/TCP/DoT/DoH, EDNS, sweep de RRs, respostas negativas, DNSSEC e segurança; resultados
  PASS/FAIL/WARN/INFO/SKIP com `Required` e `RFC`.

---

## 3. DNS-OARC e operadores

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **dnsperf** (+ resperf) | DNS-OARC (ex-Nominum/Akamai) | carga/benchmark | CLI | Apache-2.0 · C | UDP, TCP, DoT, DoH | latência/throughput, self-pacing, múltiplas threads, latência por query; resperf sobe taxa para simular cache | 1035, 7766, 7858, 8484 | https://www.dns-oarc.net/tools/dnsperf | ativo — 2.16.0 (ago/2026) | Alta (modelo de carga e medição) |
| **flamethrower** (`flame`) | DNS-OARC / NS1 | carga + funcional | CLI | Apache-2.0 · C++20 (libuv, ldns, gnutls, nghttp2) | UDP, TCP, DoT, DoH (GET/POST) | geradores de query, rate-limit, QPS em onda, métricas JSON por sender, stress | 1035, 7766, 7858, 8484 | https://github.com/DNS-OARC/flamethrower | ativo — 134 commits, releases recentes | Alta (transports + geração modular) |
| **dnscap** | DNS-OARC | captura | CLI | BSD (política OARC) · C | UDP, TCP, IP fragments (pcap) | captura seletiva de tráfego DNS, filtros por IP/porta, plugins, DITL | 1035 (wire) | https://www.dns-oarc.net/tools/dnscap | ativo | Média (observabilidade/PCAP de referência) |
| **DSC** (DNS Statistics Collector) | DNS-OARC | captura/telemetria | CLI + collector | BSD · Go (2.x) | UDP/TCP; entrada por dnstap | agrega estatísticas de servidores ocupados, exporta para InfluxDB/Grafana | 1035, dnstap | https://www.dns-oarc.net/tools/dsc | ativo — 2.16.1 (jul/2026) | Média (métricas; não conformidade) |
| **dnsjit** | DNS-OARC | captura/parse/replay | engine Lua+C | GPL-3.0 · C + Lua | PCAP, UDP/TCP, replay | parsing de mensagens **não conformes**, filtros, replay, estatística | 1035 (wire) | https://www.dns-oarc.net/tools/dnsjit | ativo | Média-Alta (robustez de parser) |
| **drool** | DNS-OARC | replay | CLI | BSD · Lua (sobre dnsjit) | UDP, TCP a partir de PCAP | replay com controle de timing/threads; modo respdiff | 1035 | https://www.dns-oarc.net/tools/drool | **descontinuado** | Média (replay realista) |
| **dnsmeter** | DNS-OARC | carga | CLI | (não confirmado) · C | UDP (+PCAP) | gera queries, passos de carga, spoof de origem, RTT, % DNSSEC; ~900k pps | 1035, 4034/4035 (DNSSEC) | https://www.dns-oarc.net/tools/dnsmeter | **descontinuado** | Média (referência histórica de carga UDP) |
| **packetq** | DNS-OARC | análise de captura | CLI | BSD (política OARC) · C | PCAP | SQL sobre PCAP (inclui DNS) | — | https://www.dns-oarc.net/tools/packetq | ativo | Baixa-Média |
| **validns** | DNS-OARC (ex-Anton Berezin) | validação de zona/DNSSEC | CLI | BSD-2-Clause · C | arquivo de zona | parsing, consistência, RRSIG, NSEC/NSEC3, políticas (`-p all`) | 1035, 4033–4035, 5155, 8976 | https://codeberg.org/DNS-OARC/validns | ativo — 0.11.x (2026) | Alta (semântica de zona; útil como oráculo) |
| **DNSCheck** | .SE / DNS-OARC (histórico) | conformidade | CLI + web | (não confirmado) · Perl | UDP/TCP | qualidade de delegação; arquitetura extensível de módulos | 1035 e série DNSSEC | https://www.dns-oarc.net/tools/dnscheck | legado (sucedido por Zonemaster) | Média (ancestral do Zonemaster) |
| **Check My DNS** (`cmdns`) | DNS-OARC | conformidade de resolver | serviço + `cmdns-cli` | (não confirmado) · Go | UDP, TCP, DoT (853) | zonas delegadas dinâmicas; IPv6, TCP, RPKI, QNAME minimisation, EDNS; traço completo | 7816, 6891, 7858 | https://cmdns.dns-oarc.net/ · https://codeberg.org/DNS-OARC/cmdns-cli | ativo (v3) | Alta (modelo de “sondar features do resolver”) |
| **TAHI DNS** | TAHI Project (catálogo OARC) | conformidade de cliente | suíte | (não confirmado) · Perl/C | IPv6, UDP/TCP | conformidade de **cliente/resolvedor** DNS (não servidor) | 1035, 3596 etc. | http://tahi.org/dns | legado | Baixa-Média |
| **ednscomp** (histórico) | ISC | conformidade EDNS | serviço web | (não confirmado) | UDP/TCP | negociação EDNS, versão desconhecida, opções/flags desconhecidas, BADVERS; achados incorporados ao DNSViz 0.4.0-beta4 | 6891, 2671 | https://ednscomp.isc.org (histórico) | encerrado | Alta (checklist EDNS reaproveitável) |

Observações DNS-OARC:
- dnsperf e flamethrower são as duas referências práticas para **transportes modernos**;
  flamethrower é o único do grupo com DoH GET **e** POST documentado no README.
- `dumdumd` (OARC) é um “servidor” que descarta/reflete UDP/TCP/DoT/DoH — útil para
  validar taxas e metodologia de medição, não para conformidade.
- A política de licença do OARC (GPL/AGPL/LGPL para ferramentas públicas; MPL-2.0 para
  membros) explica a mistura GPL-3 (dnsjit) e BSD (DSC/dnscap/drool).
- `dnsmeter` e `drool` estão oficialmente descontinuados; não usá-los como base nova.

---

## 4. RIPE NCC

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **RIPE Atlas — DNS measurements** | RIPE NCC | medição ativa | rede de sondas + API | serviço (dados sob termos RIPE) | UDP (IPv4/IPv6) | tipos de query, RD, DO, CD, NSID, EDNS payload, retries, `qbuf`/`abuf` | 1035, 3225, 4035, 5001, 2671 | https://atlas.ripe.net/docs/getting-started/user-defined-measurements | ativo | Média-Alta (matriz de parâmetros DNS) |
| **DNSMON** | RIPE NCC | monitoramento | serviço + widget | GPL-3.0 · JS | UDP, TCP | qualidade de root/TLD servers a partir de anchors; histórico; IPv4/IPv6 | 1035, 7766 | https://atlas.ripe.net/dnsmon · https://github.com/RIPE-NCC/dnsmon | ativo | Média (baseline operacional) |
| **ripe-atlas-tools** (`ripe-atlas`) | RIPE NCC | medição ativa | CLI | GPL-3.0 · Python | UDP (DNS), TLS (sslcert) | criar/consultar medições; opções DNS (`--query-type`, `--set-do-bit`, `--set-nsid-bit`, `--udp-payload-size`) | 1035, 3225, 5001, 2671 | https://github.com/RIPE-NCC/ripe-atlas-tools | ativo | Média (automação de sondagens) |
| **ripe-atlas-dns-tools** | Quad9DNS (não RIPE) | comparação de medições | scripts | MIT · Python | via Atlas | compara dois measurement IDs, latência lado a lado, NSID/POP, scrape Prometheus | — | https://github.com/Quad9DNS/ripe-atlas-dns-tools | ativo | Baixa-Média |
| **ripeatlas** (bindings Go) | DNS-OARC | biblioteca | lib | (não confirmado) · Go | via API Atlas | acesso à API Atlas a partir de Go | — | https://codeberg.org/DNS-OARC/ripeatlas | manutenção apenas | Baixa |

Observações RIPE:
- O valor para `dnscompliance` não é o código, e sim a **matriz de parâmetros** de uma
  medição DNS (DO/CD/NSID/payload/retry/transport) — bom checklist para flags de query.
- DNSMON mede disponibilidade/latência, não conformidade; não substitui teste RFC.
- RIPE Atlas não oferece DoT/DoH como tipo de medição DNS (o tipo TLS é certificado);
  para transporte cifrado a referência prática segue sendo dnsperf/flamethrower/kdig.

---

## 5. ICANN / IANA

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **Name Collision Observatory (NCO)** | ICANN | risco de colisão | serviço web | proprietário/serviço | — | magnitude DNS (1–10) de strings TLD via root servers, Cloudflare e QAX; dados até 365 dias | 1035, 5890 | https://newgtldprogram-nco.icann.org/ | ativo (lançado fev/2026) | Baixa (dados, não protocolo) |
| **RST v2.0 — Registry System Testing** | ICANN GDS | conformidade | especificação + API | spec pública (licença não confirmada) | UDP, TCP; multi-vantage point | suíte DNS/DNSSEC derivada do Zonemaster (`dns-*`); anycast exige resposta idêntica em todos os vantage points | 1035, 7766, 6891, 4033–4035 | https://icann.github.io/rst-test-specs | ativo — v2026.07 | **Alta** (catálogo de casos e critérios de aprovação) |
| **test-root** (`make_test_root.py`) | ICANN | harness de root | script | (não confirmado) · Python + BIND utils | arquivo/servidor BIND | cria root de teste com N ZSKs, trust anchor errado, rollover KSK; testa priming de resolvedores | 4033–4035, 5011 | https://github.com/icann/test-root | baixa atividade (2017–) | Média (fault injection de DNSSEC) |
| **resolver-testbed** | ICANN | harness de resolvedores | testbed | (não confirmado) | UDP/TCP | subir vários resolvedores e observar priming, validação DNSSEC, respostas | 1035, 4035 | https://github.com/icann/resolver-testbed | baixa atividade | Média (metodologia) |
| **zonecheck** (icann-dns) | ICANN DNS | validação de zona | CLI | Apache-2.0 · Python (dnspython) | consultas a masters | compara zonefiles com masters, serial lag, fatos Puppet | 1035 | https://github.com/icann-dns/zonecheck | ativo | Baixa-Média |
| **L-root / ferramentas do operator** | ICANN | operação | — | — | — | não há suíte pública específica do L-root localizada; a prática documentada é uso de dnsperf/dnstap/dig | — | — | — | (não confirmado) |

Observações ICANN:
- O RST é o artefato mais reaproveitável: casos `dns-connectivity01/02/03`,
  `dns-nameserver09` (QNAME case), `10` (EDNS versão indefinida), `11` (OPTION-CODE
  desconhecida), `12` (flags desconhecidas), `13` (truncamento em EDNS), além de
  address/consistency/delegation/syntax/zone. Ele mapeia 1:1 para IDs do Zonemaster
  (removendo o prefixo `dns-`).
- Critério de aprovação: ERROR/CRITICAL do Zonemaster ⇒ falha; INFO/NOTICE/WARNING não.
  Isso dialoga com a distinção PASS/FAIL/WARN/INFO/SKIP do `dnscompliance`.
- NCO é sobre colisão de nomes (política de gTLD), não sobre conformidade de protocolo.

---

## 6. IETF / IRTF e harnesses de teste

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **dns-test** (+ `conformance-tests`) | ferrous-systems → hickory-dns | harness/conformidade | lib Rust + Docker | Apache-2.0/MIT · Rust | UDP/TCP (rede efêmera isolada) | cada teste em rede isolada sem Internet; DNSSEC, cenários de resolvedor; organização por RFC/seção | 4035 e outros | https://github.com/hickory-dns/hickory-dns (ex-ferrous-systems/dnssec-tests) | merge em hickory (2024) | **Alta** (design de harness offline, por seção de RFC) |
| **dnstest** (dnsimple) | DNSimple | conformidade de servidor autoritativo | app Erlang | MIT · Erlang | UDP/TCP | regressão derivada da suíte do PowerDNS 3; testes nomeados por átomo | 1035 e extensões | https://github.com/dnsimple/dnstest | baixa atividade | Média (ideia de suíte nomeada) |
| **dnstest** (pacote CoreDNS) | CoreDNS | harness de unidade | lib Go | Apache-2.0 · Go | em processo | `Recorder`, `MultiRecorder`, `Server` em porta efêmera para testes end-to-end | 1035 | https://pkg.go.dev/github.com/coredns/coredns/plugin/pkg/dnstest | ativo | Média (padrão Go para testes sem rede) |
| **deckard** | CZ-NIC | harness | CLI | (não confirmado) · (não confirmado) | UDP/TCP simulados | rede controlada, intercepta e responde, simula falhas e **fake time** para DNSSEC | 1035, 4035 | https://github.com/CZ-NIC/deckard | ativo | Alta (fault injection determinístico) |
| **dns-test-cli** (`dnstest`) | yt1988 | benchmark de resolvedores | CLI | MIT · Go | UDP, TCP, DoT, DoH, DoQ | mede mediana/p90 de 33 resolvedores, DNSSEC (dnssec-failed.org/AD), ECS, NXDOMAIN rewriting | 1035, 7858, 8484, 9250 | https://github.com/yt1988/dns-test-cli | novo (nov/2026) | Média (matriz de transportes e verificações de resolver) |
| **Hackathon DNS (IETF 121–124)** | IETF | interop | projetos | variada | variados | DELEG, OTS/EDNS transport signaling, CHAIN, HSYNC, PQC-DNSSEC, caches (poisonlicious) | drafts + RFCs | https://wiki.ietf.org/en/meeting/124/hackathon | ativo | Média (antecipação de extensões) |
| **AIORI-IMN PDM (IETF 122)** | AIORI/IIFON | medição de performance | testbed | (não confirmado) · Python/Scapy | IPv6 | RFC 8250 PDM como métrica de latência de servidores DNS; usa dnsperf como carga | 8250 | https://datatracker.ietf.org/doc/rfc8250/ | experimental | Baixa-Média |
| **TAHI / v6eval** | TAHI/ipv6ready | conformidade de cliente | suíte | (não confirmado) | IPv6 | conformidade de implementações de cliente DNS | 1035 | http://tahidns.org/ | legado | Baixa |

Observações IETF:
- Não existe um “dns-test” único do IETF; o nome designa (a) o framework Rust do
  hickory/ferrous, (b) o app Erlang do DNSimple, (c) o pacote Go do CoreDNS. Citar sempre
  com o namespace do repositório para evitar ambiguidade.
- O padrão mais valioso é o do `dns-test` Rust: **testes sem Internet**, rede efêmera por
  caso, e nomes de módulo espelhando RFC/seção. É diretamente análogo ao `internal/mockdns`
  do `dnscompliance`.
- Hackathons produzem código descartável, mas são um radar de EDNS/transports novos
  (OTS option, DELEG, multi-QTYPE).

---

## 7. Implementações e toolkits de servidor

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **dnstap** | dnstap project (Robert Edmonds et al.) | telemetria | formato + lib + CLI | (não confirmado; schema Protobuf) | unix socket, TCP, TLS | log binário estruturado de mensagens DNS; AUTH/CLIENT/RESOLVER/FORWARDER query/response | — | https://dnstap.info/ | ativo; suportado por BIND, Unbound, Knot, NSD, CoreDNS, dnsdist, PowerDNS | Média-Alta (observabilidade por mensagem) |
| **drill** (ldns) | NLnet Labs | diagnóstico | CLI | BSD-3-Clause · C | UDP, TCP, EDNS | query, trace de delegação, validação DNSSEC, `-S` chase, dump hex | 1035, 4033–4035, 5155 | https://github.com/NLnetLabs/ldns | mantido | Alta (implementação independente de referência) |
| **dnswasher** | PowerDNS | privacidade de captura | CLI | GPL-2.0 · C++ | PCAP | anonimiza IPs em PCAP mantendo consistência | — | https://doc.powerdns.com/authoritative/manpages/dnswasher.1.html | mantido | Baixa (privacidade de corpus) |
| **dnst** | NLnet Labs | administração de zona | CLI (Rust) | BSD-3? (não confirmado) · Rust | — | substitui `ldns-keygen/signzone/notify/update` | 4033–4035, 2136 | https://github.com/NLnetLabs/dnst | ativo (2024+) | Baixa-Média |
| **dnsi** | NLnet Labs | diagnóstico | CLI | (não confirmado) · Rust | UDP/TCP/DoT/DoH? | alternativa moderna a dig/drill | 1035 | https://github.com/NLnetLabs/dnsi | ativo | Média |
| **dnsreplay** | PowerDNS | replay | CLI | GPL-2.0 · C++ | UDP/TCP via PCAP | reexecuta PCAP, compara respostas (match/better/worse), ECS, speedup | 1035, 7871 (ECS) | https://docs.powerdns.com/authoritative/manpages/dnsreplay.1.html | mantido | Alta (comparação de respostas, não só carga) |
| **dnsscope** | PowerDNS | análise de captura | CLI | GPL-2.0 · C++ | PCAP | histogramas de latência, servfail tree, load stats, filtros | 1035 | https://docs.powerdns.com/authoritative/manpages/dnsscope.1.html | mantido | Média |
| **dnsdist** | PowerDNS | LB/DoS + testes | daemon | GPL-2.0 · C++/Lua/YAML | UDP, TCP, DoT, DoH, DoQ | balanceamento, regras, spoof, QPS, dnstap, console | 1035, 7858, 8484 | https://www.dnsdist.org/ | ativo — 2.x | Média (fault injection e proxy de teste) |
| **pdnsutil** | PowerDNS | DNSSEC/zone admin | CLI | GPL-2.0 · C++ | backend DB | `zone check`, chaves, assinatura, import/export | 4033–4035, 5155 | https://docs.powerdns.com/authoritative/manpages/pdnsutil.1.html | ativo — 5.1.x | Média (`zone check` como oráculo) |
| **dig** | ISC | diagnóstico | CLI | MPL-2.0 · C | UDP, TCP, DoT (`+tls`), EDNS | query completa, flags, EDNS, TSIG, DNSSEC (`+dnssec`), `+trace` | 1035, 6891, 4034/4035 | https://bind9.readthedocs.io/ | ativo — 9.20/9.21 | **Alta** (referência de flags e formato) |
| **delv** | ISC | validação DNSSEC | CLI | MPL-2.0 · C | UDP/TCP | valida com o mesmo validador do `named`; `+rtrace`, `+vtrace`, `+multi`, `+yaml` | 4033–4035, 4431, 5074, 5155 | https://bind9.readthedocs.io/en/latest/manpages.html | ativo | **Alta** (oráculo de validação) |
| **dnssec-verify** | ISC | validação de zona | CLI | MPL-2.0 · C | arquivo/jornal | zona totalmente assinada por algoritmo, cadeia NSEC/NSEC3 completa | 4033–4035, 5155 | https://bind9.readthedocs.io/en/latest/manpages.html | ativo | Alta (semântica DNSSEC de zona) |
| **queryperf** | ISC (contrib) | carga | CLI | MPL-2.0 · C | UDP, TCP | QPS máximo, RTT, histograma, EDNS/DO, rcode | 1035, 6891 | https://gitlab.isc.org/isc-projects/bind9 (contrib/queryperf) | legado (presente até ~9.12; não empacotado nas séries novas) | Média (baseline simples) |
| **kdig** | CZ-NIC / Knot DNS | diagnóstico | CLI | GPL-3.0 · C | UDP, TCP, DoT, DoH, DoQ, XFR | query avançada, EDNS, NSID, DNSSEC, AXFR/IXFR, NOTIFY, socket unix | 1035, 7858, 8484, 9250, 5936/1995 | https://www.knot-dns.cz/docs/latest/html/man_kdig.html | ativo — 3.6/3.7dev | **Alta** (maior cobertura de transportes) |
| **kzonecheck** | CZ-NIC | validação de zona | CLI | GPL-3.0 · C | arquivo | sintaxe + checagens semânticas do servidor; DNSSEC e ZONEMD | 1035, 4035, 5155, 8976 | https://www.knot-dns.cz/docs/latest/html/man_kzonecheck.html | ativo | Alta |
| **knotc** | CZ-NIC | controle/telemetria | CLI | GPL-3.0 · C | socket unix | status, reload, `stats` por módulo, zone events, confdb | — | https://www.knot-dns.cz/docs/latest/html/man_knotc.html | ativo | Baixa-Média |
| **kxdpgun** | CZ-NIC | carga | CLI | GPL-3.0 · C | UDP, TCP, DoT, DoH, DoQ | altíssimo throughput (XDP), DoS e benchmark | 1035, 7858, 8484, 9250 | https://www.knot-dns.cz/docs/latest/html/man_kxdpgun.html | ativo | Média (referência de carga extrema) |
| **unbound-host** | NLnet Labs | diagnóstico DNSSEC | CLI | BSD-3-Clause · C | UDP/TCP | resolve com validador do Unbound; `-v` mostra secure/insecure/bogus | 4033–4035 | https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-host.html | ativo | Alta (classificação de validação) |
| **unbound-control** | NLnet Labs | controle/telemetria | CLI | BSD-3-Clause · C | TLS (control) | start/stop/reload, stats, flush, lookup, list | — | https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html | ativo — 1.25 | Baixa-Média |
| **CoreDNS (plugins)** | CoreDNS | servidor extensível | daemon | Apache-2.0 · Go | UDP, TCP, DoT, DoH, gRPC | `dnssec` (assinatura on-the-fly, NSEC black lies), `erratic` (falhas propositais), `any`, `autopath`, `dnstap`, `whoami` | 1035, 4035, 5155, 8484 | https://coredns.io/plugins/ | ativo — 1.15 | Média-Alta (`erratic` é fault injector útil) |

Observações implementações:
- `dig`, `delv`, `drill`, `kdig`, `unbound-host` formam um conjunto de **oráculos
  independentes**: divergência entre eles é sinal de bug de protocolo (ou de premissa).
- `kdig` é o cliente com a maior matriz de transportes (UDP/TCP/DoT/DoH/DoQ/XFR);
  `delv` é o melhor oráculo de validação DNSSEC; `unbound-host -v` dá o veredito
  secure/insecure/bogus em uma linha.
- `dnsreplay` e `drool` são os únicos do grupo que comparam **resposta original vs.
  resposta reexecutada**; é um modelo que o `dnscompliance` poderia adotar para
  regressão (golden PCAP → diff semântico).

---

## 8. Validadores de zona / DNSSEC (legado e atual)

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **Zonemaster** | .SE + AFNIC | conformidade de delegação | suíte (Engine/CLI/Backend/GUI) | BSD-2-Clause · Perl (+LDNS) | UDP, TCP, IPv4/IPv6, DNSSEC | Address, Basic, Connectivity, Consistency, Delegation, DNSSEC, Nameserver, Syntax, Zone | 1035, 7766, 4033–4035, 5155, 6891 | https://github.com/zonemaster/zonemaster | ativo | **Alta** (referência de taxonomia de testes) |
| **Gonemaster** | Patrik Wallström (DNS-OARC) | conformidade | CLI | BSD-2-Clause · Go | UDP/TCP | reimplementação Go do engine Zonemaster + casos extras (DNSSEC19–21, NS16, Zone12–14) | idem | https://codeberg.org/pawal/gonemaster | novo (jan/2026) | **Alta** (prova que o modelo é portável para Go) |
| **DNSViz** | Sandia / Casey Deccio | análise + visualização | suíte Python | GPL-2.0 · Python | UDP, TCP, (DoT/DoH via transporte) | `probe`→`grok`→`graph`/`print`; grafo de autoridade, validação DNSSEC, EDNS, cookies, status | 4033–4035, 5155, 6891, 7873 | https://github.com/dnsviz/dnsviz | ativo | **Alta** (arquitetura probe/assess e checks EDNS) |
| **Zonecheck** | AFNIC | conformidade de zona | CLI + web | GPL (ou MIT-like por acordo) · Ruby | UDP, TCP, IPv4/IPv6, DNSSEC | configuração de zona antes da delegação; perfis (`.fr`, reverse, RFC) | 1033–1035, 4035 | http://zonecheck.eu/ | legado (sucedido por Zonemaster) | Média (histórico; ideia de perfis) |
| **DNSDoctor** | AFNIC / dnsdoctor.org | conformidade de zona | CLI/GUI/CGI | (não confirmado) · Ruby | UDP/TCP, IPv6 | misconfigurações/inconsistências de zona; batch, multithread, testes selecionáveis | 1033–1035 | http://dnsdoctor.org/ | legado (port FreeBSD parado em 2013) | Baixa-Média |
| **DNSlint** | Microsoft | diagnóstico Windows | CLI | proprietário | UDP/TCP | lame delegation, registros AD, `/ql` em lote; relatório HTML | 1035 | https://support.microsoft.com/en-us/troubleshoot/windows-server/networking/description-dnslint-utility | descontinuado | Baixa (referência de relatório) |
| **dnssec-tools** (`donuts`, `zonesigner`, `rollerd`, `libval`) | SPARTA/DHS → comunidade | DNSSEC + lint | suíte | BSD · Perl/C | — | `donuts` = lint de zona DNSSEC; `validate` mostra sequência de validação; `rollerd` faz rollover | 4033–4035, 4641, 5011 | https://github.com/DNSSEC-Tools/DNSSEC-Tools | legado (2.2.3) | Média (`donuts` como lint) |
| **ldns-verify-zone** | NLnet Labs | validação DNSSEC | CLI | BSD-3-Clause · C | arquivo | RRSIG vs DNSKEY do apex, NSEC/NSEC3 por nome, ZONEMD, `-S` chase, `-p` amostragem | 4033–4035, 5155, 8976 | https://manpages.debian.org/testing/ldnsutils/ldns-verify-zone.1.en.html | ativo | **Alta** (usado como verificador no NSD) |
| **ZKT** (Zone Key Tool) | Holger Zuleger / comunidade | gestão de chaves + assinatura | CLI | (não confirmado) · C | arquivo | `zkt-conf/ls/keyman/signer`; rollover ZSK/KSK, agendamento, wrapper de dnssec-keygen/signzone | 4641, 5011 | https://www.hznet.de/dns/zkt | legado | Baixa (assinatura, não teste) |
| **OpenDNSSEC** | OpenDNSSEC project | assinatura DNSSEC | daemon | BSD · C/C++ | arquivo/AXFR | assinatura automática, políticas, HSM/PKCS#11, rollover | 4033–4035, 4641, 5011 | https://github.com/opendnssec/opendnssec | **EOL out/2025** (sucessor: Cascade/NLnet Labs) | Baixa (não é testador) |
| **NSD zone verification** | NLnet Labs | validação em trânsito | recurso do servidor | BSD-3-Clause · C | AXFR/IXFR | executa verificador externo (`ldns-verify-zone`, `validns`, `drill`) antes de publicar; rejeita zona inválida | 4035, 8976 | https://nsd.docs.nlnetlabs.nl/en/latest/running/zone-verification.html | ativo (4.6+) | Média-Alta (padrão “bump-in-the-wire”) |
| **Cascade** | NLnet Labs | assinatura DNSSEC | daemon | BSD-3-Clause · Rust | — | sucessor do OpenDNSSEC; assinatura com defaults sensatos | 4033–4035 | https://github.com/NLnetLabs/cascade | ativo | Baixa |
| **YAZVS** | Verisign Labs | validação DNSSEC | script | GPL-2.0 · Perl | arquivo | RRSIG/DNSKEY, NSEC/NSEC3, DS↔KSK, diff com zona publicada | 4033–4035 | http://yazvs.verisignlabs.com/ | legado | Baixa-Média |

Observações validação:
- Há duas famílias: **validar arquivo antes de publicar** (`named-checkzone`,
  `dnssec-verify`, `ldns-verify-zone`, `validns`, `kzonecheck`, `donuts`) e **validar a
  delegação publicada** (Zonemaster, DNSViz, Zonecheck, DNSDoctor). O `dnscompliance`
  está na segunda família.
- `ldns-verify-zone` é o verificador mais interoperável (usado dentro do NSD); `validns`
  é o mais estrito em políticas, mas o próprio README avisa que pode reprovar zonas válidas.
- Zonemaster é o único com **especificação pública de casos** (documento por caso), o que
  o torna o melhor catálogo para derivar checks; Gonemaster mostra que a implementação
  em Go é viável (mas usa rede, ao contrário do `dnscompliance`).

---

## 9. Bibliotecas e fuzzing

| Ferramenta | Mantenedor | Categoria | Tipo | Licença / Linguagem | Transportes | O que testa | RFCs | URL | Atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|---|
| **dnspython** | Bob Halley e contribuidores | biblioteca | lib | ISC · Python | UDP, TCP, DoT, DoH, DoQ (conforme módulos) | `dns.message` (parse/serialize, EDNS, TSIG), `dns.zone` (leitura), `dns.dnssec` (validate/sign) | 1035, 6891, 4034/4035 | https://dnspython.readthedocs.io/ | ativo — 2.9.x | Média (oráculo rápido e “segunda opinião”) |
| **scapy** (`scapy.layers.dns`) | secdev | fuzzing/artesanato | lib | GPL-2.0 · Python | UDP, TCP, raw | `fuzz(DNS())` randomiza campos; construção/parse de pacotes; base de contribuições PDM | 1035 | https://scapy.net/ | ativo | Média (geração de pacotes malformados) |
| **boofuzz** | jtpereyda | fuzzing | framework | GPL-2.0 · Python | TCP/UDP (via sessão) | DSL de blocos, detecção de crash, `-P DNS` no `boo` CLI, web UI | — | https://github.com/jtpereyda/boofuzz | ativo | Média (fuzzing stateful de servidor) |
| **AFL++** | AFL++ team | fuzzing | fuzzer | Apache-2.0 · C | arquivo/ socket | cobertura greybox; alvos DNS (Knot `tests-fuzz`, BIND no OSS-Fuzz) | — | https://github.com/AFLplusplus/AFLplusplus | ativo | Média (parser de wire) |
| **CZ-NIC/dns-fuzzing** | CZ-NIC | corpus | seeds | (não confirmado) | — | corpus único para AFL do parser do Knot DNS | 1035 | https://github.com/CZ-NIC/dns-fuzzing | baixa atividade | Média (corpus reutilizável) |
| **dns-fuzz-server** | sischkg | fuzzing de resolvedor | ferramenta | MIT · (C?) | UDP | responde mensagens forjadas a resolvedores full-service (BIND, Unbound, PowerDNS, Knot) | 1035 | https://github.com/sischkg/dns-fuzz-server | ativo | Média |
| **ResolverFuzz** | grupo acadêmico (USENIX Sec 2024) | fuzzing | research tool | MIT · (não confirmado) | UDP | fuzzing query-response com PCFG + mutação; 23 vulns/15 CVEs | 1035 | https://github.com/ResolverFuzz/ResolverFuzz | pesquisa (2024) | Baixa-Média (metodologia) |
| **ResolFuzz** | dns-differential-fuzzing | fuzzing diferencial | research tool | (não confirmado) · Rust | UDP/TCP | fuzzing diferencial de resolvedores com cobertura | 1035 | https://github.com/dns-differential-fuzzing/dns-differential-fuzzing | pesquisa (2023) | Baixa |
| **SnapFuzz** | pesquisa (ISSTA'22) | fuzzing | research tool | (não confirmado) | sockets | reescreve binário para fuzzing assíncrono; avaliado em dnsmasq | — | https://github.com/andronat/SnapFuzz | pesquisa | Baixa |
| **“DNSAFL”** | — | — | — | — | — | **não localizado** projeto canônico com esse nome; ver §10 | — | — | — | — |

Observações fuzzing:
- Para um projeto que **não pode adicionar dependências**, o reaproveitamento realista é o
  *corpus* (CZ-NIC/dns-fuzzing) e as técnicas (gramática + mutação, fuzzing stateful de
  query/response), não as ferramentas.
- `dnscompliance` já tem a invariante “sem panic em pacote malformado” (limite de 64 jumps
  de compressão, validação de tamanhos). Um harness de fuzz em Go (`testing.F` +
  `go test -fuzz`) sobre `internal/dnsmsg` fecharia o ciclo sem dependências externas.
- Fuzzers orientados a CVE (ResolverFuzz/ResolFuzz) miram **resolvedores**; o alvo do
  `dnscompliance` é o servidor autoritativo, então o valor é metodológico.

---

## 10. Lacunas e itens “não confirmados”

1. **“DNSAFL”**: 18 buscas não retornaram repositório canônico com esse nome. O que existe
   e foi confirmado: corpus `CZ-NIC/dns-fuzzing` (AFL), `tests-fuzz` do Knot, alvos BIND
   no OSS-Fuzz, `dns-fuzz-server` e os fuzzers acadêmicos. Tratar “DNSAFL” como nome
   informal/ambíguo.
2. **Ferramentas específicas do L-root**: não há suíte pública própria localizada; a
   operação usa utilitários padrão (dnsperf, dnstap, dig). Marcar como não confirmado.
3. **Licenças não confirmadas**: dnscap/dnsmeter/packetq (política OARC), dnstap, ZKT,
   DNSDoctor, TAHI, deckard, ICANN test-root/resolver-testbed, DNSSEC-Tools (BSD
   “modificado”), Gonemaster (BSD-2 declarado na apresentação), `dnsi`.
4. **queryperf**: existe em `contrib/` de BIND até ~9.12; nas séries 9.18/9.20/9.21 não é
   instalado por padrão. Não confundir com `kdig`/`kxdpgun`.
5. **Atividade**: datas de release citadas vêm das páginas oficiais na data da coleta
   (dez/2026); “ativo” significa release/commit no último ano, não garantia de suporte.

---

## 11. O que o `dnscompliance` pode reaproveitar (síntese)

| Necessidade | Melhor referência | Como adaptar |
|---|---|---|
| Catálogo de casos de conformidade | Zonemaster + ICANN RST | mapear `dns-*` para `Result` com `Group`/`RFC`; adotar ERROR/CRITICAL→FAIL e WARNING→WARN |
| Flags/EDNS de query | RIPE Atlas (matriz) + ednscomp + RST `nameserver10–13` | ampliar `querySpec` com DO/CD/NSID/payload/versão EDNS e caso de OPTION-CODE desconhecida |
| Transportes cifrados | dnsperf, flamethrower, kdig | manter DoT/DoH e adicionar casos de GET/POST e ALPN/SNI |
| Comparação de respostas | dnsreplay, drool respdiff, DNSViz grok | modo “golden PCAP → diff semântico” (rcode, flags, RRsets, TTL, ordem) |
| Observabilidade | dnstap, dnscap, DSC | exportar resultado por query (JSON) e permitir captura PCAP opcional |
| Robustez de parser | dnsjit, CZ-NIC corpus, `dns-test` Rust | fuzz `internal/dnsmsg` com `go test -fuzz` e corpus local |
| Fault injection | CoreDNS `erratic`, deckard, ICANN test-root | mock com modos: drop, truncar, BADVERS, NSEC errado, trust anchor errado |
| Validação de zona (fora de escopo) | validns, ldns-verify-zone, kzonecheck | não duplicar; documentar que o projeto testa o **servidor**, não o arquivo |

---

## 12. Fontes (acesso em 2026-12-11)

1. DNS-OARC — Software Tools. https://www.dns-oarc.net/oarc/software
2. DNS-OARC — dnsperf. https://www.dns-oarc.net/tools/dnsperf
3. DNS-OARC — flamethrower (README/licença). https://github.com/DNS-OARC/flamethrower
4. DNS-OARC — dnscap. https://www.dns-oarc.net/tools/dnscap
5. DNS-OARC — DSC. https://www.dns-oarc.net/tools/dsc
6. DNS-OARC — dnsmeter. https://www.dns-oarc.net/tools/dnsmeter
7. DNS-OARC — dnsjit. https://www.dns-oarc.net/tools/dnsjit ; https://codeberg.org/DNS-OARC/dnsjit
8. DNS-OARC — drool. https://www.dns-oarc.net/tools/drool
9. DNS-OARC — DNSCheck. https://www.dns-oarc.net/tools/dnscheck
10. DNS-OARC — Check My DNS. https://www.dns-oarc.net/oarc/services/cmdns ; https://cmdns.dns-oarc.net/about.html
11. DNS-OARC — Tools Catalog (TAHI, YAZVS, Zonemaster, DNSViz). https://www.dns-oarc.net/oarc/tools
12. DNS-OARC — pacotes e política de licença. https://dev.dns-oarc.net/packages
13. DNS-OARC — validns. https://codeberg.org/DNS-OARC/validns
14. ISC — DNS-OARC EDNS Compliance (slides). https://www.isc.org/docs/DNS-OARC-EDNS-Compliance.pdf
15. ISC — DNS Tools. https://www.isc.org/dns-tools
16. ISC — Benchmarking 101 (tabela comparativa dnsperf/flamethrower/kxdpgun/shotgun). https://www.isc.org/docs/2024-oarc42-spacek.pdf
17. RIPE NCC — RIPE Atlas user-defined measurements. https://atlas.ripe.net/docs/getting-started/user-defined-measurements
18. RIPE NCC — DNSMON. https://atlas.ripe.net/dnsmon ; https://atlas.ripe.net/dnsmon/about ; https://github.com/RIPE-NCC/dnsmon
19. RIPE NCC — ripe-atlas-tools. https://github.com/RIPE-NCC/ripe-atlas-tools ; https://ripe-atlas-tools.readthedocs.io/en/latest/use.html
20. Quad9 — ripe-atlas-dns-tools. https://github.com/Quad9DNS/ripe-atlas-dns-tools
21. ICANN — Name Collision Observatory. https://newgtldprogram-nco.icann.org/ ; https://www.icann.org/nco-help
22. ICANN — RST Test Specifications. https://icann.github.io/rst-test-specs ; https://github.com/icann/rst-test-specs ; PDF v3.1.2024086
23. ICANN — test-root. https://github.com/icann/test-root
24. ICANN — resolver-testbed. https://github.com/icann/resolver-testbed
25. ICANN — Technical Check Evolution (IANA). http://www.icann.org/en/system/files/files/presentation-technical-check-evolution-17nov22-en.pdf
26. ICANN — NCAP Study Two. https://www.icann.org/en/system/files/files/ncap-study-2-report-05apr24-en.pdf
27. IETF — hackathon DNS IETF 123. https://datatracker.ietf.org/meeting/123/materials/slides-123-hackathon-sessd-dns-00.pdf
28. IETF — hackathon DNS IETF 124. https://datatracker.ietf.org/meeting/124/materials/slides-124-hackathon-sessd-dns-miscellaneous-projects-01.pdf
29. IETF — PDM/AIORI IETF 122. https://datatracker.ietf.org/meeting/122/materials/slides-122-hackathon-sessd-evaluating-the-performance-of-different-dns-server-software-implementations-with-pdm-using-aiori-imn-measurement-platform-01
30. ferrous-systems — dnssec-tests (dns-test). https://github.com/ferrous-systems/dnssec-tests
31. DNSimple — dnstest. https://github.com/dnsimple/dnstest
32. CoreDNS — dnstest package. https://pkg.go.dev/github.com/coredns/coredns/plugin/pkg/dnstest
33. CZ-NIC — deckard. https://github.com/CZ-NIC/deckard
34. yt1988 — dns-test-cli. https://github.com/yt1988/dns-test-cli
35. TAHI — DNS conformance. http://tahi.org/dns ; https://dns-oarc.net/tools/tahi
36. dnstap. https://dnstap.info/
37. NLnet Labs — ldns/drill. https://nlnetlabs.nl/documentation/ldns ; https://github.com/NLnetLabs/ldns
38. NLnet Labs — dnst. https://github.com/NLnetLabs/dnst ; dnsi https://github.com/NLnetLabs/dnsi
39. NLnet Labs — NSD zone verification. https://nsd.docs.nlnetlabs.nl/en/latest/running/zone-verification.html
40. NLnet Labs — Unbound unbound-host. https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-host.html
41. NLnet Labs — Unbound unbound-control. https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html
42. PowerDNS — dnsreplay. https://docs.powerdns.com/authoritative/manpages/dnsreplay.1.html
43. PowerDNS — dnsscope. https://docs.powerdns.com/authoritative/manpages/dnsscope.1.html
44. PowerDNS — dnsdist. https://www.dnsdist.org/
45. PowerDNS — pdnsutil. https://docs.powerdns.com/authoritative/manpages/pdnsutil.1.html
46. ISC — BIND Manual Pages (dig, delv, dnssec-verify). https://bind9.readthedocs.io/en/latest/manpages.html
47. ISC — dig and delv (KB AA-01152). https://kb.isc.org/docs/aa-01152
48. Knot DNS — Utilities (kdig, kzonecheck, knotc, kxdpgun). https://www.knot-dns.cz/docs/latest/html/utilities.html
49. Knot DNS — kdig. https://www.knot-dns.cz/docs/latest/html/man_kdig.html
50. Knot DNS — kzonecheck. https://www.knot-dns.cz/docs/latest/html/man_kzonecheck.html
51. CoreDNS — plugins (dnssec, erratic, autopath, dnstap). https://coredns.io/plugins/
52. CoreDNS — dnssec. https://coredns.io/plugins/dnssec
53. DNSViz — repositório. https://github.com/dnsviz/dnsviz
54. Zonemaster — projeto. https://github.com/zonemaster/zonemaster ; https://github.com/zonemaster/zonemaster-engine
55. Zonemaster — especificações de teste. https://github.com/zonemaster/zonemaster/blob/master/docs/public/specifications/tests/README.md
56. Gonemaster — slides DNS-OARC. https://indico.dns-oarc.net/event/56/contributions/1210/attachments/1168/2475/Gonemaster%20DNS-OARC.pdf
57. Zonecheck — AFNIC/ICANN. http://zonecheck.eu/ ; https://www.icann.org/en/ccnso/resources/documents/zonecheck-01-01-2020-en ; man page
58. DNSDoctor — FreeBSD port. https://www.freshports.org/dns/dnsdoctor
59. DNSLint — Microsoft. https://support.microsoft.com/en-us/troubleshoot/windows-server/networking/description-dnslint-utility
60. DNSSEC-Tools. https://github.com/DNSSEC-Tools/DNSSEC-Tools ; man page Arch
61. ldns-verify-zone — man page. https://manpages.debian.org/testing/ldnsutils/ldns-verify-zone.1.en.html
62. ZKT. https://www.hznet.de/dns/zkt
63. OpenDNSSEC. https://github.com/opendnssec/opendnssec ; https://opendnssec.org/en/latest/features
64. dnspython — mensagens. https://dnspython.readthedocs.io/en/stable/message.html
65. Scapy — fuzzing (material de curso). https://web.cecs.pdx.edu/~dmcgrath/courses/F26/netsec/fuzzing.html
66. boofuzz. https://github.com/jtpereyda/boofuzz
67. AFL++ / CZ-NIC corpus. https://github.com/AFLplusplus/AFLplusplus ; https://github.com/CZ-NIC/dns-fuzzing
68. dns-fuzz-server. https://github.com/sischkg/dns-fuzz-server
69. ResolverFuzz (USENIX Sec 2024). https://www.usenix.org/conference/usenixsecurity24/presentation/zhang-qifan ; https://github.com/ResolverFuzz/ResolverFuzz
70. ResolFuzz. https://github.com/dns-differential-fuzzing/dns-differential-fuzzing
71. CENTR — awesome-dns (lista curada). https://github.com/CENTRprojects/awesome-dns
