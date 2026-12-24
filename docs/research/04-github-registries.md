# DNS testing/homologação/stress — varredura GitHub + registries

> Coleta: 12/dez/2026 (UTC). Estrelas e última atividade são um retrato do momento da consulta.
> Fontes primárias: GitHub Search API, ungh.cc (metadados), PyPI JSON/Simple, npm registry, crates.io API, pkg.go.dev API, GitLab/Framagit APIs e awesome lists.
> `n/c` = não confirmado; `n/a` = não se aplica (pacote sem repo/estrelas); `—` = não informado.

## 1. Metodologia

### 1.1 Filtro de ruído

Foram descartados: bibliotecas que apenas resolvem nomes (`dnspython`, `aiodns`, `hickory-resolver`, `dns-packet`), clientes interativos sem foco em teste (`dog`, `q`, `mhost`, `doh-client`), resolvers/proxies (`unbound`, `dnsdist`, `blocky`, `numa`), ferramentas de recon exclusivas (`dnsx`, `massdns`, `zdns`, `dnsenum`, `dnsrecon`) e SDKs de provedores. Critério de inclusão: **testar, medir, validar, homologar, estressar ou diagnosticar servidores/zonas DNS** (inclui harnesses de teste e plugins de monitoração).

### 1.2 GitHub Search API — 60 consultas

Endpoint base (sem autenticação, limite de 10 req/min; por isso as consultas foram espaçadas em 7 s):

```bash
curl --get https://api.github.com/search/repositories \
  --data-urlencode "q=<TERMO>" --data "sort=stars" --data "order=desc" \
  --data "per_page=50" -H "Accept: application/vnd.github+json"
```

Onda 1 (20): `dns test`, `dns tester`, `dns check`, `dns compliance`, `dns benchmark`, `dns load test`, `dns stress`, `dns fuzz`, `dns scanner`, `dns validator`, `dnssec test`, `dns probe`, `doh test`, `dot test`, `dns diagnostics`, `topic:dns-testing`, `topic:dns-tools`, `dns query tool`, `dns performance`, `dns security test`.

Onda 2 (20): `dns test in:name`, `dns test in:description`, `dns benchmark in:name`, `dns stress in:name`, `dns compliance in:description`, `dns conformance`, `dns interoperability test`, `dns test suite`, `dns protocol test`, `dns fuzzer`, `doh benchmark`, `dns load generator`, `dns traffic generator`, `dns resolver test`, `dns health check`, `dns propagation`, `dns diagnosis`, `dns validator in:name`, `dnssec validator`, `dns performance test`.

Onda 3 (20): `dns perftest`, `dnsbench`, `dnsmeter`, `dnsjit`, `dnsvalidator`, `zonemaster`, `dnsviz`, `dnsdiag`, `dns test harness`, `dns server tester`, `dns query benchmark`, `dns stress test`, `doh speed test`, `dns leak test`, `dns propagation checker`, `dns record validator`, `dns zone validator`, `dns compliance checker`, `dnssec checker`, `dnssec test tool`.

Consulta extra: `awesome dns in:name` (para localizar as awesome lists).

### 1.3 Registries

**PyPI** — o HTML de busca está protegido por challenge JS; foi usado o índice simples oficial:

```bash
curl https://pypi.org/simple/ -o pypi-simple.html          # ~48 MB
grep -oiE '>[^<>]*dns[^<>]*<' pypi-simple.html | tr -d '<>' | sort -u
# 1.101 nomes contendo "dns"; depois JSON por pacote:
curl https://pypi.org/pypi/<pacote>/json
```

Pacotes inspecionados via JSON (~40): `dnsdiag`, `dnsviz`, `dns-validator`, `dns-rfc-lint`, `dnsaudit`, `dns-crawler`, `dns-explorer`, `dns-hygiene-checker`, `dns-leak-detective`, `dns-monitor`, `dns-observe`, `dns-poison-checker`, `dns-sentinel`, `dns-shark`, `dns-traffic-analysis`, `dns-yield-curve`, `dnspx`, `dnspy`, `dnssniffer`, `dnsstopwatch`, `blastdns`, `bulkdnsquery`, `ezdnsbl`, `dnslens`, `dnswait`, `dnsanalysis`, `dns-sprockets`, `dnstools`, `dnsutils`, `dnspropagation`, `fakedns`, `dns-exporter`, `dnsfailover`, `dns-guesser`, `dns-threat-detector`, `dns-spoofer`, `DnsBench`, `dns-benchmark-tool`, `dnstest`, `pydnstest`, `dnstrace`, `dns-checker-cli`, `dnschecker`, `dnszonetest`, `check-dnssec-dnsviz`, `check-dns-auth`, `check-dns-sync`, `dnsseccheck`, `checkdnssec`, `dns-check`, `apiverve-dnspropagationchecker`, `apiverve-dnssecchecker`, `zonemaster` (404), `queryperf` (404).

**npm**:

```bash
curl "https://registry.npmjs.org/-/v1/search?text=dns%20test&size=40"
# termos: dns benchmark, dns tester, dns stress, dns checker, dns validation,
#         doh test, dns diagnostics, dns load test
# checagem direta de nomes: dns-bench, dnsbench, dnsping, dnsperf, dns-benchmark,
#         dns-stress, dns-test, dns-tester, dnsdiag, doh-benchmark, dns-check, dns-validator
```

**crates.io**:

```bash
curl --get https://crates.io/api/v1/crates --data-urlencode "q=dns benchmark" --data "per_page=50"
# termos: dns test, dns benchmark, dns stress, dns probe, dns scanner,
#         dns validator, doh, dnssec
```

**pkg.go.dev** (API JSON, exige `Accept: application/json`):

```bash
curl -H "Accept: application/json" "https://pkg.go.dev/v1/search?q=dns%20benchmark&limit=50"
# termos: dns benchmark, dns tester, dns validator, dns probe, dns stress,
#         dns load, dns fuzz, dns compliance, dns diagnostics, doh benchmark,
#         dns checker, dns test server, dnssec validator, dns scanner
```

**Awesome lists**: `awesome-selfhosted`, `CENTRprojects/awesome-dns`, `SoylentBob/awesome-dns`, `okhosting/awesome-dns`, `The-Team-Phoenix/Awesome-DNS-Security`, `briatte/awesome-network-analysis` (sem itens de teste DNS). Delas saíram `validns`, `check-soa`, `DNS Workbench`, `knot/dns-benchmarking`, `dnsReaper` e `net-benchmark`.

### 1.4 Metadados e limitações

- Estrelas/atividade: GitHub Search API + `https://ungh.cc/repos/<owner>/<repo>` (sem rate limit de API); GitLab/Framagit API para projetos fora do GitHub.
- Linguagem/licença: campo `language`/`license` do GitHub; quando ausente, o texto do `LICENSE` foi inspecionado. Licenças marcadas `n/c` não puderam ser confirmadas.
- PyPI/npm não expõem estrelas; nesses casos `n/a`.
- Repositórios DNS-OARC migraram para Codeberg em 2026; o espelho GitHub foi mantido na contagem.

## 2. Tabela geral — carga, stress e benchmark

| Projeto | Repo | Lang | Licença | ★ | Últ. ativ. | O que faz | Transportes | Diferencial |
|---|---|---|---|---|---|---|---|---|
| dnsperf (DNS-OARC) | [DNS-OARC/dnsperf](https://github.com/DNS-OARC/dnsperf) | C | Apache-2.0 | 477 | 2026-02 | Gerador de carga `dnsperf`/`resperf` com latência e QPS | UDP/TCP/DoT/DoH | referência do setor; self-pacing; agora no Codeberg |
| flamethrower | [DNS-OARC/flamethrower](https://github.com/DNS-OARC/flamethrower) | C++ | Apache-2.0 | 337 | 2026-11 | Teste funcional, benchmark e stress | UDP/TCP/DoT/DoH | compatível com opções do dnsperf; Docker oficial |
| dnsmeter | [DNS-OARC/dnsmeter](https://github.com/DNS-OARC/dnsmeter) | C++ | GPL-3.0 | 59 | 2026-02 | Gera tráfego DNS em alta taxa | UDP | perfis realistas via `pplib`; Codeberg |
| dnsjit | [DNS-OARC/dnsjit](https://github.com/DNS-OARC/dnsjit) | C | GPL-3.0 | 61 | 2026-02 | Toolkit Lua para capturar, filtrar e reproduzir DNS | pcap/replay (UDP/TCP) | replay de pcaps em alta velocidade |
| dnsblast | [jedisct1/dnsblast](https://github.com/jedisct1/dnsblast) | C | ISC | 254 | 2023-12 | Load test minimalista de resolvers | UDP | “simple and stupid”, 1 binário |
| dnspyre | [Tantalor93/dnspyre](https://github.com/Tantalor93/dnspyre) | Go | MIT | 339 | 2026-11 | Benchmark CLI de alto QPS | UDP/TCP/DoT/DoH/DoQ | histogramas, múltiplos alvos, CI-friendly |
| dnsperf (cobblau) | [cobblau/dnsperf](https://github.com/cobblau/dnsperf) | C | n/c | 220 | 2017-10 | Ferramenta de performance histórica | UDP/TCP | legado, ainda citado |
| dnsping | [fortio/dnsping](https://github.com/fortio/dnsping) | Go | Apache-2.0 | 127 | 2026-12 | Perda de pacotes e latência por query | UDP/TCP | saída tipo ping, imagem Docker |
| dnstrace | [redsift/dnstrace](https://github.com/redsift/dnstrace) | Go | MIT | 91 | 2023-03 | Benchmark no estilo `ab` | UDP/TCP | concorrência, `--expect`, `--min` |
| godnsbench | [ameshkov/godnsbench](https://github.com/ameshkov/godnsbench) | Go | MIT | 80 | 2024-12 | Bench de protocolos cifrados | UDP/DoT/DoH/DoQ/DoH3 | listas do AdGuard, rate-limit |
| nailgun | [leshow/nailgun](https://github.com/leshow/nailgun) | Rust | MIT | 81 | 2022-07 | Cliente de perf/stress | UDP/TCP/DoH | Rust, foco em throughput |
| dnsstresss | [MickaelBergem/dnsstresss](https://github.com/MickaelBergem/dnsstresss) | Go | n/c | 76 | 2023-10 | Stress simples de servidores | UDP | pequeno e direto |
| rpounder | [mowings/rpounder](https://github.com/mowings/rpounder) | Go | MIT | 15 | 2017-05 | Stress/benchmark de resolvers | UDP | antigo, baixa visibilidade |
| dnstress | [safedns/dnstress](https://github.com/safedns/dnstress) | C | MIT | 8 | 2018-10 | Stress de servidores definidos | UDP | C, sem dependências |
| dnsstress (DataDog) | [DataDog/dnsstress](https://github.com/DataDog/dnsstress) | Go | Apache-2.0 | 6 | 2023-07 | Stress simples (arquivado) | UDP | fork do dnsstresss |
| tsung_dns | [reith/tsung_dns](https://github.com/reith/tsung_dns) | Erlang | n/c | 3 | 2016-09 | Stress via Tsung | UDP | cenários Erlang |
| dns-bench | [qwerty541/dns-bench](https://github.com/qwerty541/dns-bench) | Rust | MIT/Apache-2.0 | 179 | 2026-10 | Descobre o resolver mais rápido | UDP/TCP | TUI, config, Docker |
| dnsbench | [tropicbliss/dnsbench](https://github.com/tropicbliss/dnsbench) | Rust | MIT | 2 | 2022-07 | Benchmark de RTT | UDP | binário único |
| nsbench | [erikh/nsbench](https://github.com/erikh/nsbench) | Rust | MIT | 1 | 2026-03 | Flood com HdrHistogram | UDP/TCP | Tokio, percentis |
| dnsrank | [Fleorens/dnsrank](https://github.com/Fleorens/dnsrank) | Rust | MIT | 0 | 2026-11 | Rankeia UDP/DoT/DoH | UDP/DoT/DoH | uma conexão, modo replay |
| dnsperftest | [cleanbrowsing/dnsperftest](https://github.com/cleanbrowsing/dnsperftest) | Shell | GPL-3.0 | 2.514 | 2023-12 | Teste de performance com `dig` | UDP | muito popular, 1 script |
| namebench | [catap/namebench](https://github.com/catap/namebench) | Python | Apache-2.0 | 207 | 2021-01 | Benchmark histórico do Google | UDP | legado, referência |
| DnsBench | [aravindha1234u/dnsbench](https://github.com/aravindha1234u/dnsbench) | Python | MIT | 7 | 2021-03 | Benchmark multi-thread | UDP | pacote PyPI |
| dns-benchmark (dnspy) | [xxnuo/dns-benchmark](https://github.com/xxnuo/dns-benchmark) | Go | sem licença | 751 | 2025-10 | Bench em massa + dashboard visual | UDP (n/c) | gráficos, foco China |
| dns-benchmark-tool | [net-benchmark/dns-benchmark-tool](https://github.com/net-benchmark/dns-benchmark-tool) | Python | MIT | 364 | 2026-05 | Bench com DNSSEC, DoH/DoT | UDP/TCP/DoT/DoH | dashboard; depreciado → `net-benchmark` |
| DNS-Hop | [center2055/DNS-Hop](https://github.com/center2055/DNS-Hop) | C# | GPL-3.0 | 139 | 2026-09 | Bench + diagnóstico + troca de DNS | UDP/TCP/DoH/DoT | Windows/Linux, cached/uncached |
| DNS-XS | [code3-dev/DNS-XS](https://github.com/code3-dev/DNS-XS) | Kotlin | MIT | 117 | 2025-10 | App Android para comparar DNS | UDP/DoH | mobile, 35+ provedores |
| DoHSpeedTest | [BrainicHQ/DoHSpeedTest](https://github.com/BrainicHQ/DoHSpeedTest) | JS | GPL-3.0 | 612 | 2026-10 | Velocidade de DoH no browser | DoH | web, tempo real |
| bulldohzer | [commonshost/bulldohzer](https://github.com/commonshost/bulldohzer) | JS | n/c | 125 | 2020-05 | Medição DoH/Do53 | DoH/UDP | Node, benchmark |
| dnsbench (askmedia) | [askmediagroup/dnsbench](https://github.com/askmediagroup/dnsbench) | Go | Apache-2.0 | 43 | 2024-01 | Benchmark simples | UDP | Go, fácil deploy |
| dnsbench-cli | [ialexsilva/dnsbench-cli](https://github.com/ialexsilva/dnsbench-cli) | Go | Apache-2.0 | 23 | 2026-09 | Bench + diagnóstico de recursivos | UDP/TCP/DoT/DoH/DoH3/DoQ | 6 transportes, DNSSEC/DNS64/QNAME-min |
| dnsbench (Swift) | [phastier/dnsbench](https://github.com/phastier/dnsbench) | Swift | MIT | 3 | 2026-11 | Sonda de latência sub-ms | UDP/TCP | macOS/Linux, relatório HTML |
| dns-race | [Caio13Vinni/dns-race](https://github.com/Caio13Vinni/dns-race) | Rust | MIT | 17 | 2026-12 | “Corrida” entre resolvers | UDP | CLI, throughput |
| querymark | [sinerova/querymark](https://github.com/sinerova/querymark) | Go | MIT | 1 | 2026-12 | Bench multi-protocolo | UDP/DoT/DoH/DoQ | app desktop Fyne + CLI |
| dns-speedtest | [mazixs/dns-speedtest](https://github.com/mazixs/dns-speedtest) | Shell | GPL-3.0 | 1 | 2026-11 | Teste em um arquivo | UDP/DoT/DoH | OpenWrt/Keenetic/Linux/Windows |
| dns-benchmark (taihen) | [taihen/dns-benchmark](https://github.com/taihen/dns-benchmark) | Go | MIT | 7 | 2026-12 | Bench de recursivos | UDP/TCP/DoT/DoH/DoQ | catálogo de resolvers, 5 protocolos |
| dns-tester-go | [sudo-tiz/dns-tester-go](https://github.com/sudo-tiz/dns-tester-go) | Go | MIT | 0 | 2026-08 | Tester multi-protocolo | UDP/TCP/DoT/DoH/DoQ | API + CLI |
| dns-load-tester | [lablabs/dns-load-tester](https://github.com/lablabs/dns-load-tester) | Go | Apache-2.0 | 0 | 2020-09 | Carga no DNS do Kubernetes | UDP | foco K8s |
| dns-loader | [zhangmingkai4315/dns-loader](https://github.com/zhangmingkai4315/dns-loader) | Go | MIT | 0 | 2019-05 | Load test | UDP | projeto chinês |
| dns-performance-tester | [zwo-bot/dns-performance-tester](https://github.com/zwo-bot/dns-performance-tester) | Go | MIT | 0 | 2026-06 | Bench CLI | UDP | simples |
| go-dns-benchmark | [ovhx/go-dns-benchmark](https://github.com/ovhx/go-dns-benchmark) | Go | MIT | 2 | 2023-03 | Benchmark | UDP | pequeno |
| dns-benchmark (max0x7ba) | [max0x7ba/dns-benchmark](https://github.com/max0x7ba/dns-benchmark) | Python | MIT | 5 | 2026-03 | RTT de resolvers | UDP | script |
| DNSBench (DoH) | [V3ilside/DNSBench](https://github.com/V3ilside/DNSBench) | TS | MIT | 1 | 2026-06 | 29 resolvers DoH | DoH | timeouts rígidos |
| dnsbench (npm) | [npmjs.com/package/dnsbench](https://www.npmjs.com/package/dnsbench) | JS | MIT | n/a | 2026-06 | Bench de provedores DoH | DoH | pacote npm sem repo público |
| knot/dns-benchmarking | [gitlab.nic.cz/knot/dns-benchmarking](https://gitlab.nic.cz/knot/dns-benchmarking) | n/c | n/c | 1 | 2026-07 | Benchmark oficial de servidores Knot | UDP | ferramenta do NIC.cz |

## 3. Tabela — conformidade, validação e DNSSEC

| Projeto | Repo | Lang | Licença | ★ | Últ. ativ. | O que faz | Transportes | Diferencial |
|---|---|---|---|---|---|---|---|---|
| dnsdiag | [farrokhi/dnsdiag](https://github.com/farrokhi/dnsdiag) | Python | BSD-2-Clause | 1.077 | 2026-11 | Suíte `dnsping`/`dnseval`/`dnstraceroute` | UDP/TCP/DoT/DoH/DoQ/HTTP3 | EDNS, NSID, cookie, DNSSEC, EDE |
| dnsviz | [dnsviz/dnsviz](https://github.com/dnsviz/dnsviz) | Python | GPL-2.0 | 1.286 | 2026-11 | Análise e visualização de DNSSEC | UDP/TCP | gráficos de cadeia de confiança; motor do dnsviz.net |
| Zonemaster | [zonemaster/zonemaster](https://github.com/zonemaster/zonemaster) | Perl | BSD-2-Clause | 553 | 2026-12 | Valida a qualidade de uma delegação DNS | UDP/TCP | suíte completa, CLI/backend/GUI |
| Internet.nl | [internetstandards/Internet.nl](https://github.com/internetstandards/Internet.nl) | Python | Apache-2.0 | 247 | 2026-12 | Testes de padrões de internet | DNS/DNSSEC + HTTPS/DANE | conformidade holandesa, web |
| dnsvalidator | [vortexau/dnsvalidator](https://github.com/vortexau/dnsvalidator) | Python | GPL-3.0 | 756 | 2026-09 | Valida resolvers contra baseline | UDP | referência para listas de resolvers |
| dnsanity | [nil0x42/dnsanity](https://github.com/nil0x42/dnsanity) | Go | MIT | 134 | 2026-12 | Valida servidores DNS em escala | UDP | templates, foco em bruteforce/recon |
| dnsprobe | [projectdiscovery/dnsprobe](https://github.com/projectdiscovery/dnsprobe) | Go | MIT | 282 | 2020-12 | Consultas em lote contra resolvers | UDP | ecossistema ProjectDiscovery |
| puredns | [d3mondev/puredns](https://github.com/d3mondev/puredns) | Go | GPL-3.0 | 2.274 | 2026-02 | Resolução em massa + filtro de wildcard | UDP (massdns) | valida poisoning contra resolvers confiáveis |
| deckard | [CZ-NIC/deckard](https://github.com/CZ-NIC/deckard) | Python | BSD-2-Clause | 57 | 2026-06 | Harness de testes de DNS (Knot) | offline/simulado | simula rede, tempo e ambiente DNSSEC |
| dns-rfc-lint | [sage-s11/rfc-lint](https://github.com/sage-s11/rfc-lint) | Python | AGPL-3.0 | 0 | 2026-09 | Checa pcaps contra MUST/SHOULD/MAY de RFC 1035/6891/7858 | pcap (offline) | lint de conformidade com relatório estruturado |
| dns-validator | [HereLiesHugo/dns-validator](https://github.com/HereLiesHugo/dns-validator) | Python | AGPL-3.0 | 0 | 2025-10 | Valida delegação, propagação e provedor | UDP/TCP + HTTPS | checklist operacional, PyPI |
| dnszonetest | [maartenq/dnszonetest](https://github.com/maartenq/dnszonetest) | Python | ISC | 3 | 2024-04 | Testa zone file contra nameserver | UDP/TCP | validação de zona |
| dns_sprockets | [ultradns/dns_sprockets](https://github.com/ultradns/dns_sprockets) | Python | Apache-2.0 | 8 | 2020-04 | Framework de validação de zonas | offline | loaders/validators plugáveis |
| dnstest | [leonsmith/dnstest](https://github.com/leonsmith/dnstest) | Python | GPL-3.0 | 2 | 2019-04 | Compara registros com config YAML | UDP | teste declarativo |
| pydnstest | [jantman/pydnstest](https://github.com/jantman/pydnstest) | Python | AGPL-3.0 | 11 | 2021-10 | Testa mudanças em staging vs produção | UDP | foco em migração |
| dns-check | [hesami/dns-check](https://github.com/hesami/dns-check) | Python | MIT | 0 | 2024-10 | Executa testes DNS | UDP | pequeno, PyPI |
| dnslens | [cumulus13/dnslens](https://github.com/cumulus13/dnslens) | Python | GPL-3.0/EULA | 0 | 2026-11 | Query, trace, propagação, auditoria, DNSSEC | UDP/TCP (DoH/DoT n/c) | UI web estilo AdGuard |
| ednstest | [hrbrmstr/ednstest](https://github.com/hrbrmstr/ednstest) | R | AGPL | 1 | 2019-01 | Conformidade EDNS/RFC 6891 | UDP | específico para EDNS |
| unboundcheck | [SIDN/unboundcheck](https://github.com/SIDN/unboundcheck) | Go | GPL-2.0 | 8 | 2024-11 | Checa erros de resolução DNSSEC | UDP/TCP | foco em validadores |
| dnssec-rollercoaster | [iana-org/dnssec-rollercoaster](https://github.com/iana-org/dnssec-rollercoaster) | Python | BSD-3-Clause | 2 | 2026-12 | Simula rollover de algoritmos DNSSEC | offline | ferramenta da IANA |
| dns-crypto-bench | [yadifa/dns-crypto-bench](https://github.com/yadifa/dns-crypto-bench) | C | BSD-3-Clause | 0 | 2026-05 | Benchmark de assinatura DNSSEC/PQC | offline + queries | criptografia pós-quântica |
| dns-tools (niclabs) | [niclabs/dns-tools](https://github.com/niclabs/dns-tools) | Go | MIT | 17 | 2026-07 | Assinatura/validação de zona e ZONEMD | offline | DNSSEC + ZONEMD |
| mdaxfr | [acidvegas/mdaxfr](https://github.com/acidvegas/mdaxfr) | Shell | ISC | 6 | 2026-11 | Testa AXFR em todos os NS/IPs | TCP (AXFR) | transferência de zona em massa |
| dns-server-tester | [codecrafters-io/dns-server-tester](https://github.com/codecrafters-io/dns-server-tester) | Go | sem licença | 7 | 2026-04 | Tester do desafio DNS da CodeCrafters | UDP/TCP | harness de challenger |
| validns | [DNS-OARC/validns](https://github.com/DNS-OARC/validns) | C | BSD-2-Clause | 82 | 2026-02 | Validador de zone files e DNSSEC | offline | rápido, do OARC; Codeberg |
| check-soa | [framagit.org/bortzmeyer/check-soa](https://framagit.org/bortzmeyer/check-soa) | Go | n/c | 32* | 2026-05 | Consulta o SOA de cada NS e compara serial | UDP | “saúde rápida” de zona |
| dnsReaper | [punk-security/dnsReaper](https://github.com/punk-security/dnsReaper) | Python | n/c | 2.231 | 2025-10 | Scanner de subdomain takeover/misconfig | DNS + HTTP | assinaturas, blue team |
| dns-hygiene-checker | [dns-hygiene-checker (Git)](https://git.canutethegreat.com/CanuteTheGreat/dns-hygiene-checker) | Python | n/c | n/a | 2026-12 | Detecta registros dangling, CAA e DNSSEC | DoH | foco em higiene |
| dns-sentinel | [kkevadiya54/dns-sentinel](https://github.com/kkevadiya54/dns-sentinel) | Python | MIT | 0 | 2026-11 | Auditor read-only de configuração DNS | UDP | SPF/DMARC/DKIM/CAA/DNSSEC |
| dns-observe | [xavierskip/dns-observe](https://github.com/xavierskip/dns-observe) | Python | MIT | 3 | 2026-05 | Observa poluição DNS (GFW) | UDP | sockets raw, foco China |
| dns-poison-checker | [PyPI/dns-poison-checker](https://pypi.org/project/dns-poison-checker/) | Python | MIT | n/a | 2023-09 | Compara DNS interno vs externo | UDP | detecta spoofing |
| dns-traffic-analysis | [mragusa/dns-traffic-analysis](https://github.com/mragusa/dns-traffic-analysis) | Python | BSD-2-Clause | 0 | 2026-11 | Analisa pcaps e detecta consultas lentas | pcap (offline) | análise de latência |
| dns-crawler | [gitlab.nic.cz/adam/dns-crawler](https://gitlab.nic.cz/adam/dns-crawler/) | Python | GPL-3.0 | n/a | 2024-07 | Crawler distribuído de domínios/serviços | UDP/TCP (n/c) | CZ.NIC, medição em escala |
| check-dns-auth | [Nimbus-Operations/check-dns-auth](https://github.com/Nimbus-Operations/check-dns-auth) | Python | Apache-2.0 | 0 | 2026-11 | Plugin Nagios/Icinga de consistência entre NS autoritativos | UDP | alerta de divergência |
| check_dns_sync | [paulla/check_dns_sync](https://github.com/paulla/check_dns_sync) | Python | BSD-2-Clause | 0 | 2024-08 | Plugin Nagios de sincronismo de zona | UDP | simples |
| check_dnssec_expiry | [mrimann/check_dnssec_expiry](https://github.com/mrimann/check_dnssec_expiry) | Shell | MIT | 24 | 2024-03 | Valida validade DNSSEC da zona | UDP | plugin Icinga/Nagios |
| icinga-check-dns | [pieterlexis/icinga-check-dns](https://github.com/pieterlexis/icinga-check-dns) | Python | GPL-2.0 | 5 | 2026-11 | Checagem DNS abrangente via DNSViz | UDP/TCP | integra DNSViz |
| check-dnssec-dnsviz | [peteeckel/check-dnssec-dnsviz](https://github.com/peteeckel/check-dnssec-dnsviz) | Python | MIT | 0 | 2026-11 | Plugin de monitoração DNSSEC via DNSViz | UDP/TCP | PyPI |
| dnsaudit | [devanshbatham/dnsaudit](https://github.com/devanshbatham/dnsaudit) | Go | MIT | 33 | 2023-08 | Auditoria via API do Zonemaster | HTTP (API) | CLI simples |
| PSDomainTest | [Lifailon/PSDomainTest](https://github.com/Lifailon/PSDomainTest) | PowerShell | MIT | 2 | 2024-05 | Testa registros via API Zonemaster | HTTP (API) | Windows/PowerShell |

\* `check-soa` tem 32★ no espelho GitHub antigo; o desenvolvimento está no Framagit (0★).

## 4. Tabela — diagnóstico, propagação e privacidade

| Projeto | Repo | Lang | Licença | ★ | Últ. ativ. | O que faz | Transportes | Diferencial |
|---|---|---|---|---|---|---|---|---|
| dnsglobe | [514-labs/dnsglobe](https://github.com/514-labs/dnsglobe) | Rust | MIT | 1.717 | 2026-11 | TUI de propagação em 34 resolvers | UDP (+TCP fallback) | EDNS Client Subnet, NSID, mapa |
| dug | [unfrl/dug](https://github.com/unfrl/dug) | C# | MIT | 370 | 2026-01 | Checador global de propagação | UDP | saída colorida, .NET |
| dns-propagation-checker | [jeliasson/dns-propagation-checker](https://github.com/jeliasson/dns-propagation-checker) | Go | MIT | 6 | 2026-11 | Consulta vários NS e compara | UDP/TCP | migração de zona, 16 em voo |
| dnspropagation | [berkas1/dnspropagation](https://github.com/berkas1/dnspropagation) | Python | MIT | 3 | 2026-10 | Propagação via lista de servidores | UDP | listas customizadas YAML/URL |
| dnsleaktest | [macvk/dnsleaktest](https://github.com/macvk/dnsleaktest) | Batchfile | MIT | 599 | 2026-10 | Testa vazamento de DNS em VPN | UDP/HTTP | script Windows |
| dnsstopwatch | [PyPI/dnsstopwatch](https://pypi.org/project/dnsstopwatch/) | Python | n/c | n/a | 2017-02 | Mede tempo de resolução do host | UDP | minúsculo |
| dnswait | [JulienPalard/dnswait](https://github.com/JulienPalard/dnswait) | Python | MIT | n/c | 2021-10 | Espera propagação de registro | UDP | 1 comando |
| dns-explorer | [PyPI/dns-explorer](https://pypi.org/project/dns-explorer/) | Python | n/c | n/a | 2026-12 | Exploração de DNS | UDP | pacote pequeno |
| dns-leak-detective | [PyPI/dns-leak-detective](https://pypi.org/project/dns-leak-detective/) | Python | MIT | n/a | 2026-06 | Verifica se queries saem pelo servidor escolhido | UDP | foco em leak |
| dnschecker (npm) | [npmjs.com/package/dns-checker](https://www.npmjs.com/package/dns-checker) | JS | n/c | n/a | 2022-04 | Propagação via dnschecker.org | HTTP | wrapper de serviço |
| dnsweeper (npm) | [npmjs.com/package/dnsweeper](https://www.npmjs.com/package/dnsweeper) | JS | MIT | n/a | 2025-07 | Análise de risco/limpeza de registros | APIs Cloudflare/Route53 | CSV, risco |
| @vtex/dns-diagnostics | [npmjs.com/package/@vtex/dns-diagnostics](https://www.npmjs.com/package/@vtex/dns-diagnostics) | TS | n/c | n/a | 2021-11 | Funções de diagnóstico DNS | UDP | biblioteca Node |
| DNS Workbench | [workbench.sidnlabs.nl](https://workbench.sidnlabs.nl/) | web | n/c | n/a | ativo | Compara implementações de NS autoritativos | UDP/TCP | serviço do SIDN Labs, não é repo |

## 5. Joias pouco conhecidas

Projetos com baixa visibilidade (0–60★) mas diretamente relevantes para homologação:

1. **dns-rfc-lint** (`sage-s11/rfc-lint`) — 0★. Único achado que faz *lint* de pacotes DNS contra MUST/SHOULD/MAY de RFC 1035/6891/7858 a partir de pcap, com relatório estruturado. AGPL-3.0, 2026.
2. **deckard** (`CZ-NIC/deckard`) — 57★. Harness de testes do Knot Resolver: simula rede, mudanças de ambiente e tempo falso para DNSSEC. Muito mais profundo que “consultar e comparar”.
3. **dnsmeter** (`DNS-OARC/dnsmeter`) — 59★. Gerador de tráfego do OARC, ofuscado pelo dnsperf; perfis de tráfego e `pplib`.
4. **dnsjit** (`DNS-OARC/dnsjit`) — 61★. Reproduz pcaps em alta velocidade com scripts Lua; ótimo para regressão de tráfego real.
5. **dnssec-rollercoaster** (`iana-org`) — 2★. Simula rollover de algoritmos DNSSEC; ferramenta oficial da IANA.
6. **dns-crypto-bench** (`yadifa`) — 0★. Benchmark de assinatura DNSSEC com foco em algoritmos pós-quânticos.
7. **unboundcheck** (`SIDN`) — 8★. Checa erros de validação DNSSEC em listas de domínios.
8. **check-dns-auth** (`Nimbus-Operations`) — 0★. Plugin Nagios/Icinga que compara respostas entre todos os NS autoritativos e alerta em divergência.
9. **check_dns_sync** (`paulla`) — 0★. Plugin minúsculo para confirmar sincronismo de zona entre servidores.
10. **ednstest** (`hrbrmstr`) — 1★. Verificação específica de conformidade EDNS/RFC 6891 (o “DNS Flag Day” em R).
11. **dnszonetest** (`maartenq`) — 3★. Testa um zone file contra um nameserver real; útil em homologação de migração.
12. **dns_sprockets** (`ultradns`) — 8★. Framework de validação de zonas com loaders/validators plugáveis.
13. **pydnstest** (`jantman`) — 11★. Compara respostas staging vs produção antes do cutover.
14. **dnsrank** (`Fleorens`) — 0★. Rankeia UDP/DoT/DoH com uma única conexão e modo replay; Rust.
15. **phastier/dnsbench** — 3★. Sonda de latência sub-milissegundo em Swift, com relatório HTML.
16. **sudo-tiz/dns-tester-go** — 0★. Cobre UDP/TCP/DoT/DoH/DoQ em um só binário.
17. **taihen/dns-benchmark** — 7★. Catálogo de resolvers + 5 protocolos; ativo em dez/2026.
18. **dns-observe** (`xavierskip`) — 3★. Mede poluição DNS do GFW com sockets UDP raw.
19. **dns-traffic-analysis** (`mragusa`) — 0★. Detecta consultas de alta latência em pcaps.
20. **check-soa** (`bortzmeyer`) — 32★. “Saúde rápida” de zona: consulta o SOA de cada NS e mostra serial.
21. **dnsbench (npm)** — sem repo. Benchmark de provedores DoH por latência/consistência/taxa de sucesso.
22. **DNS Workbench** (SIDN Labs) — serviço web para comparar implementações autoritativas.

## 6. Observações

- **Onda 2026**: surgiram muitos projetos novos em Rust/Go com DoQ/DoH3 (`dnsrank`, `nsbench`, `querymark`, `dns-race`, `dnsglobe`, `taihen`, `sudo-tiz`, `dns-rfc-lint`). O nicho está longe de estar “resolvido”.
- **DoQ/DoH3** já aparecem em `dnspyre`, `godnsbench`, `ialexsilva/dnsbench-cli`, `querymark`, `taihen/dns-benchmark`, `sudo-tiz/dns-tester-go` e `dnsdiag`. A maioria das ferramentas históricas (dnsperf, flamethrower, dnsblast, namebench) para no DoH/DoT.
- **DNS-OARC migrou para Codeberg** (`dnsperf`, `dnsmeter`, `dnsjit`, `validns`). O GitHub ficou como espelho e o `pushed_at` de 2026-02 engana: há atividade no Codeberg.
- **Duplicidade de nomes**: existem pelo menos 10 projetos chamados `dnsbench`, 3 `dnsperf`, 2 `dnsprobe`, 2 `dns-validator` e dezenas de forks de `dnsvalidator`. Estrelas não são comparáveis entre eles.
- **PyPI** tem a cauda longa mais rica em validadores pequenos (`dns-rfc-lint`, `dns-validator`, `dnszonetest`, `dns_sprockets`, `dns-hygiene-checker`, `dnslens`), mas muitos estão mortos ou sem licença clara.
- **npm** rende pouco para teste de servidor: predominam clientes/resolvers e benchmarks DoH (`dnsbench`, `dnsperf` 0.0.0, `dns-check`). **crates.io** é mais forte (`dns-bench`, `dnsbench`, `nsbench`, `dnsrank`).
- **Cobertura do `dnscompliance`**: nenhum projeto combina, num só relatório, UDP/TCP/DoT/DoH + checklist RFC + latência + findings. O mais próximo em transportes é `dnsdiag`; em conformidade, `dns-rfc-lint`/`deckard`; em carga, `dnsperf`/`dnspyre`/`flamethrower`.
- **Dados não confirmados**: transportes de `xxnuo/dns-benchmark`, `dnslens`, `dns-crawler` e `dns-explorer`; licenças de `cobblau/dnsperf`, `dnsstresss`, `tsung_dns`, `check-soa`, `dnsReaper`, `dns-hygiene-checker`, `bulldohzer`, `xxnuo/dns-benchmark` e `codecrafters-io/dns-server-tester`.
- **Fora de escopo deliberadamente**: `massdns`, `zdns`, `dnsx`, `shuffledns`, `dnsenum`, `dnsrecon`, `dnstwist`, `dnschef`, `iodine` (recon/tunneling), `unbound`/`dnsdist`/`blocky` (servidores) e bibliotecas de resolução.

## 7. Fontes

- GitHub Search API: <https://api.github.com/search/repositories> (60 consultas listadas na §1.2)
- Metadados sem rate limit: <https://ungh.cc/repos/{owner}/{repo}>
- PyPI Simple: <https://pypi.org/simple/> · JSON: <https://pypi.org/pypi/{pkg}/json>
- npm: <https://registry.npmjs.org/-/v1/search?text=...> · <https://registry.npmjs.org/{pkg}>
- crates.io: <https://crates.io/api/v1/crates?q=...>
- pkg.go.dev: <https://pkg.go.dev/v1/search?q=...>
- GitLab NIC: <https://gitlab.nic.cz/api/v4/projects/knot%2Fdns-benchmarking>
- Framagit: <https://framagit.org/api/v4/projects/bortzmeyer%2Fcheck-soa>
- Awesome lists: <https://github.com/awesome-selfhosted/awesome-selfhosted>, <https://github.com/CENTRprojects/awesome-dns>, <https://github.com/SoylentBob/awesome-dns>, <https://github.com/okhosting/awesome-dns>, <https://github.com/The-Team-Phoenix/Awesome-DNS-Security>
- Documentação dos projetos: READMEs, `LICENSE` e páginas dos registries (URLs nas tabelas).

> Snapshot de estrelas/atividade: 12/dez/2026. Números mudam; para decisão recente, reconsulte a API.
