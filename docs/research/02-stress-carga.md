# 02 — Stress, carga e benchmark DNS: panorama de ferramentas

Data da coleta: 2026-12-11
Escopo: ferramentas FOSS, comerciais e SaaS usadas para gerar carga DNS, medir QPS,
latência, perda e capacidade, fazer replay de tráfego e testes de robustez. O objetivo é
responder a três perguntas: (1) o que existe, (2) o que cada ferramenta mede de fato, e
(3) o que faz sentido para o `dnscompliance`.

> Regra de evidência: só afirmo licença, linguagem, transporte, versão ou atividade quando
> a fonte primária (página oficial, documentação, repositório ou release) declara. O que não
> foi possível confirmar está marcado **(não confirmado)**. Nada foi instalado nem executado;
> nenhum binário foi rodado. Números de QPS de fornecedor são **alegações de marketing**, não
> medições independentes.

---

## 1. Metodologia

1. Busca em mais de 25 consultas distintas, cobrindo: dnsperf/resperf, flamethrower,
   dnsblast, dnsmeter, queryperf, dnspyre/dnstrace, dnsperf-go e forks, kxdpgun,
   DNS Shotgun, drool/dnsjit, PowerDNS (`dnstcpbench`, `calidns`, `dnsreplay`,
   `dnsbulktest`), dnstress/dnsstress/dnsload, DoH/DoT/DoQ, h2load, Vegeta, wrk, k6,
   JMeter, Locust, Gatling, BlazeMeter, Ostinato, TRex, tcpreplay, dnscap/dsc, e as
   ofertas comerciais (Apposite, Spirent/VIAVI, Keysight, DNSperf.com/PerfOps).
2. Leitura de fontes primárias: dns-oarc.net e Codeberg (dnsperf, flamethrower, dnsmeter,
   dnsjit, drool, dnscap, dsc), documentação do Knot DNS (`kxdpgun`, `kdig`), documentação
   do PowerDNS, DNS Shotgun ReadTheDocs/GitLab, READMEs e releases no GitHub, documentação
   do nghttp2 (`h2load`), k6, Apache JMeter, Locust, Gatling, Cisco TRex, Apposite, Spirent,
   Keysight e DNSperf.com.
3. Verificação cruzada de nomes ambíguos: `dnsperf` (DNS-OARC) ≠ `dnsperf.com` (serviço);
   `dnsblast` tem pelo menos duas implementações; `dnsstress`/`dnstress`/`dnsstresss` são
   projetos diferentes; `dnsload` é um script pequeno, não uma suíte.
4. Nomes citados que não foram localizados como projeto canônico — `dnperf`, `mdnsperf`,
   `dohly`, `loaddns` — estão tratados no Apêndice A, em vez de inventados.
5. Nada foi instalado nem executado. A análise de adequação ao `dnscompliance` é baseada no
   código e nas restrições do projeto (Go stdlib, codec próprio em `internal/dnsmsg`, sem
   módulos externos).

Limitações: a API do GitHub rate-limita consultas; alguns projetos antigos só têm man pages
de distribuição; páginas comerciais escondem números atrás de formulários; versões de
projetos mantidos apenas em GitLab (DNS Shotgun, PowerDNS) podem não aparecer no espelho do
GitHub.

---

## 2. Como ler as tabelas

- **Categoria/tipo**: carga/benchmark, replay, flood/DoS, crafting, carga HTTP genérica,
  comercial/SaaS, observabilidade.
- **Transportes**: UDP (Do53), TCP, DoT (TLS/853), DoH (HTTPS), DoQ (QUIC), replay de PCAP.
- **Modelo de carga**:
  - *taxa fixa* (open-loop, QPS alvo);
  - *concorrência* (closed-loop, N consultas em voo);
  - *rampa* (QPS cresce até saturar ou atingir um alvo);
  - *replay* (pacotes e timing de uma captura);
  - *passos/níveis* (carga em degraus).
- **Métricas**: QPS, latência (média, min/max, desvio, p50/p95/p99), perda/timeout, RCODE,
  erros de conexão/handshake.
- **Adequação ao `dnscompliance`**: Alta = referência direta de modelo, transporte ou
  métrica que o projeto deveria cobrir; Média = útil como benchmark externo, complemento de
  observabilidade ou replay; Baixa = domínio adjacente, legado ou inadequado.

Contexto do `dnscompliance`: CLI Go que testa conformidade RFC em UDP, TCP, DoT e DoH, com
codec próprio, resultados PASS/FAIL/WARN/INFO/SKIP e `Required` para o básico RFC 1035/7766.
Hoje ele mede latência de forma amostral; **não é um gerador de carga**. É essa lacuna que
este relatório avalia.

---

## 3. Tabela mestre

### 3.1 Geradores e benchmarks específicos de DNS (FOSS)

| Ferramenta | Categoria / tipo | Licença · linguagem | Transportes | Modelo de carga | Métricas principais | Diferenciais | URL | Versão / atividade | Adequação |
|---|---|---|---|---|---|---|---|---|---|
| **dnsperf** | Carga/benchmark · CLI | Apache-2.0 · C | UDP, TCP, DoT, DoH (HTTP/2) | Arquivo de queries; QPS máximo (`-Q`), janela de concorrência (`-q`), threads (`-c`/`-T`), duração (`-l`) | QPS, latência média/desvio, histograma de latência, perdas/timeouts, RCODE, estatísticas de conexão | Referência DNS-OARC (ex-Nominum/Akamai); multi-thread; TSIG; EDNS/DNSSEC; JSON (`-j`); retomada TLS e `SSLKEYLOGFILE` | https://www.dns-oarc.net/tools/dnsperf | 2.16.0 (2026-08-05), ativo | **Alta** como benchmark externo e oráculo; não é biblioteca para embutir |
| **resperf** | Carga/benchmark · CLI (mesmo pacote) | Apache-2.0 · C | UDP, TCP, DoT, DoH | Rampa linear de QPS; foco em resolver/cache; até 64k consultas em voo | Latência média, taxa de resposta, perda; sem p95/p99 nativo | Encontra o “joelho” do resolver; simula cache | https://www.dns-oarc.net/tools/dnsperf | 2.16.0 (2026-08-05), ativo | **Média**; bom modelo de rampa |
| **flamethrower** (`flame`) | Carga + funcional · CLI | Apache-2.0 · C++20 | UDP, TCP, DoT, DoH (GET/POST) | Concorrência (`-c`), lote (`-q`), QPS fixo (`-Q`), `--qps-flow` (onda); sem replay de PCAP | JSON por sender: enviados/recebidos, timeouts, min/max/média, erros | Geradores `static`, `file`, `randomlabel`, `randompkt`; single-thread; ~100k QPS/core é alegação | https://github.com/DNS-OARC/flamethrower | 0.12.0 (2026-01-22), ativo | **Alta** para cobertura de transportes e geração modular |
| **dnsmeter** | Carga · CLI | GPL-3.0 · C++ | UDP IPv4; payload texto ou PCAP | Passos de carga; spoof de endereço de origem | RTT médio/min/max, CSV; ~900k pps é alegação | Emula muitas origens; foco em volume | https://www.dns-oarc.net/tools/dnsmeter | 1.0.2 (2021), **descontinuado** | **Baixa** (histórico/replay) |
| **dnsblast** (jedisct1) | Carga/flood · CLI | ISC · C | UDP | Servidor, volume total e taxa | Enviadas/recebidas, taxa de resposta | Simples e determinístico; não usa TCP/DoT/DoH; não valida conteúdo | https://github.com/jedisct1/dnsblast | Sem releases; atividade baixa | **Baixa** (smoke test) |
| **dnsblast** (sandeeprenjith) | Carga · CLI | “Other” **(não confirmado)** · Go | UDP, TCP, DoT | QPS (`-r`), concorrência (`-q`), threads (`-t`), duração (`-l`) | QPS médio, latência média; arquivo de queries | Implementação Go simples; licença indefinida | https://github.com/sandeeprenjith/dnsblast | (não confirmado) | **Média-baixa** (referência; licença incerta) |
| **dnspyre** | Carga/benchmark · CLI | MIT · Go | UDP, TCP, DoT, DoH (HTTP/1.1, /2, /3), DoQ | Taxa, concorrência, duração, número; distribuição probabilística | QPS, p50/p95/p99, min/média/max/desvio, RCODE, CSV/JSON/histograma/plots, Prometheus | Cobertura ampla de transportes, ativo, EDE codes, docs | https://github.com/Tantalor93/dnspyre | v3.12.0 (2026-08-08), ativo | **Altíssima** como referência Go e integração externa |
| **dnstrace** | Carga · CLI | MIT **(não confirmado)** · Go | UDP, TCP, DoT, DoH (H1/H2) | Número, concorrência, rate-limit | QPS, p50/p90/p95/p99, histograma, CSV, plots | Ancestral do dnspyre; menos ativo | https://github.com/redsift/dnstrace | Estagnado | **Média** (histórico) |
| **queryperf** | Carga · CLI | Licença **(não confirmado)** · C | UDP | Arquivo de queries; QPS alvo | QPS, RTT min/avg/max/desvio, histograma | Contrib do BIND; EDNS/DNSSEC; arquivado | https://gitlab.isc.org/isc-projects/bind9/-/tree/main/contrib/queryperf | **Arquivado/sem manutenção** | **Baixa** |
| **dnstcpbench** | Carga · CLI | GPL-2.0 · C++ | TCP (ou UDP com fallback para TCP) | Workers; sem rate-limit; uma passada | QPS médio/mediano, latência | Foco em TCP; simples e direto | https://doc.powerdns.com/authoritative/manpages/dnstcpbench.1.html | Mantido com PowerDNS | **Média** para TCP |
| **calidns** | Carga/rampa · CLI | GPL-2.0 · C++ | UDP | Rampa até hitrate/QPS alvo; ECS e proxy protocol | QPS máximo, hitrate, arquivo de plot | Calibração de recursor/cache | https://doc.powerdns.com/authoritative/manpages/calidns.1.html | Mantido com PowerDNS | **Média** |
| **dnsreplay** | Replay · CLI | GPL-2.0 · C++ | PCAP → UDP/TCP | Replay com `speedup` e comparação de respostas | Divergências, latência, RCODE | Regressão de resolver com tráfego real | https://doc.powerdns.com/authoritative/manpages/dnsreplay.1.html | Mantido com PowerDNS | **Média-alta** para regressão |
| **dnsbulktest** | Carga · CLI | GPL-2.0 · C++ | UDP | Lista de domínios estilo Alexa; resolução em massa | Estatísticas de resposta e tempo | Teste de cache/resolver em volume | https://doc.powerdns.com/authoritative/manpages/dnsbulktest.1.html | Mantido com PowerDNS | **Baixa-média** |
| **kxdpgun** | Carga de alto desempenho · CLI | GPL-3.0 · C | UDP, TCP, QUIC (DoQ); **sem DoT/DoH** | Arquivo de queries; QPS fixo (`-Q`), lote (`-b`), duração; XDP | Throughput e respostas; JSON; não valida a resposta contra a query | Milhões de QPS é alegação; requer root/capabilities e NIC compatível | https://www.knot-dns.cz/docs/latest/html/man_kxdpgun.html | Knot DNS 3.6.3, ativo | **Alta** como benchmark extremo; externo |
| **DNS Shotgun** | Replay realista · toolchain | GPL-3.0 · C/C++ + Lua/Python | UDP, TCP, DoT, DoH, DoQ | Replay de PCAP com timing e conexões por cliente; pesos por protocolo | Latência, handshakes, conexões, taxa de resposta, RCODE; JSON + gráficos | Centenas de milhares de clientes; mistura de protocolos; setup complexo | https://dns-shotgun.readthedocs.io/ | Ativo no GitLab; tag v20240219 **(não confirmado)** | **Alta** para tempo real/cripto; externo |
| **drool / dnsjit** | Replay/engine · CLI/Lua | GPL-3.0 · C + Lua | PCAP → UDP/TCP | Timing `keep`/`multiply`; threads | Estatísticas de replay | Replay realista e DDoS | https://www.dns-oarc.net/tools/dnsjit | `drool` descontinuado; `dnsjit` ativo | **Média** |
| **dnstress** (SafeDNS) | Carga/negativo · CLI | **(não confirmado)** · **(não confirmado)** | UDP, TCP | Níveis 1–10 ou RPS; pacotes válidos e inválidos | QPS/latência (detalhamento não confirmado) | Testa bloqueio de tráfego inválido; múltiplos endereços | https://github.com/safedns/dnstress | Baixa atividade | **Baixa-média** (negative testing) |
| **dnsstresss / dnsstress** | Carga · CLI | MIT · Go | UDP; modo iterativo ou recursivo | Concorrência; fire-and-forget; intervalo de atualização | QPS, respostas/s | Minúsculo e didático | https://github.com/MickaelBergem/dnsstresss | Estagnado | **Baixa** |
| **dnsload** | Carga · CLI | Apache-2.0 · Python | UDP via resolver do sistema ou raw (`--raw`, `--ns`) | Concorrência fixa (`--max`), duração (`--duration`), rampa (`--step`) | Latência de resolução (básico) | Docker; simples; não é alto QPS | https://github.com/lloesche/dnsload | 2 commits, antigo | **Baixa-média** |
| **Forks de dnsperf** | Carga · CLI/biblioteca | Apache-2.0 (DNSPerf); outras **(não confirmado)** · C/Go | Variado: UDP/TCP/DoT/DoH/DoQ conforme fork | Variado | Variado | `DNSPerf/dnsperf` (usado pelo dnsperf.com), `cobblau/dnsperf` (UDP simples), `mgranderath/dnsperf` (biblioteca Go com Do53/DoTCP/DoT/DoH/DoQ) | https://github.com/DNSPerf/dnsperf · https://github.com/mgranderath/dnsperf | Estagnados | **Média-baixa**; `mgranderath` é referência Go, mas sem manutenção |
| **queryparse / pcap-queryparse** | Complemento · CLI | BSD/OARC **(não confirmado)** · C | PCAP → formato dnsperf | n/a | n/a | Extrai queries de uma captura para alimentar dnsperf/resperf | https://www.mankier.com/1/queryparse | Distribuído com dnsperf; legado | **Média** (complemento) |
| **dns-flood** (scripts genéricos) | DoS/flood · script | Variada · Python/Perl/C | UDP/TCP | Flood sem controle de taxa | Nenhuma métrica confiável | **Não é benchmark**; uso legal/ético restrito a alvos autorizados | (sem projeto canônico) | n/a | **Não usar** |

### 3.2 Replay e ferramentas de pacote

| Ferramenta | Categoria / tipo | Licença · linguagem | Transportes | Modelo de carga | Métricas principais | Diferenciais | URL | Versão / atividade | Adequação |
|---|---|---|---|---|---|---|---|---|---|
| **tcpreplay** | Replay L2–L4 · CLI | GPLv3 · C | Qualquer PCAP | Timing original, pps, Mbps ou `topspeed` | Vazão de pacotes; sem métricas DNS | Maduro; reproduz tráfego real, mas não entende DNS | https://tcpreplay.appneta.com/ | Ativo | **Baixa-média** |
| **Ostinato** | Crafting/replay · GUI/CLI | Proprietário desde 2024; última FOSS 1.3.0 GPLv3 · C++/Qt | L2/L3, PCAP | Rajadas/streams; sem estado | Contadores de pacotes | Editor visual; não faz DNS stateful/DoT/DoH | https://ostinato.org/ | Comercial ativo | **Baixa** |
| **TRex** | Tráfego L2–L7 · CLI/API | Apache-2.0 · C/C++/Python | PCAP/YAML; plugin DNS EMU | Stateless/stateful; DPDK; milhões de pps | pps/Mbps, latência; sem RCODE | Escala extrema; complexo | https://github.com/cisco-system-traffic-generator/trex-core | Ativo | **Média** (infra, não conformidade) |

### 3.3 Carga HTTP genérica (DoH via payload DNS)

| Ferramenta | Categoria / tipo | Licença · linguagem | Transportes | Modelo de carga | Métricas principais | Diferenciais | URL | Versão / atividade | Adequação |
|---|---|---|---|---|---|---|---|---|---|
| **h2load** | Carga HTTP/2 e HTTP/3 · CLI | MIT · C++ | HTTP/2, HTTP/3; DoH GET/POST | Número, taxa, duração, threads, conexões | req/s, p50/p95/p99, status HTTP | Valida o transporte DoH; **não valida ID/RCODE DNS** | https://nghttp2.org/documentation/h2load-howto.html | Ativo com nghttp2 | **Alta** para carga de transporte DoH |
| **Vegeta** | Carga HTTP · CLI/biblioteca | MIT · Go | HTTP/1.1, HTTP/2; DoH POST | Taxa constante, duração, workers | req/s, p50/p90/p95/p99, sucesso | HDR histograms; API de ataque | https://github.com/tsenart/vegeta | Ativo | **Média-alta** para DoH |
| **wrk** | Carga HTTP · CLI | Apache-2.0 modificada · C/Lua | HTTP/1.1 apenas | Concorrência, duração, script Lua | req/s, latência média/desvio, erros | Leve; ruim para DoH HTTP/2 | https://github.com/wg/wrk | Manutenção mínima | **Baixa** para DoH |
| **k6** | Carga · CLI/SaaS | AGPL-3.0 · Go | HTTP/1.1, HTTP/2; DNS via `k6/x/dns` (UDP) | VUs, arrival rate, duração, thresholds | req/s, p95, checks; resolução DNS | Ecossistema; DNS nativo limitado a Do53 | https://grafana.com/docs/k6/latest/javascript-api/k6-x-dns/ | Ativo | **Média** |
| **JMeter** | Carga · GUI/CLI | Apache-2.0 · Java | HTTP; DNS via plugin UDP sampler | Threads, rampa, throughput shaping | Latência, throughput, erros | Maduro; DNS não é nativo | https://jmeter.apache.org/ | Ativo | **Baixa-média** |
| **Locust** | Carga · CLI/web | MIT · Python | HTTP; DNS via código/dnspython | Usuários concorrentes, spawn rate | req/s, percentis, falhas | Fácil de estender; não é DNS-native | https://locust.io/ | Ativo | **Baixa** |
| **Gatling** | Carga · CLI | Apache-2.0 · Scala/Java | HTTP-centric; DNS só para resolver o alvo | Injeção de usuários/rampa | Latência/percentis HTTP | Não serve para carga DNS | https://gatling.io/ | Ativo | **Muito baixa** |
| **BlazeMeter** | SaaS · serviço | Proprietário · n/a | Executa JMeter/Gatling/Locust; DNS override | Conforme script | Métricas da ferramenta | Não gera carga DNS nativa | https://www.blazemeter.com/ | Ativo | **Muito baixa** |

### 3.4 Comercial, appliance e SaaS

| Ferramenta | Categoria / tipo | Licença · linguagem | Transportes | Modelo de carga | Métricas principais | Diferenciais | URL | Versão / atividade | Adequação |
|---|---|---|---|---|---|---|---|---|---|
| **Apposite DNS Storm** | Aplicação/VM · comercial | Proprietário · n/a | UDP/TCP; DoT/DoH **(não confirmado)** | Até 2M QPS e 1M clientes emulados (alegação); crawler de 500k domínios | QPS, RCODE, latência, perda; REST API | Escala e emulação de clientes | https://www.apposite-tech.com/products/dns-storm/ | Ativo | **Baixa** (custo); referência de escala |
| **Spirent Avalanche / C200** | Comercial · appliance/VM | Proprietário · n/a | DNS UDP/TCP; DoT/DoH em tráfego misto | Centenas de milhares de QPS (alegação) | QPS, latência, erros; Tcl/REST | Emulação de assinantes e tráfego misto | https://www.viavisolutions.com/en-us/products/avalanche | Ativo (VIAVI) | **Baixa** |
| **Keysight IxLoad** | Comercial · appliance/VM | Proprietário · n/a | DNS client/server; AppReplay/stateless | Alta escala; QPS exato **(não confirmado)** | QPS, latência, erros | Suíte ampla de L4–L7 | https://www.keysight.com/us/en/products/network-test/ixload.html | Ativo | **Baixa** |
| **DNSperf.com / PerfOps** | Monitoramento/benchmark SaaS | Proprietário · n/a | Medição de resolvers públicos (Do53/DoT/DoH conforme oferta) | Testes periódicos de latência, **não carga** | Latência, disponibilidade, comparação | 200+ localizações, medição a cada minuto; dados públicos e privados | https://www.dnsperf.com/ | Ativo | **Baixa** como gerador; útil como baseline |

### 3.5 Observabilidade e complementos

| Ferramenta | Categoria / tipo | Licença · linguagem | Transportes | Modelo de carga | Métricas principais | Diferenciais | URL | Versão / atividade | Adequação |
|---|---|---|---|---|---|---|---|---|---|
| **dnscap** | Captura · CLI | BSD-3-Clause · C | PCAP UDP/TCP | n/a | Pacotes e estatísticas | Filtros, plugins, DITL | https://www.dns-oarc.net/tools/dnscap | Ativo | **Média** (observabilidade) |
| **DSC** | Coletor · CLI/serviço | BSD-3-Clause · Go (2.x) | dnstap, UDP/TCP | n/a | Estatísticas agregadas | InfluxDB/Grafana; servidores ocupados | https://www.dns-oarc.net/tools/dsc | Ativo — 2.16.1 (jul/2026) | **Média** |
| **bulldohzer** | Benchmark DoH/Do53 · CLI | MIT **(não confirmado)** · Node.js **(não confirmado)** | DoH, Do53 | Consultas a resolvers públicos; não é carga extrema | Latência, tabela/gráficos/JSON | Foco em DoH público | https://github.com/commonshost/bulldohzer | (não confirmado) | **Média-baixa** |
| **kdig em loop** | Cliente/bloco de construção · CLI | GPL-3.0 · C | UDP, TCP, DoT, DoH, DoQ | Loop shell; sem taxa controlada | Tempo por consulta | Cobre todos os transportes; não é gerador | https://www.knot-dns.cz/docs/latest/html/man_kdig.html | Ativo (Knot) | **Baixa-média** (smoke/validação) |

---

## 4. Observações por ferramenta

### 4.1 dnsperf e resperf: a referência, com limites claros

`dnsperf` é o padrão de fato para benchmark de servidores autoritativos e, em laboratório,
de resolvers. Ele lê um arquivo de queries, mantém até `-q` consultas em voo, limita a taxa
com `-Q`, usa `-c`/`-T` para clientes/threads e mede latência por consulta. A versão 2.16.0
(agosto/2026) adiciona retomada de sessão TLS e `SSLKEYLOGFILE` para DoT/DoH; a 2.15.0 já
tinha JSON (`-j`) e a 2.11.x introduziu histograma de latência. O repositório migrou para o
Codeberg e o espelho no GitHub foi arquivado em fevereiro/2026.

O ponto importante para o `dnscompliance` é que `dnsperf` **não entrega p95/p99 prontos**:
ele dá média, desvio e histograma. Também é uma ferramenta C/autotools, com dependências
(OpenSSL, ck, ldns, nghttp2, json-c), inadequada para embutir no CLI Go. Seu valor é como
benchmark externo e como referência de semântica (QPS, perda, RCODE, latência).

`resperf` é o irmão de rampa: sobe a taxa linearmente e observa a taxa de resposta, imitando
um resolver com cache. Ele responde “onde está o joelho?”, não “qual é o p99?”. Para
capacidade de resolver/cache, o modelo de rampa é mais informativo que um QPS fixo.

### 4.2 flamethrower: cobertura de transportes e geração modular

`flamethrower` nasceu como alternativa ao `dnsperf` e cobre UDP, TCP, DoT e DoH (GET/POST).
A grande diferença é a arquitetura de geradores de query (`static`, `file`, `randomlabel`,
`randompkt`) e o `--qps-flow`, que permite desenhar uma onda de QPS (por exemplo, 10 QPS por
2 min, 80 QPS por 2 min) para calibrar coleta/monitoração. A saída é JSON por sender, com
enviados, recebidos, timeouts, min/max/média e erros.

Duas limitações: é single-thread (o teto prático é saturar um core; a alegação de ~100k
QPS/core é de apresentação, não medição independente) e não faz replay de PCAP nem DoQ.
Para o `dnscompliance`, é o modelo mais próximo de “carga + funcional” sem a complexidade do
DNS Shotgun.

### 4.3 dnspyre: a melhor referência Go

`dnspyre` é o que mais se aproxima do que o `dnscompliance` poderia ter: Go, MIT, ativo
(v3.12.0, agosto/2026), UDP, TCP, DoT, DoH (HTTP/1.1, /2 e /3) e DoQ. Ele combina taxa,
concorrência, duração e número de consultas, e reporta p50/p95/p99, min/média/max/desvio,
RCODE, CSV/JSON, histograma, plots e métricas Prometheus. Também suporta distribuição
probabilística de nomes e EDE codes.

Ele nasceu de um fork do `dnstrace` e foi reescrito. Para o projeto, há duas leituras
possíveis: (a) **referência de design e de métricas**, sem copiar código; (b) **integração
externa opcional**, chamando o binário e lendo JSON/CSV. Importar o pacote não é compatível
com a regra “sem módulos externos”. A licença MIT permite estudar e reimplementar o modelo.

### 4.4 kxdpgun e DNS Shotgun: scales e realismo

`kxdpgun` (Knot DNS) usa XDP para gerar UDP, TCP e QUIC (DoQ) em volume muito alto. Ele lê
um arquivo de queries, limita QPS, usa lotes e imprime estatísticas em JSON. Não cobre DoT
nem DoH e **não valida a resposta contra a pergunta**; é uma ferramenta de throughput, não
de conformidade. Requer root/capabilities e NIC compatível. Os números de milhões de QPS
(16M UDP, 22,4M com QUIC) são benchmarks do fornecedor.

`DNS Shotgun` (CZ.NIC) é o oposto: replay de PCAP com timing realista, uma conexão por
cliente, mistura de UDP/TCP/DoT/DoH/DoQ e centenas de milhares de clientes. É a melhor
ferramenta para medir o custo de handshake e o comportamento de conexões, mas exige captura
de tráfego, setup complexo e não é adequada para poucas queries. Para o `dnscompliance`,
serve como benchmark externo de tempo real, não como dependência.

### 4.5 dnsmeter, dnsblast, dnstress, dnsstress, dnsload

`dnsmeter` é histórico: UDP IPv4, passos de carga, spoof de origem, CSV e ~900k pps de
alegação; está descontinuado (1.0.2, 2021). `dnsblast` (jedisct1) é um flood UDP simples e
determinístico, útil para smoke test, mas não mede latência com rigor e não cobre TCP/DoT.
A variante Go de `dnsblast` cobre UDP/TCP/DoT, mas a licença não está clara.

`dnstress` (SafeDNS) tem um diferencial interessante: modos de pacotes válidos e inválidos,
para testar se o servidor bloqueia lixo. `dnsstresss`/`dnsstress` são programas minúsculos,
didáticos, com QPS e respostas/s; não substituem um benchmark. `dnsload` é um script Python
(Apache-2.0) que faz concorrência fixa ou rampa com o resolver do sistema ou raw; é simples
e antigo (2 commits), não foi feito para alto QPS.

### 4.6 PowerDNS: quatro ferramentas, nenhuma chamada “dnsperf”

O ecossistema PowerDNS **não tem um `dnsperf` oficial**. As ferramentas relevantes são:

- `dnstcpbench`: carga TCP (ou UDP com fallback), workers, QPS médio/mediano e latência;
  sem rate-limit e uma passada.
- `calidns`: rampa de QPS para calibrar recursor, com ECS e proxy protocol.
- `dnsreplay`: replay de PCAP com comparação de respostas e `speedup`; excelente para
  regressão.
- `dnsbulktest`: resolve listas grandes de domínios (estilo Alexa) e agrega estatísticas.

Todas são GPL-2.0, C++, e acompanham o projeto PowerDNS. Para o `dnscompliance`, `dnsreplay`
é o modelo mais útil (regressão com tráfego real) e `dnstcpbench` é o mais simples para TCP.

`dnsdist` não é um gerador de carga: é um proxy/load balancer DNS com console e regras. Ele
pode ser o **alvo** de `dnsperf`, `dnstcpbench` ou `dnspyre`, mas não substitui nenhum deles.

### 4.7 Forks e o nome “dnsperf”

Há confusão legítima entre:

- **DNS-OARC/dnsperf**: o projeto canônico, Apache-2.0, ativo.
- **DNSPerf/dnsperf**: fork usado pelo serviço dnsperf.com; Apache-2.0.
- **cobblau/dnsperf**: implementação C simples, single-process, UDP, com opções próprias.
- **mgranderath/dnsperf**: biblioteca Go com Do53/DoTCP/DoT/DoH/DoQ, focada em medir uma
  query; última atividade em 2022.
- **dnsperf-go / dnsperfgo**: nome usado por wrappers e experimentos (por exemplo, em
  `kubernetes/perf-tests`); não há um projeto canônico único **(não confirmado)**.
- **dnsperf.com**: serviço de monitoramento/benchmark, não o binário.

Para o projeto, só o canônico e o `dnspyre` merecem atenção. Forks antigos podem ter
licenças e bugs não corrigidos.

### 4.8 Ferramentas HTTP genéricas: medem transporte, não DNS

`h2load` é a melhor opção para carga DoH em nível de transporte: HTTP/2 e HTTP/3, GET/POST,
taxa/duração/concorrência e p50/p95/p99. Ele não valida ID, pergunta, RCODE ou conteúdo DNS;
só mede a resposta HTTP. `Vegeta` (Go, MIT) faz o mesmo com taxa constante e HDR histograms,
e é fácil de integrar em scripts. `wrk` é HTTP/1.1 e não serve para DoH moderno. `k6` tem uma
extensão DNS nativa (`k6/x/dns`) que resolve A/AAAA via UDP (Do53), mas não cobre DoT/DoH;
para DoH, usa-se HTTP normal. `JMeter`, `Locust` e `Gatling` não são DNS-native: o primeiro
depende de plugin UDP, o segundo de código customizado e o terceiro só resolve o alvo.
`BlazeMeter` executa esses scripts e faz override de DNS, mas não gera carga DNS.

Conclusão: para DoH, `h2load`/`Vegeta` são complementos úteis; para DoT/DoQ, não há atalho
HTTP — é preciso uma ferramenta DNS ou implementação própria.

### 4.9 Comercial: números não auditáveis

Apposite DNS Storm, Spirent Avalanche/C200 e Keysight IxLoad são suítes de teste de escala
com emulação de clientes, QPS, RCODE, latência e perda. Os números (2M QPS, 1M clientes,
centenas de milhares de QPS) são **alegações de fornecedor**, sem metodologia pública
comparável. Apposite não confirma DoT/DoH; Spirent declara DoT/DoH em tráfego misto; Keysight
não publica o QPS DNS exato. Para o `dnscompliance`, o valor é entender o que o mercado mede,
não copiar a arquitetura.

`DNSperf.com`/PerfOps é outro produto: monitoramento comparativo de resolvers públicos, com
200+ localizações e medições por minuto. Não é um gerador de carga; é uma fonte de baseline
de latência/disponibilidade.

### 4.10 Observabilidade: dnscap, DSC e captura

`dnscap` e `DSC` não geram carga: capturam e agregam. `dnscap` é útil para obter PCAPs reais
que depois alimentam `dnsreplay`, `drool`, `DNS Shotgun` ou `tcpreplay`; `DSC` agrega
estatísticas de servidores ocupados e exporta para InfluxDB/Grafana. Para o `dnscompliance`,
são complementos de laboratório, não funcionalidades do CLI.

---

## 5. Leitura transversal

### 5.1 Matriz de transportes

| Ferramenta | UDP | TCP | DoT | DoH | DoQ | Replay PCAP |
|---|---|---|---|---|---|---|
| dnsperf | ✅ | ✅ | ✅ | ✅ (H2) | ❌ | ❌ |
| resperf | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| flamethrower | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| dnspyre | ✅ | ✅ | ✅ | ✅ (H1/H2/H3) | ✅ | ❌ |
| dnstrace | ✅ | ✅ | ✅ | ✅ (H1/H2) | ❌ | ❌ |
| dnsblast (Go) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| dnsmeter | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ (payload) |
| queryperf | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| dnstcpbench | ✅ (fallback) | ✅ | ❌ | ❌ | ❌ | ❌ |
| calidns | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| dnsreplay | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ |
| kxdpgun | ✅ | ✅ | ❌ | ❌ | ✅ | ❌ |
| DNS Shotgun | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| drool/dnsjit | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ |
| dnstress | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| h2load | ❌ | ❌ | ❌ | ✅ (H2/H3) | ❌ | ❌ |
| Vegeta | ❌ | ❌ | ❌ | ✅ (H1/H2) | ❌ | ❌ |
| k6/xk6-dns | ✅ | ❌ | ❌ | via HTTP | ❌ | ❌ |
| kdig loop | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| TRex | via template | via template | via template | via template | via template | ✅ |

Legenda: ✅ suporte declarado; ❌ não suportado; “via template/HTTP” significa que a
ferramenta não fala DNS nativamente e exige payload/script.

### 5.2 Armadilhas de medição

1. **Open-loop vs closed-loop.** Ferramentas de concorrência (ex.: `dnsperf -q`) reduzem a
   taxa quando o servidor fica lento; ferramentas de taxa fixa (ex.: `-Q`, `kxdpgun -Q`)
   mantêm a chegada e revelam fila/descarte. As duas visões são úteis, mas não são
   intercambiáveis. O `dnscompliance` deve declarar qual modelo usa.
2. **Coordinated omission.** Se o gerador espera a resposta para agendar a próxima query,
   latências altas somem. Medir a partir do instante de envio e impor taxa independente
   evita esse viés.
3. **Cache e nomes repetidos.** Benchmarks de resolver com poucos nomes medem cache, não
   resolução. Use nomes únicos ou uma distribuição realista; se medir cache, diga isso.
4. **Perda vs timeout.** UDP não distingue “servidor lento” de “pacote perdido” sem
   retransmissão/ID. Conte timeout, resposta com ID errado, resposta truncada e RCODE
   separadamente.
5. **Handshake.** DoT/DoH/DoQ incluem TLS/QUIC; reutilizar conexão mede regime permanente,
   abrir por query mede custo de handshake. DNS Shotgun e `kdig` ajudam a ver os dois.
6. **DoH HTTP/2.** Multiplexação, limites de stream e uma conexão por cliente mudam o
   resultado. `h2load` mede o HTTP; não mede a semântica DNS.
7. **Validação.** Muitas ferramentas contam qualquer resposta como sucesso. O
   `dnscompliance` deve validar ID, pergunta, RCODE e, quando aplicável, conteúdo.
8. **Ambiente.** Loopback, offload de NIC, XDP, pinning de CPU, portas de origem e MTU
   alteram o teto. Números de QPS sem descrição de hardware são anedota.
9. **Ética/legal.** Só execute carga contra servidores que você controla ou tem autorização
   explícita. Floods e “stress” contra serviços públicos podem configurar abuso.

### 5.3 O que cada classe de ferramenta realmente responde

- **dnsperf/resperf/flamethrower/dnspyre**: “qual QPS/latência/perda deste servidor sob esta
  carga e este transporte?”
- **kxdpgun/TRex**: “qual o teto de pacotes/QPS deste hardware/rede?”
- **DNS Shotgun/dnsreplay/drool/tcpreplay**: “como este servidor se comporta com tráfego real
  e conexões reais?”
- **h2load/Vegeta**: “qual o custo do transporte DoH, ignorando a semântica DNS?”
- **Apposite/Spirent/Keysight**: “como emular muitos clientes e medir escala?” (com números
  de fornecedor)
- **dnscap/DSC**: “o que está acontecendo na produção?” (não é carga)
- **dnsperf.com**: “como meus resolvers públicos comparam em latência/disponibilidade?”

---

## 6. Adequação ao `dnscompliance`

### 6.1 Situação atual

O `dnscompliance` já tem o essencial para um modo de carga: codec DNS próprio
(`internal/dnsmsg`), transportes centralizados (`exchangeUDP/TCP/TLS/DoH`), timeout por
consulta, CLI com flags e relatório PASS/FAIL/WARN/INFO/SKIP. Falta:

- gerador de consultas em taxa/concorrência;
- histograma e percentis (p50/p95/p99);
- contabilização de perda, timeout, ID errado, truncamento e RCODE sob carga;
- separação clara entre “conformidade” (Required) e “desempenho” (informativo).

### 6.2 Recomendação principal: modo de carga nativo, stdlib

Implementar um modo `-load` (ou subcomando `load`) em Go puro, reutilizando
`internal/dnsmsg` e os transportes existentes:

- **UDP e TCP primeiro**; **DoT** com `crypto/tls`; **DoH** com `net/http` (HTTP/2 nativo).
- **DoQ** não é viável com a stdlib; deixar como “não suportado” ou delegação externa
  explícita. Não adicionar `quic-go` só para isso, a menos que a regra “sem módulos
  externos” seja revista.
- Modelo de carga com **taxa alvo + concorrência máxima** (token bucket + semáforo),
  duração, warmup e limite de consultas em voo. Registrar o instante de envio e o de
  conclusão por consulta.
- Métricas: QPS efetivo, p50/p95/p99, min/média/max/desvio, perda/timeout, RCODE, ID
  inesperado, respostas truncadas, erros de conexão/TLS. Histograma com buckets fixos
  (sem dependências) e saída JSON/CSV.
- Validação: conferir ID, pergunta (nome/tipo/classe) e RCODE; não contar resposta
  inválida como sucesso.
- Segurança: exigir `-load` explícito, limitar QPS padrão, avisar sobre alvos públicos e
  nunca disparar carga sem o usuário pedir. Em testes, usar `internal/mockdns`.
- Exit code: resultados de carga são **informativos**; não alteram o código de saída, a
  menos que `--strict` seja usado e o usuário tenha pedido “falhar se p95 > X”.

Flags sugeridas:

```
-load
-load-transport udp|tcp|dot|doh
-load-qps 1000
-load-duration 10s
-load-concurrency 50
-load-warmup 2s
-load-file queries.txt
-load-json
-load-timeout 2s
```

### 6.3 Integração externa opcional

Para não reinventar o mundo, oferecer adaptadores **opcionais** que só funcionam se o binário
estiver instalado e o usuário passar uma flag explícita:

- `dnsperf`: benchmark maduro, UDP/TCP/DoT/DoH, JSON (`-j`) a partir de 2.15.
- `dnspyre`: cobre DoQ e HTTP/3, saída JSON/CSV e percentis.
- `flamethrower`: cobertura de transportes e `--qps-flow`, JSON por sender.
- `kxdpgun`: teto de throughput/DoQ, requer root.

O `dnscompliance` não deve baixar/instalar binários, nem depender deles para o caminho
principal. O adaptador deve validar versão, montar argumentos, ler JSON/CSV e normalizar
métricas. Isso mantém o CLI stdlib e evita licenças AGPL/GPL no código (chamar processo
externo é diferente de linkar).

### 6.4 O que não fazer

- Não importar `dnspyre`, `dnsperf-go` ou `quic-go` no módulo: viola “sem módulos externos”.
- Não copiar código AGPL (k6, DNS Shotgun) para dentro do projeto.
- Não usar `dnsperf` como biblioteca: é C/autotools, com dependências pesadas.
- Não prometer DoQ com stdlib: não existe suporte QUIC na biblioteca padrão do Go.
- Não misturar resultado de carga com conformidade Required: carga é desempenho, não RFC.

### 6.5 Testes e mock

Estender `internal/mockdns` com contadores de QPS, atraso configurável e talvez perda
simulada, para testar o modo de carga offline. Casos:

- UDP/TCP a 1k QPS por 2 s, com p95 > 0 e zero perda;
- timeout artificial, para garantir contagem de perda;
- resposta com ID trocado, para garantir que não conta como sucesso;
- DoH com HTTP/2 e payload `application/dns-message`;
- concorrência máxima, para verificar que o semáforo não estoura.

---

## 7. Recomendações

1. **Curto prazo**: modo de carga nativo UDP/TCP, taxa + concorrência, p50/p95/p99, perda e
   RCODE, reutilizando `internal/dnsmsg`. É o maior valor com o menor risco.
2. **Médio prazo**: DoT via `crypto/tls` e DoH via `net/http` (HTTP/2), com validação de ID,
   pergunta e RCODE.
3. **Benchmark externo**: documentar receitas com `dnsperf` (referência), `dnspyre`
   (transportes/percentis) e `flamethrower` (qps-flow). Não embutir.
4. **DoQ**: deixar para integração externa (`dnspyre`, `kxdpgun`, DNS Shotgun) ou revisar a
   regra de dependências; não fingir suporte.
5. **Honestidade do relatório**: separar “não suportado” de “NODATA válido” de “não
   exercitado”, como já faz o resto do projeto; carga deve ser INFO, não PASS/FAIL.
6. **Segurança**: `-load` explícito, limites padrão, aviso para alvos públicos e testes
   sempre contra `internal/mockdns`.

---

## 8. Fontes

### DNS-OARC e ferramentas DNS

- https://www.dns-oarc.net/tools/dnsperf
- https://codeberg.org/DNS-OARC/dnsperf
- https://codeberg.org/DNS-OARC/dnsperf/releases
- https://github.com/DNS-OARC/dnsperf (espelho arquivado)
- https://github.com/DNS-OARC/flamethrower
- https://github.com/DNS-OARC/flamethrower/releases
- https://www.dns-oarc.net/tools/dnsmeter
- https://github.com/jedisct1/dnsblast
- https://github.com/sandeeprenjith/dnsblast
- https://github.com/Tantalor93/dnspyre
- https://github.com/Tantalor93/dnspyre/releases
- https://github.com/redsift/dnstrace
- https://www.dns-oarc.net/tools/dnsjit
- https://www.dns-oarc.net/tools/drool
- https://www.dns-oarc.net/tools/dnscap
- https://www.dns-oarc.net/tools/dsc
- https://www.mankier.com/1/queryparse (queryparse, distribuído com dnsperf)

### PowerDNS

- https://doc.powerdns.com/authoritative/manpages/dnstcpbench.1.html
- https://doc.powerdns.com/authoritative/manpages/calidns.1.html
- https://doc.powerdns.com/authoritative/manpages/dnsreplay.1.html
- https://doc.powerdns.com/authoritative/manpages/dnsbulktest.1.html

### Knot/CZ.NIC

- https://www.knot-dns.cz/docs/latest/html/man_kxdpgun.html
- https://www.knot-dns.cz/docs/latest/html/man_kdig.html
- https://dns-shotgun.readthedocs.io/
- https://gitlab.nic.cz/knot/shotgun
- https://github.com/CZ-NIC/shotgun (espelho)

### Outras ferramentas DNS

- https://github.com/safedns/dnstress
- https://github.com/MickaelBergem/dnsstresss
- https://github.com/lifenjoiner/dnsstress
- https://github.com/lloesche/dnsload
- https://github.com/DNSPerf/dnsperf
- https://github.com/cobblau/dnsperf
- https://github.com/mgranderath/dnsperf
- https://github.com/kubernetes/perf-tests (wrappers `dnsperfgo`; não confirmado)
- https://github.com/commonshost/bulldohzer

### HTTP/genérico

- https://nghttp2.org/documentation/h2load-howto.html
- https://github.com/tsenart/vegeta
- https://github.com/wg/wrk
- https://grafana.com/docs/k6/latest/javascript-api/k6-x-dns/
- https://jmeter.apache.org/
- https://locust.io/
- https://gatling.io/
- https://www.blazemeter.com/

### Pacotes/replay

- https://tcpreplay.appneta.com/
- https://ostinato.org/
- https://github.com/cisco-system-traffic-generator/trex-core

### Comercial/SaaS

- https://www.apposite-tech.com/products/dns-storm/
- https://www.viavisolutions.com/en-us/products/avalanche
- https://www.keysight.com/us/en/products/network-test/ixload.html
- https://www.dnsperf.com/

---

## Apêndice A — nomes citados que não foram confirmados

| Nome | Situação | Observação |
|---|---|---|
| **dnperf** | Não localizado como projeto canônico | Provável confusão com `dnsperf` ou `dnspyre`. Não há repositório/documentação primária que sustente um “dnperf” distinto. |
| **mdnsperf** | Não localizado | Pode ser confundido com ferramentas de mDNS (`dns-sd`, `mDNSResponder`) ou com benchmarks de DNS comuns. Não há projeto canônico com esse nome. |
| **dohly** | Não localizado como gerador de carga | O nome aparece em contextos de DoH, mas não foi possível confirmar um projeto de benchmark/carga. Não usar como referência. |
| **loaddns** | Não localizado como projeto distinto | Pode ser um alias/erro de digitação de `dnsload` (lloesche) ou de um serviço comercial. |
| **pcap2dns** | Não confirmado | O complemento canônico da DNS-OARC é `queryparse`/`pcap-queryparse`; “pcap2dns” pode ser script de terceiro. |
| **dns-flood** | Genérico | Existem vários scripts com esse nome; nenhum é benchmark com métricas confiáveis. Uso restrito a alvos autorizados. |

## Apêndice B — alegações de fornecedor (não auditadas)

| Ferramenta | Alegação | Status |
|---|---|---|
| Apposite DNS Storm | Até 2M QPS e 1M clientes emulados; crawler de 500k domínios | Marketing do fornecedor; sem metodologia pública |
| Spirent Avalanche/C200 | Centenas de milhares de QPS DNS; DoT/DoH em tráfego misto | Marketing; números exatos não confirmados |
| Keysight IxLoad | Alta escala DNS | Marketing; QPS DNS exato não publicado |
| kxdpgun | 16M QPS UDP; 22,4M QPS com QUIC | Benchmark do fornecedor (CZ.NIC), hardware específico |
| dnsmeter | >900k pps | Alegação histórica do projeto |
| flamethrower | ~100k QPS em um core | Alegação de apresentação; depende de hardware/consulta |
| dnsperf.com | 200+ localizações, medição por minuto | Descrição do serviço; não é benchmark independente de QPS |

---

## Apêndice C — resumo em uma frase por ferramenta

- **dnsperf**: referência de carga DNS, UDP/TCP/DoT/DoH, métricas sólidas, sem p95 pronto.
- **resperf**: rampa para achar o joelho do resolver.
- **flamethrower**: carga + funcional, geradores modulares, single-thread.
- **dnsmeter**: volume UDP com spoof, descontinuado.
- **dnsblast**: flood UDP simples; variante Go cobre TCP/DoT, licença incerta.
- **dnspyre**: melhor referência Go; cobre DoQ e percentis.
- **dnstrace**: ancestral do dnspyre, estagnado.
- **queryperf**: legado BIND, UDP, arquivado.
- **dnstcpbench**: TCP simples da PowerDNS.
- **calidns**: rampa para recursor/cache.
- **dnsreplay**: replay de PCAP com comparação de respostas.
- **dnsbulktest**: resolução em massa estilo Alexa.
- **kxdpgun**: teto de throughput com XDP, UDP/TCP/DoQ.
- **DNS Shotgun**: replay realista multi-protocolo, muitos clientes.
- **drool/dnsjit**: replay e engine de PCAP.
- **dnstress**: carga com pacotes válidos/inválidos.
- **dnsstresss/dnsstress**: minúsculos, didáticos.
- **dnsload**: script Python de concorrência/rampa, antigo.
- **tcpreplay**: replay L2–L4 sem semântica DNS.
- **Ostinato**: crafting visual, não stateful.
- **TRex**: escala L2–L7, DNS via template.
- **h2load**: melhor carga de transporte DoH.
- **Vegeta**: carga HTTP com HDR histograms.
- **wrk**: HTTP/1.1, inadequado para DoH H2.
- **k6**: carga com extensão DNS limitada a Do53.
- **JMeter/Locust/Gatling**: genéricos, DNS não nativo.
- **BlazeMeter**: SaaS que executa scripts, não gera DNS.
- **Apposite/Spirent/Keysight**: comercial, números de fornecedor.
- **DNSperf.com**: monitoramento, não carga.
- **dnscap/DSC**: observabilidade, não carga.
- **bulldohzer**: benchmark de DoH público.
- **kdig loop**: bloco de construção para smoke test.
