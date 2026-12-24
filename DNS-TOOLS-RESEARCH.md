# Ferramentas de teste, homologação e stress de DNS — panorama consolidado

> **Snapshot:** 11/dez/2026
> **Escopo:** softwares, serviços e plataformas que testam, homologam, validam,
> monitoram, estressam ou auditam servidores DNS (autoritativos e resolvedores).
> **Método:** seis frentes de busca independentes, cada uma com relatório próprio
> (anexos em `docs/research/`), consolidadas neste documento.
> **Público-alvo:** decisões de escopo, posicionamento e roadmap do `dnscompliance`.

**Legenda:** `n/c` = não confirmado em fonte primária · `★` = estrelas no GitHub
na data do snapshot · **Relev.** = relevância para o `dnscompliance`
(Alta/Média/Baixa). Preços e alegações de fornecedor estão marcados como tal.

---

## Índice

1. [Sumário executivo](#1-sumário-executivo)
2. [Metodologia e cobertura](#2-metodologia-e-cobertura)
3. [Taxonomia: que pergunta cada classe responde](#3-taxonomia-que-pergunta-cada-classe-responde)
4. [Catálogo consolidado](#4-catálogo-consolidado)
   - 4.1 [Conformidade e homologação](#41-conformidade-e-homologação)
   - 4.2 [Stress, carga e benchmark](#42-stress-carga-e-benchmark)
   - 4.3 [Comercial, SaaS e ITIM](#43-comercial-saas-e-itim)
   - 4.4 [Oráculos, harnesses e implementações](#44-oráculos-harnesses-e-implementações)
   - 4.5 [Segurança, recon e fuzzing](#45-segurança-recon-e-fuzzing)
   - 4.6 [Propagação, higiene e cauda longa](#46-propagação-higiene-e-cauda-longa)
5. [Matriz de cobertura por transporte e capacidade](#5-matriz-de-cobertura-por-transporte-e-capacidade)
6. [Lacunas do mercado e posicionamento do dnscompliance](#6-lacunas-do-mercado-e-posicionamento-do-dnscompliance)
7. [Recomendações práticas](#7-recomendações-práticas)
8. [Armadilhas, homônimos e itens não confirmados](#8-armadilhas-homônimos-e-itens-não-confirmados)
9. [Ética, legalidade e operação](#9-ética-legalidade-e-operação)
10. [Fontes consolidadas](#10-fontes-consolidadas)
11. [Anexos](#11-anexos)

---

## 1. Sumário executivo

1. **Volume:** as seis frentes catalogaram **324 entradas brutas** (com forte
   sobreposição). Após deduplicação, este documento reúne **cerca de 200
   ferramentas/produtos distintos**, de suítes de conformidade a geradores de
   carga, validadores de zona, fuzzers e monitoramento SaaS.
2. **Não foi encontrado um CLI FOSS com o escopo exato do `dnscompliance`:**
   as suítes amplas (Zonemaster, Gonemaster, ZoneCheck, DNSViz) param em
   UDP/TCP; as ferramentas com DoT/DoH/DoQ (kdig, DNSDiag, dnspython, dnspyre)
   medem ou consultam, mas não emitem veredito PASS/FAIL por requisito RFC.
3. **Zonemaster é o padrão de fato em homologação de delegação** (BSD-2, Perl,
   dezenas de casos com ID, severidade e RFC). **Gonemaster** prova que o modelo
   é portável para Go (80+ casos, score A+–F, ativo em dez/2026).
4. **O ICANN RST v2.0 é a única referência pública, entre as catalogadas, de
   homologação que cobre UDP+TCP+DoT+DoH+DoQ + EDNS + DNSSEC**, com specs em
   BSD-3 e perfil Zonemaster (`rst.json`). O runner é fechado, mas as specs são
   reaproveitáveis.
5. **DNS Scanner (dnsscanner.net) é o concorrente funcional mais próximo**:
   141 testes/18 categorias, DoT/DoH/DoQ, AXFR, EDNS/cookies/EDE, score A–F.
   É SaaS fechado e os números são alegação do fornecedor.
6. **Carga:** `dnsperf` 2.16.0 continua a referência externa; **`dnspyre`
   (MIT, Go) é a melhor referência de design** — UDP/TCP/DoT/DoH H1/H2/H3/DoQ,
   p50/p95/p99, JSON/CSV. PowerDNS tem `dnstcpbench`, `calidns`, `dnsreplay` e
   `dnsbulktest`; `kxdpgun` cobre UDP/TCP/DoQ em escala XDP.
7. **Monitoramento comercial não faz homologação RFC:** mede disponibilidade,
   resposta esperada, propagação e latência. Os mais completos são ThousandEyes
   (12 tipos + DNS Trace + DNSSEC), ManageEngine OpManager (único com DoH
   explícito) e Dotcom-Monitor (cadeia DS→DNSKEY→RRSIG).
8. **EDNS tem dono claro:** a matriz do ISC (`ednscomp`/`genreport`) e o
   `dns-rfc-lint`, que oferece 29 regras com IDs estáveis (`RFC1035-…`,
   `RFC6891-…`) e níveis MUST/SHOULD — ideal para rastrear achados no relatório.
9. **AXFR é diferencial barato:** só ZoneCheck, `dig`/`kdig`/`drill`, DNS
   Scanner e `mdaxfr` o exercitam; nas suítes amplas ele não aparece.
10. **DoQ é o maior buraco FOSS:** só `kdig`, DNSDiag, `dnspyre`, `godnsbench`,
    `kxdpgun` e alguns benchmarks Go recentes cobrem QUIC/DoQ.
11. **Segurança/fuzzing completam a homologação:** `dnsx`, `dnsrecon` e NSE
    `dns-*` para superfície/AXFR/recursão; `dnssec-verify`/`validns`/`delv` para
    DNSSEC; AFL++/boofuzz/corpus CZ-NIC para robustez de parser.
12. **Posicionamento:** o `dnscompliance` é o único CLI aberto **entre os
    catalogados** que combina UDP+TCP+DoT+DoH, EDNS, varredura de tipos,
    negativos, DNSSEC, AXFR, latência e veredito por RFC no mesmo relatório.
    Faltam: DoQ, modo de carga, IDs de regra estáveis, diff de PCAP dourado e
    harness de fuzz nativo.

---

## 2. Metodologia e cobertura

A pesquisa foi dividida em **seis frentes independentes**, cada uma com
relatório próprio (ver [Anexos](#11-anexos)). Todas usaram fontes primárias
(site oficial, documentação ou repositório) e marcaram explicitamente o que não
foi possível confirmar.

| Frente | Foco | Ferramentas de busca usadas | Entradas |
|---|---|---|---|
| 01 | Conformidade e homologação | web search, sites oficiais, GitHub API | 29 |
| 02 | Stress, carga e benchmark | web search, docs DNS-OARC/PowerDNS/Knot, GitHub | 41 |
| 03 | Comercial, SaaS e ITIM | web search, páginas de produto, docs, preços públicos | 34 |
| 04 | GitHub e registries | GitHub Search API (61 consultas), PyPI, npm, crates.io, pkg.go.dev, awesome lists | 98 |
| 05 | OARC/RIPE/ICANN/IETF | web search, docs OARC/RIPE/ICANN, GitHub, RFCs | 71 |
| 06 | Segurança, recon e fuzzing | web search, GitHub API, NSEDoc, docs BIND/OARC | 51 |

**Cobertura da frente 04:** 61 consultas à GitHub Search API (`dns test`,
`dns benchmark`, `dns stress`, `dns compliance`, `dns fuzz`, `doh test`,
`topic:dns-testing`, etc.); índice PyPI com ~1.101 nomes contendo `dns`;
buscas no npm, crates.io, pkg.go.dev; listas awesome-selfhosted/awesome-dns.

**Limitações:**

- Estrelas, versões e atividade são um **retrato de 11/dez/2026**; o GitHub
  impôs rate limit em parte das consultas de metadados.
- Preços de produtos comerciais são de lista, em USD, e mudam com frequência.
- Alegações de QPS de appliances (Apposite, Spirent, Keysight) **não são
  auditáveis** e estão marcadas como alegação.
- Itens sem fonte primária confirmada estão marcados `n/c` e listados na
  [seção 8](#8-armadilhas-homônimos-e-itens-não-confirmados).
- A pesquisa foi **somente web**: nada foi instalado, clonado ou executado.

---

## 3. Taxonomia: que pergunta cada classe responde

| Classe | Pergunta que responde | Exemplos | Limite típico |
|---|---|---|---|
| **Conformidade/homologação** | A delegação/zona respeita RFCs e boas práticas? | Zonemaster, Gonemaster, DNSViz, ICANN RST, DNS Scanner | Muitas param em UDP/TCP; poucas olham AXFR/DoQ |
| **Carga/stress/benchmark** | Quantos QPS, com que latência e perda? | dnsperf, dnspyre, flamethrower, kxdpgun, dnsreplay | Não emitem veredito de conformidade |
| **Monitoramento sintético/SaaS** | O serviço está disponível e respondendo o esperado? | ThousandEyes, Catchpoint, UptimeRobot, Site24x7 | Não validam semântica RFC; alerta ≠ homologação |
| **ITIM/observabilidade** | O DNS está saudável ao longo do tempo? | Zabbix, PRTG, Nagios/Icinga, ManageEngine | Checks simples, sem matriz EDNS/DNSSEC profunda |
| **DDI/provedor autoritativo** | Gerir/entregar DNS com política e visibilidade | Infoblox, BlueCat, EfficientIP, Route 53, Cloudflare | Não auditam protocolo de terceiros |
| **Oráculo/harness** | O que uma implementação de referência responde? | `dig`, `delv`, `kdig`, `drill`, `unbound-host`, deckard | Ferramenta de bancada, não relatório |
| **Segurança/recon/fuzzing** | Qual a superfície e a robustez a abuso? | dnsx, massdns, dnsrecon, AFL++, boofuzz | Ofensivo, ruidoso ou exige laboratório |
| **Validação de zona** | O zonefile está sintática e semanticamente correto? | validns, `ldns-verify-zone`, `dnssec-verify`, kzonecheck | Valida arquivo, não a delegação publicada |

## 4. Catálogo consolidado

As tabelas abaixo estão organizadas pela **pergunta principal** que a ferramenta
responde. Uma mesma ferramenta pode aparecer em mais de uma seção quando tem
papel duplo (ex.: `kdig` é cliente/oráculo e gerador de carga em loop); nesses
casos a linha principal fica na seção mais adequada e as demais são citadas
como referência cruzada.

### 4.1 Conformidade e homologação

| Ferramenta | Tipo · licença · lang | Transportes | O que testa | Diferencial / limite | URL · atividade | Relev. |
|---|---|---|---|---|---|---|
| **Zonemaster** (engine/backend/cli/gui) | FOSS · BSD-2 · Perl | UDP, TCP | Delegação, NS/glue, SOA/serial, wildcard, NXDOMAIN/NODATA, DS↔DNSKEY, assinaturas, algoritmos; dezenas de casos com ID e severidade | Melhor taxonomia pública de casos; CLI + API JSON-RPC + GUI; testa domínio não delegado. **Não cobre DoT/DoH/DoQ**; AXFR n/c | github.com/zonemaster/zonemaster · CLI 8.0.3 / Engine 9.0.1 (2026-10) | **Alta** |
| **Gonemaster** | FOSS · BSD-2 (estilo ZM) · Go | UDP, TCP | 80+ casos: delegação, consistência, DNSSEC, blocklist de chaves, cookies, EDE, NSID, ZONEMD, CSYNC, CAA, SPF | Reimplementação Go com score 0–100 e nota A+–F; `--save/--restore`; plugin Nagios e ponte MCP | codeberg.org/pawal/gonemaster · ativo 2026-12 | **Alta** |
| **DNSViz** (`probe`, `grok`, `graph`) | FOSS · GPL-2.0+ · Python | UDP, TCP | Cadeia DNSSEC do root ao filho, DS/DNSKEY/RRSIG, NSEC/NSEC3, referrals, glue, EDNS/cookies | JSON + grafos + `dnsviz.net`; melhor diagnóstico visual de DNSSEC. Sem transportes cifrados | github.com/dnsviz/dnsviz · 0.11.2 (2026-10) | **Alta** |
| **ZoneCheck** (AFNIC) | FOSS · GPLv3 · Ruby | UDP, TCP, ICMP, AXFR | ~30+ testes: conectividade, NS/glue, lame, sub-rede, 512 B, SOA/MX, perfis (`.fr`, reverse, RFC), DNSSEC | Perfis XML por registro/país; CLI/CGI/GUI. Legado (3.0.5, ~2010); site 502 em 2026-12 | zonecheck.fr · Debian `3.0.5-3` | Média |
| **DNSCheck** (.se) | FOSS (n/c) · Perl | UDP, TCP | Delegação, NS, SOA, DNSSEC básico | Antecessor do Zonemaster; `dnscheck.iis.se` hoje roda Zonemaster | dnscheck.iis.se · descontinuado | Baixa |
| **ISC DNS Compliance Testing** (`genreport`, `ednscomp`) | FOSS ISC (licença n/c) · C | UDP, TCP | Matriz EDNS: sem OPT, EDNS0, BADVERS, opção/flag desconhecida, DO, cookie, 512 B, EDNS→TCP | Melhor catálogo EDNS para copiar casos; `genreport` em lote; série histórica | gitlab.isc.org/isc-projects/DNS-Compliance-Testing · atividade n/c | **Alta** |
| **ICANN RST v2.0** (DNS/DNSSEC) | Specs públicas · BSD-3; runner fechado | UDP, TCP, **DoT, DoH, DoQ** | Suíte DNS derivada do Zonemaster; consistência entre transportes; apex SOA/NS/DNSKEY/NSEC3PARAM/TXT; glue; DS↔DNSKEY; rollover | Única referência pública com DoT/DoH/DoQ + EDNS (DO/NSID/ZONEVERSION); perfil `rst.json`; teste distribuído e API | icann.github.io/rst-test-specs · specs **v2026.09** | **Alta** |
| **ICANN Name Collision Observatory** | Serviço público · fechado | n/a | Magnitude de consultas por string/TLD, risco de colisão | Dados históricos de root/Cloudflare/QAX; não é conformidade de protocolo | newgtldprogram-nco.icann.org · desde 2026 | Baixa |
| **Internet.nl** | FOSS (licença n/c) + SaaS · Python | DNS via resolvedor | DNSSEC, DANE/TLSA, STARTTLS, DMARC/DKIM/SPF, IPv6, RPKI; score por subteste | Norma holandesa “pas-toe-of-leg-uit”; API de lote; não cobre DoT/DoH autoritativo | internet.nl · v1.12.1 (2026) | Média |
| **SIDN Labs DNS Workbench** | FOSS (licença n/c) + SaaS | UDP, TCP, AXFR/TSIG | 421 zonas em 5 implementações: RR types exóticos, árvore `bad-dnssec`, delegações, NSEC3 opt-out, CNAME no apex | Corpus de fixtures e árvore deliberadamente quebrada para testar validadores; em descontinuação | workbench.sidnlabs.nl | Média |
| **DNS Scanner** (dnsscanner.net) | SaaS · preço/licença n/c | UDP, TCP, **DoT, DoH, DoQ**, DDR, ECH | 141 testes/18 categorias: protocolo, fragmentação/TC, malformados, EDNS/cookies/EDE, DNSSEC, AXFR, open resolver, amplificação, 0x20, RRL | Concorrente funcional mais próximo; score A–F; números são **alegação do fornecedor** | dnsscanner.net/tests · ativo 2026 | **Alta** |
| **dns-test / conformance-tests** (hickory) | FOSS · Apache-2.0 + MIT · Rust | UDP, TCP (rede Docker; dig/delv/tshark) | DNSSEC, negativos, CNAME/DNAME, tipos desconhecidos, opcodes, EDNS, pipeline TCP | Redes efêmeras isoladas, sem Internet; sujeito trocável; módulos por RFC/seção | github.com/hickory-dns/hickory-dns (`conformance/`) · ativo 2026 | Média |
| **Ferret + FerretDataset** | FOSS · MIT · C#/Docker | UDP, TCP | Geração simbólica + teste diferencial de BIND/NSD/Knot/PowerDNS (~13,5 mil testes) | Achou ~30 bugs; dataset público de zonas válidas/inválidas; pesquisa, não operação | github.com/dns-groot/Ferret · ~2021/2022 | Média |
| **dns-rfc-lint** | FOSS · AGPL-3.0 (PyPI; README diz MIT) · Python | Offline (pcap) | 29 regras RFC 1035/6891 + análise stateful query↔resposta; NODATA informativo | Regras com ID estável (`RFC1035-4.1.1-ZBITS`), níveis MUST/SHOULD, 75 testes, JSON para CI | pypi.org/project/dns-rfc-lint · 1.0.0 (2026-03) | **Alta** |
| **DNSDiag** (`dnsping`, `dnstraceroute`, `dnseval`) | FOSS · BSD-2 · Python | UDP, TCP, **DoT, DoH, DoQ, DoH3** | Latência/jitter/perda, caminho e interceptação, comparação de resolvedores, EDNS, DNSSEC, ECS | Um dos poucos FOSS com DoQ/DoH3; foco em medição, sem veredito RFC | dnsdiag.org · 2.10.1 (2026-11) | **Alta** |
| **DNS-LG** (dns-lg/RRDA) | FOSS · BSD-2 · Python + SaaS | UDP, TCP | Consulta de qualquer tipo a partir de 16 nós; EDNS/DO; JSON/XML/HTML | Looking glass multi-localidade; útil como verdade multi-ponto, não conformidade | dns-lg.com · ativo | Média |
| **Verisign DNSSEC Debugger** | SaaS free · fechado | UDP, TCP | Cadeia DNSSEC, trust anchor avulso (DS/DNSKEY), NS alternativos, explicação por etapa | Segunda opinião didática ao DNSViz | dnssec-analyzer.verisignlabs.com · 2011–2026 | Média |
| **intoDNS** | SaaS free · fechado | UDP, TCP | Pai/filho, NS/glue, lame, SOA, MX, SPF, DNSBL, sugestões de correção | Relatório textual com “como corrigir”; boa referência de UX | intodns.com · ativo | Baixa/Média |
| **MXToolbox** | Comercial (free tier + API) | UDP, TCP | Lookup DNS, SPF/DMARC/DKIM, blacklists, cabeçalhos | Ecossistema amplo de e-mail; pouco profundo em protocolo | mxtoolbox.com · 2004–2026 | Baixa/Média |
| **DNS Checker** (dnschecker.org) | SaaS free · fechado | UDP via resolvedores | Propagação multi-resolvedor; A/AAAA/CNAME/MX/NS/PTR/SRV/SOA/TXT/CAA/DS/DNSKEY | Cobertura geográfica; não é homologação | dnschecker.org · ativo | Baixa |
| **dnscheck.tools** | FOSS (`addr.tools`) + SaaS | DoH/DoT/53 do cliente | IP visto, ECS, validação DNSSEC do resolvedor, ECH | Mostra o que **seu** resolvedor faz, não o servidor autoritativo | dnscheck.tools · ativo | Baixa |
| **check-soa** | FOSS · BSD-2 · C | UDP, TCP | Consulta o SOA em todos os NS/IPv4/IPv6 e compara serial; exit code por erro/timeout | “Saúde rápida” de zona; inspiração para consistência e exit codes | framagit.org/bortzmeyer/check-soa · ativo | Média |
| **DNSDoctor** (AFNIC) | FOSS (n/c) · Ruby | UDP, TCP, IPv6 | Misconfigurações/inconsistências de zona; batch, multithread, testes selecionáveis | Legado; port FreeBSD parado em 2013 | dnsdoctor.org | Baixa/Média |
| **TAHI DNS / v6eval** | FOSS (n/c) · Perl/C | IPv6, UDP/TCP | Conformidade de **cliente/resolvedor** DNS | Não testa servidor autoritativo; legado | tahi.org/dns | Baixa |
| **Check My DNS** (`cmdns`) | Serviço + `cmdns-cli` (n/c) | UDP, TCP, DoT | Zonas delegadas dinâmicas; IPv6, TCP, RPKI, QNAME minimisation, EDNS, traço completo | Modelo de “sondar features do resolver”, não do autoritativo | cmdns.dns-oarc.net · v3 | **Alta** |
| **dnszonetest** | FOSS · ISC · Python | UDP, TCP | Compara zonefile com nameserver real | Útil em migração/homologação de zona | github.com/maartenq/dnszonetest · 3★ | Média |
| **dns_sprockets** | FOSS · Apache-2.0 · Python | Offline | Framework de validação de zonas com loaders/validators plugáveis | Baixa atividade; boa arquitetura | github.com/ultradns/dns_sprockets · 8★ | Baixa/Média |
| **pydnstest** | FOSS · AGPL-3.0 · Python | UDP | Compara respostas staging vs produção antes do cutover | Foco em migração, não em RFC | github.com/jantman/pydnstest · 11★ | Baixa/Média |
| **dns-validator** (HereLiesHugo) | FOSS · AGPL-3.0 · Python | UDP, TCP, HTTPS | Delegação, propagação, provedor; checklist operacional | PyPI; útil para visão “de fora” | github.com/HereLiesHugo/dns-validator | Média |
| **dnsaudit** | FOSS · MIT · Go | HTTP (API Zonemaster) | Auditoria via API do Zonemaster | CLI simples sobre Zonemaster | github.com/devanshbatham/dnsaudit · 33★ | Baixa |
| **PSDomainTest** | FOSS · MIT · PowerShell | HTTP (API Zonemaster) | Testa registros via API Zonemaster | Windows/PowerShell | github.com/Lifailon/PSDomainTest | Baixa |

#### 4.1b Validadores de zona e DNSSEC (arquivo, não delegação)

| Ferramenta | Tipo · licença · lang | O que valida | Diferencial / limite | URL · atividade | Relev. |
|---|---|---|---|---|---|
| **validns** | FOSS · BSD-2 · C | Zonefile RFC 1034/1035 + DNSSEC (sintaxe, semântica, RRSIG, NSEC/NSEC3) | Rápido e estrito; o próprio README avisa que pode reprovar zonas válidas | codeberg.org/DNS-OARC/validns · 0.11.x (2026) | **Alta** |
| **ldns-verify-zone** | FOSS · BSD-3 · C | RRSIG vs DNSKEY do apex, NSEC/NSEC3 por nome, ZONEMD | Verificador mais interoperável (usado dentro do NSD) | manpages.debian.org (ldnsutils) | **Alta** |
| **dnssec-verify** (BIND) | FOSS · MPL-2.0 · C | Zona totalmente assinada por algoritmo, cadeia NSEC/NSEC3 | Oráculo oficial do BIND | bind9.readthedocs.io | **Alta** |
| **kzonecheck** | FOSS · GPL-3.0 · C | Sintaxe + semântica do servidor; DNSSEC e ZONEMD | Alinhado ao Knot; rápido para CI | knot-dns.cz/docs · ativo | **Alta** |
| **NSD zone verification** | FOSS · BSD-3 · C | Verificação em trânsito antes de publicar (AXFR/IXFR) | Padrão “bump-in-the-wire” com verificador externo | nsd.docs.nlnetlabs.nl · 4.6+ | Média |
| **unboundcheck** | FOSS · GPL-2.0 · Go | Erros de validação DNSSEC em listas de domínios | Foco em validadores; SIDN | github.com/SIDN/unboundcheck · 8★ | Média |
| **dnssec-rollercoaster** | FOSS · BSD-3 · Python | Simula rollover de algoritmos DNSSEC | Ferramenta oficial da IANA | github.com/iana-org/dnssec-rollercoaster | Média |
| **dns-crypto-bench** | FOSS · BSD-3 · C | Benchmark de assinatura DNSSEC/PQC | Foco em criptografia pós-quântica | github.com/yadifa/dns-crypto-bench | Baixa |
| **dns-tools** (niclabs) | FOSS · MIT · Go | Assinatura/validação de zona e ZONEMD | DNSSEC + ZONEMD em Go | github.com/niclabs/dns-tools · 17★ | Média |
| **DNSSEC-Tools** (`donuts`) | FOSS · BSD · Perl/C | Lint de zona DNSSEC; `validate` mostra sequência de validação | Legado (2.2.3), mas `donuts` ainda é referência | github.com/DNSSEC-Tools/DNSSEC-Tools | Média |
| **ZKT** (Zone Key Tool) | FOSS (n/c) · C | Gestão de chaves, rollover ZSK/KSK, agendamento | Legado; assina, não testa protocolo | hznet.de/dns/zkt | Baixa |
| **OpenDNSSEC** | FOSS · BSD · C/C++ | Assinatura automática, políticas, HSM/PKCS#11, rollover | **EOL out/2025**; sucessor: Cascade | github.com/opendnssec/opendnssec | Baixa |
| **Cascade** | FOSS · BSD-3 · Rust | Assinatura DNSSEC com defaults sensatos | Sucessor do OpenDNSSEC | github.com/NLnetLabs/cascade | Baixa |
| **YAZVS** | FOSS · GPL-2.0 · Perl | RRSIG/DNSKEY, NSEC/NSEC3, DS↔KSK, diff com zona publicada | Legado da Verisign Labs | yazvs.verisignlabs.com | Baixa |

> **Distinção importante:** validar **arquivo** (`validns`, `ldns-verify-zone`,
> `dnssec-verify`, `kzonecheck`, `donuts`) é diferente de validar a **delegação
> publicada** (Zonemaster, DNSViz, ZoneCheck, RST). O `dnscompliance` está na
> segunda família.

### 4.2 Stress, carga e benchmark

#### 4.2.1 Geradores e benchmarks específicos de DNS

| Ferramenta | Tipo · licença · lang | Transportes | Modelo de carga | Métricas / diferencial | URL · versão | Relev. |
|---|---|---|---|---|---|---|
| **dnsperf** | FOSS · Apache-2.0 · C | UDP, TCP, DoT, DoH (H2) | Arquivo de queries; QPS fixo, janela de concorrência, threads, duração | QPS, latência média/desvio, histograma, perda, RCODE, JSON; TSIG/EDNS/DNSSEC. Sem p95/p99 pronto | dns-oarc.net/tools/dnsperf · **2.16.0** (2026-08) | **Alta** |
| **resperf** | FOSS · Apache-2.0 · C | UDP, TCP, DoT, DoH | Rampa linear de QPS; até 64k consultas em voo | Latência média, taxa de resposta, perda; acha o “joelho” do resolver | dns-oarc.net/tools/dnsperf · 2.16.0 | Média |
| **flamethrower** (`flame`) | FOSS · Apache-2.0 · C++20 | UDP, TCP, DoT, DoH (GET/POST) | Concorrência, lote, QPS fixo, `--qps-flow` (onda); sem replay | JSON por sender: enviados/recebidos, timeouts, min/max/média, erros; single-thread | github.com/DNS-OARC/flamethrower · **0.12.0** (2026-01) | **Alta** |
| **dnsmeter** | FOSS · GPL-3.0 · C++ | UDP IPv4 (+PCAP) | Passos de carga; spoof de origem | RTT, CSV; ~900k pps (alegação) | dns-oarc.net/tools/dnsmeter · 1.0.2 (2021), **descontinuado** | Baixa |
| **dnsblast** (jedisct1) | FOSS · ISC · C | UDP | Volume/taxa | Simples e determinístico; não valida conteúdo | github.com/jedisct1/dnsblast · 254★, 2023 | Baixa |
| **dnsblast** (sandeeprenjith) | FOSS · licença n/c · Go | UDP, TCP, DoT | QPS, concorrência, threads, duração | Implementação Go simples; licença indefinida | github.com/sandeeprenjith/dnsblast | Média-baixa |
| **dnspyre** | FOSS · MIT · Go | UDP, TCP, DoT, DoH H1/H2/H3, **DoQ** | Taxa, concorrência, duração, número; distribuição probabilística | p50/p95/p99, RCODE, EDE, CSV/JSON/histograma/plots, Prometheus | github.com/Tantalor93/dnspyre · **v3.12.0** (2026-08) | **Altíssima** |
| **dnstrace** | FOSS · MIT · Go | UDP, TCP, DoT, DoH (H1/H2) | Número, concorrência, rate-limit | QPS, p50/p90/p95/p99, CSV, plots; ancestral do dnspyre, estagnado | github.com/redsift/dnstrace · 91★, 2023 | Média |
| **dnsping** (fortio) | FOSS · Apache-2.0 · Go | UDP, TCP | Loop tipo ping | Perda e latência por query; imagem Docker | github.com/fortio/dnsping · 127★, 2026-12 | Média |
| **godnsbench** | FOSS · MIT · Go | UDP, DoT, DoH, **DoQ, DoH3** | Rate-limit, listas de resolvers | Bench de protocolos cifrados; foco AdGuard | github.com/ameshkov/godnsbench · 80★, 2024 | Média |
| **nailgun** | FOSS · MIT · Rust | UDP, TCP, DoH | Perf/stress | Rust, foco em throughput | github.com/leshow/nailgun · 81★, 2022 | Baixa |
| **nsbench** | FOSS · MIT · Rust | UDP, TCP | Flood concorrente | HdrHistogram/percentis, Tokio | github.com/erikh/nsbench · 2026 | Média-baixa |
| **dnsrank** | FOSS · MIT · Rust | UDP, DoT, DoH | Uma conexão, modo replay | Rankeia resolvedores | github.com/Fleorens/dnsrank · 2026 | Baixa |
| **queryperf** | FOSS · MPL-2.0 · C | UDP | QPS alvo | RTT/histograma; contrib do BIND, **arquivado** | gitlab.isc.org (bind9/contrib) | Baixa |
| **dnstcpbench** | FOSS · GPL-2.0 · C++ | TCP (ou UDP→TCP) | Workers, uma passada | QPS médio/mediano, latência; foco TCP | doc.powerdns.com · mantido | Média |
| **calidns** | FOSS · GPL-2.0 · C++ | UDP | Rampa até hitrate/QPS alvo; ECS/proxy | QPS máximo, hitrate, plot | doc.powerdns.com · mantido | Média |
| **dnsbulktest** | FOSS · GPL-2.0 · C++ | UDP | Lista em massa (estilo Alexa) | Teste de cache/resolver em volume | doc.powerdns.com · mantido | Baixa |
| **kxdpgun** | FOSS · GPL-3.0 · C | UDP, TCP, **QUIC/DoQ** | QPS fixo, lote, duração; XDP | Throughput e respostas; **não valida resposta**; requer root/capabilities | knot-dns.cz/docs · 3.6.3 | **Alta** |
| **DNS Shotgun** | FOSS · GPL-3.0 · C/C++/Lua/Py | UDP, TCP, DoT, DoH, DoQ | Replay de PCAP com timing e conexões por cliente | Centenas de milhares de clientes; mistura de protocolos; setup complexo | dns-shotgun.readthedocs.io | **Alta** |
| **dnsreplay** | FOSS · GPL-2.0 · C++ | PCAP → UDP/TCP | Replay com speedup + comparação | Divergências, latência, RCODE; regressão de resolver | docs.powerdns.com · mantido | **Alta** |
| **dnsjit / drool** | FOSS · GPL-3.0 · C+Lua | PCAP → UDP/TCP | Replay com timing keep/multiply | Engine para mensagens não conformes; `drool` descontinuado, `dnsjit` ativo | dns-oarc.net/tools/dnsjit | Média |
| **dnstress** (SafeDNS) | FOSS · MIT · C | UDP | Níveis 1–10 ou RPS; pacotes válidos e inválidos | Testa bloqueio de tráfego inválido | github.com/safedns/dnstress · 2018 | Baixa |
| **dnsstresss** | FOSS · MIT · Go | UDP | Concorrência; iterativo/recursivo | QPS, respostas/s; minúsculo e didático | github.com/MickaelBergem/dnsstresss · 76★ | Baixa |
| **dnsload** | FOSS · Apache-2.0 · Python | UDP (resolver ou raw/NS) | Concorrência, duração, rampa | Latência básica; Docker | github.com/lloesche/dnsload | Baixa |
| **rpounder** | FOSS · MIT · Go | UDP | Stress/benchmark de resolvers | Antigo (2017), baixa visibilidade | github.com/mowings/rpounder | Baixa |
| **tsung_dns** | FOSS (n/c) · Erlang | UDP | Cenários Tsung | Stress via Tsung; 2016 | github.com/reith/tsung_dns | Baixa |

#### 4.2.2 Benchmarks de resolvedores e “qual DNS é mais rápido”

| Ferramenta | Tipo · licença · lang | Transportes | Diferencial | URL · atividade | Relev. |
|---|---|---|---|---|---|
| **dns-bench** (qwerty541) | FOSS · MIT/Apache · Rust | UDP/TCP | TUI, config, Docker; descobre resolver mais rápido | github.com/qwerty541/dns-bench · 179★, 2026 | Média |
| **dns-benchmark** (xxnuo) | FOSS · sem licença · Go | UDP (n/c) | Bench em massa + dashboard visual; 751★ | github.com/xxnuo/dns-benchmark · 2025 | Média |
| **DNS-Hop** | FOSS · GPL-3.0 · C# | UDP/TCP/DoT/DoH | Bench + diagnóstico + troca de DNS; cached/uncached | github.com/center2055/DNS-Hop · 139★ | Média |
| **dnsbench-cli** | FOSS · Apache-2.0 · Go | UDP/TCP/DoT/DoH/DoH3/**DoQ** | 6 transportes + diagnóstico recursivo, DNSSEC/DNS64/QNAME-min | github.com/ialexsilva/dnsbench-cli · 2026 | **Alta** |
| **dnsperftest** | FOSS · GPL-3.0 · Shell | UDP | Script de 1 arquivo com `dig`; 2.514★ | github.com/cleanbrowsing/dnsperftest | Média |
| **namebench** | FOSS · Apache-2.0 · Python | UDP | Benchmark histórico do Google; legado | github.com/catap/namebench · 207★ | Baixa |
| **dnsbench** (tropicbliss) | FOSS · MIT · Rust | UDP | Binário único de RTT | github.com/tropicbliss/dnsbench | Baixa |
| **dnsbench** (askmedia) | FOSS · Apache-2.0 · Go | UDP | Simples, fácil deploy | github.com/askmediagroup/dnsbench | Baixa |
| **dnsbench** (phastier) | FOSS · MIT · Swift | UDP/TCP | Sonda sub-ms + relatório HTML | github.com/phastier/dnsbench · 2026 | Baixa |
| **dnsrank / querymark / taihen / sudo-tiz** | FOSS · MIT (maioria) · Rust/Go | UDP/DoT/DoH/DoQ | Nova onda 2026 com DoQ/DoH3 e catálogo de resolvers | github.com/Fleorens/dnsrank · sinerova/querymark · taihen/dns-benchmark · sudo-tiz/dns-tester-go | Média |
| **DoHSpeedTest** | FOSS · GPL-3.0 · JS | DoH | Velocidade de DoH no browser; 612★ | github.com/BrainicHQ/DoHSpeedTest | Baixa |
| **DNS-XS** | FOSS · MIT · Kotlin | UDP/DoH | App Android, 35+ provedores | github.com/code3-dev/DNS-XS | Baixa |
| **dns-race / dns-speedtest** | FOSS · MIT/GPL · Rust/Shell | UDP/DoT/DoH | Corrida entre resolvers / teste em 1 arquivo | github.com/Caio13Vinni/dns-race · mazixs/dns-speedtest | Baixa |
| **dns-load-tester / dns-loader / dns-performance-tester / go-dns-benchmark** | FOSS · Apache/MIT · Go | UDP | Carga simples, inclusive DNS do Kubernetes | github.com/lablabs/dns-load-tester · zhangmingkai4315/dns-loader · zwo-bot/dns-performance-tester · ovhx/go-dns-benchmark | Baixa |
| **DNSBench** (V3ilside) | FOSS · MIT · TS | DoH | 29 resolvers DoH, timeouts rígidos | github.com/V3ilside/DNSBench | Baixa |
| **bulldohzer** | FOSS · licença n/c · Node.js | DoH/Do53 | Medição de resolvers públicos DoH; 125★, 2020 | github.com/commonshost/bulldohzer | Baixa |
| **knot/dns-benchmarking** | FOSS · n/c · n/c | UDP | Benchmark oficial de servidores Knot (NIC.cz) | gitlab.nic.cz/knot/dns-benchmarking | Média |

#### 4.2.3 Carga HTTP genérica para DoH

| Ferramenta | Tipo · licença · lang | Transporte | Diferencial / limite | URL | Relev. |
|---|---|---|---|---|---|
| **h2load** | FOSS · MIT · C++ | HTTP/2 e HTTP/3 | Melhor opção para carga de transporte DoH; **não valida ID/RCODE DNS** | nghttp2.org | **Alta** |
| **Vegeta** | FOSS · MIT · Go | HTTP/1.1, HTTP/2 | Taxa constante, HDR p50–p99; DoH POST | github.com/tsenart/vegeta | Média-alta |
| **wrk** | FOSS · Apache-2.0 mod. · C/Lua | HTTP/1.1 | Leve; ruim para DoH HTTP/2 | github.com/wg/wrk | Baixa |
| **k6** | FOSS · AGPL-3.0 · Go | HTTP + DNS via `k6/x/dns` (UDP) | VUs/rate/thresholds; DNS nativo limitado a Do53 | grafana.com/docs/k6 | Média |
| **JMeter** | FOSS · Apache-2.0 · Java | HTTP + DNS plugin | Maduro; DNS não é nativo | jmeter.apache.org | Baixa |
| **Locust** | FOSS · MIT · Python | HTTP + DNS via código | Fácil de estender; não é DNS-native | locust.io | Baixa |
| **Gatling / BlazeMeter** | FOSS/SaaS · Apache/proprietário | HTTP | DNS só resolve o alvo; não gera carga DNS | gatling.io · blazemeter.com | Muito baixa |

#### 4.2.4 Comercial, appliance e replay

| Ferramenta | Tipo | Transportes | Diferencial / limite | URL | Relev. |
|---|---|---|---|---|---|
| **Apposite DNS Storm** | Comercial · appliance/VM | UDP/TCP; DoT/DoH n/c | Até 2M QPS e 1M clientes (alegação); crawler de 500k domínios | apposite-tech.com | Baixa |
| **Spirent Avalanche/C200** | Comercial · appliance/VM | UDP/TCP; DoT/DoH em tráfego misto | Centenas de milhares de QPS (alegação) | spirent/viavisolutions | Baixa |
| **Keysight IxLoad** | Comercial · appliance/VM | DNS client/server | Alta escala; suíte L4–L7 | keysight.com | Baixa |
| **DNSperf.com / PerfOps** | SaaS · monitoramento | Do53/DoT/DoH | Medição periódica de resolvers públicos, **não é carga**; baseline útil | dnsperf.com | Baixa |
| **tcpreplay** | FOSS · GPLv3 · C | Qualquer PCAP | Reproduz tráfego real; não entende DNS | tcpreplay.appneta.com | Baixa |
| **TRex** | FOSS · Apache-2.0 · C/C++/Py | PCAP/YAML; plugin DNS EMU | Milhões de pps com DPDK; complexo | github.com/cisco-system-traffic-generator/trex-core | Média |
| **Ostinato** | Comercial desde 2024 (última FOSS 1.3.0 GPLv3) | L2/L3, PCAP | Editor visual; sem DNS stateful/DoT/DoH | ostinato.org | Baixa |
| **dnscap** | FOSS · BSD-3 · C | PCAP UDP/TCP | Captura seletiva, filtros, plugins, DITL | dns-oarc.net/tools/dnscap | Média |
| **DSC** | FOSS · BSD-3 · Go (2.x) | dnstap/UDP/TCP | Estatísticas agregadas, InfluxDB/Grafana | dns-oarc.net/tools/dsc · 2.16.1 (2026-07) | Média |
| **packetq** | FOSS · BSD · C | PCAP | SQL sobre PCAP (inclui DNS) | dns-oarc.net/tools/packetq | Baixa |

> **Leitura transversal:** `dnsperf` e `flamethrower` são as referências de
> transportes modernos; `dnspyre` é a melhor referência Go; `kxdpgun` e DNS
> Shotgun cobrem os extremos (throughput XDP e replay realista). Ferramentas
> HTTP medem transporte, não semântica DNS.

### 4.3 Comercial, SaaS e ITIM

> Nenhuma plataforma comercial pesquisada faz **homologação RFC de ponta a
> ponta**. Elas medem disponibilidade, resposta esperada, DNSSEC, propagação ou
> latência. Preços são referência de lista (USD, dez/2026) e mudam.

#### 4.3.1 Monitoramento sintético SaaS

| Produto (fornecedor) | Transportes / qtypes | Recursos | Cobrança | URL | Overlap |
|---|---|---|---|---|---|
| **LogicMonitor (Catchpoint)** | UDP/TCP; caminho root→TLD→autoritativo | Latência, propagação, precisão, alertas, IA | US$ 19–50/host/mês; trial 14 d | logicmonitor.com | Médio |
| **Cisco ThousandEyes** | UDP, TCP fallback; A, AAAA, ANY, CNAME, DNSKEY, DS, MX, NS, NSEC, PTR, RRSIG, SOA, TXT | DNSSEC, DNS Trace, agentes, retries, alertas | Sob consulta | thousandeyes.com | **Alto** |
| **Datadog Synthetics** | UDP; A, AAAA, CNAME, MX, NS, TXT | Asserções, locations, CI/CD; sem SOA | Por volume (n/c) | docs.datadoghq.com/synthetics | Baixo |
| **UptimeRobot** | DNS; A, AAAA, CNAME, MX, NS, TXT + DS, DNSKEY, NSEC/NSEC3 | Mudança de resposta, multi-local, alertas | Free; US$ 9–77/mês | uptimerobot.com | Médio |
| **Site24x7** | 130+ locais; 12 tipos; DNSSEC | Propagação, mudança, RCA, SLA | Desde US$ 9/mês | site24x7.com | Médio |
| **Dotcom-Monitor** | Autoritativo; 30+ locais; DNSSEC DS→DNSKEY→RRSIG | Multi-resolver, intervalo 1 min, SLA 99,99% | US$ 39,95/mês | dotcom-monitor.com | Médio |
| **Kentik** | DNS + web; 200+ agentes | Tempo/resposta IP-MX, alertas, API | Trial 30 d; Pro US$ 2.000/mês | kentik.com | Baixo |
| **Constellix Sonar (DigiCert)** | Nameserver específico; resposta esperada opcional | Intervalos/políticas, agentes, alertas | Sob consulta | digicert.com/dns | Médio |
| **RIPE Atlas (DNS)** | UDP/TCP; IN/CHAOS; RD/DO/CD; NSID; 50–1.000 probes | Histórico, API, comparação entre probes | Créditos (UDP 10, TCP 20/resultado); 50 mil iniciais | atlas.ripe.net | **Alto** (manual) |
| **Dynatrace / New Relic / Pingdom** | Sem monitor DNS dedicado | Observabilidade geral | Sob consulta | dynatrace.com · newrelic.com · pingdom.com | Nenhum |

#### 4.3.2 ITIM / on-prem

| Produto (fornecedor) | Transportes / qtypes | Recursos | Cobrança | URL | Overlap |
|---|---|---|---|---|---|
| **SolarWinds SAM** | UDP e TCP (A fixo `a.root-servers.net`) | Limiares, DNS UX, alertas | Desde US$ 2.900; trial 30 d | solarwinds.com | Médio |
| **ManageEngine OpManager** | **DoH**, TCP/UDP; A, AAAA, CNAME, NS, MX, SOA, PTR, SRV, TXT, DNSKEY, CAA, DS | DNSSEC, regex, TTL, mudança, 10–30 s | US$ 245–4.595 | manageengine.com | **Alto** |
| **PRTG** | DNS v2; A, AAAA, CNAME, MX, NAPTR, NS, PTR, SOA, TXT, ANY | Filtro, timeout 900 s, alertas | US$ 200–1.642/mês; 100 sensores grátis | paessler.com/prtg | Médio |
| **Nagios XI + `check_dns`** | `nslookup`; NXDOMAIN, autoritativo, todos IPs | Latência, escalonamento | Desde US$ 2.595 perpétuo/100 nós | nagios.com | Médio |
| **Icinga 2 + `check_dns`** | Mesmo plugin | Alertas, cluster, API | Grátis; repo €5.000/ano; suporte €15.000/ano | icinga.com | Médio |
| **Zabbix** | `net.dns*`; UDP/TCP; 18 tipos legados | Triggers, gráficos; sem DNSSEC | Grátis; Silver US$ 325/mês; Gold US$ 825/mês | zabbix.com | Médio |

#### 4.3.3 DDI, segurança e provedores autoritativos

| Produto (fornecedor) | Foco | Recursos | Cobrança | URL | Overlap |
|---|---|---|---|---|---|
| **Infoblox BloxOne DDI** | DNS/DHCP/IPAM cloud | Gestão, políticas, visibilidade; sem probe explícito | Sob consulta | infoblox.com | Baixo |
| **BlueCat (incl. Men&Mice)** | DDI + assurance | Integrity, Micetro, Horizon, Edge, LiveAssurance | Sob consulta | bluecatnetworks.com | Baixo |
| **EfficientIP** | DDI + segurança | SOLIDserver, Observability Center, DNS Guardian | Sob consulta | efficientip.com | Baixo |
| **Cisco Umbrella** | Segurança DNS/SWG | Bloqueio, políticas, relatórios; 700 bi+ req/dia | Sob consulta; trial 14 d | umbrella.cisco.com | Baixo |
| **IBM NS1 Connect** | DNS gerenciado | SLA 100%, health checks, traffic steering, Insights | US$ 108–380/mês; trial 30 d | ibm.com/products/ns1-connect | Baixo |
| **AWS Route 53** | DNS gerenciado | Health checks, failover, alias health, CloudWatch | Por zona/consulta (n/c) | aws.amazon.com/route53 | Baixo |
| **Azure DNS** | DNS público/privado | Private Resolver, Traffic Manager, métricas | Por zona/consulta (n/c) | azure.microsoft.com/products/dns | Baixo |
| **Google Cloud DNS** | DNS gerenciado | DNSSEC, DNS64, forwarding, anycast, DNS Armor | Por zona/consulta (n/c) | cloud.google.com/dns | Baixo |
| **Oracle Cloud DNS** | DNS gerenciado | Traffic management, health de endpoint, DNS privado | n/c; DNSSEC n/c | oracle.com/cloud/networking/dns | Baixo |
| **ClouDNS** | DNS gerenciado | DNSSEC, failover, GeoDNS/ECS, monitoring | Free; US$ 2,95–9,95/mês | cloudns.net | Baixo |
| **Gcore DNS** | DNS gerenciado | 210+ anycast, DNSSEC, GeoDNS, health checks | Free; Pro US$ 2,49/mês | gcore.com/dns | Baixo |
| **Akamai Edge DNS** | DNS gerenciado | AXFR/TSIG, DNSSEC multi-signer, 25+ RR types, ZONEMD | Não público | akamai.com/products/edge-dns | Baixo |
| **Cloudflare DNS** | DNS gerenciado | DNSSEC multi-signer, CNAME flattening, analytics, Logpush | Free; Pro US$ 20–25; Business US$ 200–250 | cloudflare.com/dns | Baixo |

#### 4.3.4 Diagnóstico e propagação (web)

| Produto | Transportes / qtypes | Recursos | Cobrança | URL | Overlap |
|---|---|---|---|---|---|
| **MXToolbox DNS Lookup** | Consulta direta ao autoritativo; tipos usuais | Diagnóstico manual, histórico, API | Grátis; planos n/c | mxtoolbox.com/DNSLookup.aspx | Médio |
| **DNS Checker** | 100+ servidores; muitos tipos; flag CD | Propagação, valor esperado, servidor custom | Grátis | dnschecker.org | Médio |
| **Whatsmydns** | Global; A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT, CAA | Propagação e comparação visual | Grátis | whatsmydns.net | Médio |

### 4.4 Oráculos, harnesses e implementações de referência

Ferramentas de bancada: não produzem relatório de homologação, mas são a
**segunda opinião** usada para validar o que o `dnscompliance` afirma. Divergência
entre `dig`, `delv`, `drill`, `kdig` e `unbound-host` é sinal de bug de protocolo
ou de premissa do teste.

#### 4.4.1 Clientes e validadores de linha de comando

| Ferramenta | Tipo · licença · lang | Transportes | O que entrega | Diferencial / limite | URL · versão | Relev. |
|---|---|---|---|---|---|---|
| **BIND `dig`** | FOSS · MPL-2.0 · C | UDP, TCP, **DoT**, **DoH** (GET/POST) | Consulta arbitrária, EDNS/bufsize, DO/`+dnssec`, cookies, TSIG, AXFR/IXFR, `+trace`, 0x20 | Referência de flags e saída estável; DoQ não encontrado | bind9.readthedocs.io · 9.21.30-dev (2026) | **Alta** |
| **BIND `delv`** | FOSS · MPL-2.0 · C | UDP, TCP | Validação DNSSEC com a lógica do `named`: trust anchor, cadeia, `+rtrace`, `+vtrace` | Melhor oráculo de validação DNSSEC; explica o raciocínio | bind9.readthedocs.io · 2026 | **Alta** |
| **Knot `kdig`** | FOSS · GPL-3.0 · C | UDP, TCP, **DoT, DoH, DoQ**, TLS pinning | Consulta, EDNS/padding/cookies/EDE, AXFR/IXFR, NOTIFY, TSIG | Maior matriz de transportes em CLI FOSS | knot-dns.cz/docs · 3.6.3 | **Alta** |
| **ldns `drill`** | FOSS · BSD-3 · C | UDP, TCP, AXFR | Consulta, `-S` (chase de assinatura), `-T` (trace), TSIG | Leve; cliente de laboratório | nlnetlabs.nl/projects/ldns | Média |
| **Unbound / `unbound-host`** | FOSS · BSD-3 · C | UDP, TCP; DoT/DoH como upstream | Validação DNSSEC, NTA, `-v` mostra secure/insecure/bogus | Validador de referência para zonas “bogus” | nlnetlabs.nl/projects/unbound | **Alta** |
| **`unbound-control`** | FOSS · BSD-3 · C | TLS (control) | Status, stats, flush, lookup, reload | Telemetria/controle, não teste | unbound.docs.nlnetlabs.nl | Baixa |
| **dnspython** | FOSS · ISC · Python | UDP, TCP, **DoT, DoH, DoQ** | `dns.message`, `dns.query`, `dns.dnssec`, `dns.zone`, `dns.resolver` | Toolkit completo; base do DNSViz; ótima segunda opinião | pypi.org/project/dnspython · **2.9.2** (2026-11) | **Alta** |
| **NLnet Labs `dnsi`** | FOSS (n/c) · Rust | UDP/TCP/DoT/DoH? | Alternativa moderna a dig/drill | Novo, pouca documentação | github.com/NLnetLabs/dnsi | Média |
| **NLnet Labs `dnst`** | FOSS (n/c) · Rust | — | Administração de zona (substitui `ldns-*`) | Assina/gerencia, não testa | github.com/NLnetLabs/dnst | Baixa |
| **PowerDNS `dnsreplay`** | FOSS · GPL-2.0 · C++ | PCAP → UDP/TCP | Reexecuta e compara respostas (match/better/worse), ECS, speedup | Único do grupo com diff semântico de resposta | docs.powerdns.com | **Alta** |
| **PowerDNS `dnsscope`** | FOSS · GPL-2.0 · C++ | PCAP | Histogramas de latência, servfail tree, load stats | Análise de captura, não teste ativo | docs.powerdns.com | Média |
| **PowerDNS `dnsdist`** | FOSS · GPL-2.0 · C++/Lua | UDP, TCP, DoT, DoH, DoQ | LB/proxy com regras, spoof, QPS, dnstap | Fault injection e proxy de teste | dnsdist.org · 2.x | Média |
| **PowerDNS `pdnsutil`** | FOSS · GPL-2.0 · C++ | Backend DB | `zone check`, chaves, assinatura, import/export | Oráculo de zona | docs.powerdns.com · 5.1.x | Média |
| **Knot `knotc`** | FOSS · GPL-3.0 · C | Unix socket | Status, reload, `stats` por módulo, zone events | Telemetria/controle | knot-dns.cz/docs | Baixa |

#### 4.4.2 Harnesses de teste e fault injection

| Ferramenta | Mantenedor | Tipo · licença · lang | O que faz | Diferencial | URL · atividade | Relev. |
|---|---|---|---|---|---|---|
| **dns-test / conformance-tests** | ferrous → hickory | FOSS · Apache/MIT · Rust | Rede efêmera isolada por caso; DNSSEC, negativos, EDNS, pipeline TCP, CNAME/DNAME, opcodes | Testes determinísticos, sem Internet, por RFC/seção | github.com/hickory-dns/hickory-dns · ativo | **Alta** |
| **deckard** | CZ-NIC | FOSS · BSD-2 · Python | Simula rede, intercepta/responde, falhas e **fake time** para DNSSEC | Fault injection determinístico | github.com/CZ-NIC/deckard · 57★, 2026 | **Alta** |
| **CoreDNS `erratic`** | CoreDNS | FOSS · Apache-2.0 · Go | Plugin que responde de forma propositalmente errada (drop, delay, truncate, bad rcode) | Fault injector pronto para laboratório | coredns.io/plugins/erratic | **Alta** |
| **dnstest** (DNSimple) | DNSimple | FOSS · MIT · Erlang | Regressão de servidor autoritativo derivada da suíte do PowerDNS 3 | Testes nomeados por átomo | github.com/dnsimple/dnstest | Média |
| **dnstest** (pacote CoreDNS) | CoreDNS | FOSS · Apache-2.0 · Go | `Recorder`, `MultiRecorder`, `Server` em porta efêmera | Padrão Go para testes end-to-end sem rede externa | pkg.go.dev/github.com/coredns/coredns/plugin/pkg/dnstest | Média |
| **dns-test-cli** (`dnstest`) | yt1988 | FOSS · MIT · Go | Mede mediana/p90 de 33 resolvedores, DNSSEC (AD), ECS, NXDOMAIN rewriting | Matriz de transportes e verificações de resolver | github.com/yt1988/dns-test-cli · 2026 | Média |
| **ICANN `test-root`** | ICANN | FOSS (n/c) · Python + BIND | Cria root de teste com N ZSKs, trust anchor errado, rollover KSK; testa priming | Fault injection de DNSSEC | github.com/icann/test-root | Média |
| **ICANN `resolver-testbed`** | ICANN | FOSS (n/c) | Sobe vários resolvedores e observa priming/validação | Metodologia | github.com/icann/resolver-testbed | Média |
| **ICANN `zonecheck`** (icann-dns) | ICANN DNS | FOSS · Apache-2.0 · Python | Compara zonefiles com masters, serial lag, fatos Puppet | Validação de zona | github.com/icann-dns/zonecheck | Baixa |
| **Hackathon DNS (IETF 121–124)** | IETF | Variada | DELEG, OTS/EDNS transport signaling, CHAIN, HSYNC, PQC-DNSSEC, caches | Radar de extensões novas | wiki.ietf.org | Média |
| **AIORI-IMN PDM** | AIORI/IIFON | Experimental · Python/Scapy | RFC 8250 (PDM) como métrica de latência; usa dnsperf como carga | Metodologia de medição | datatracker.ietf.org/doc/rfc8250 | Baixa |
| **TAHI / v6eval** | TAHI | FOSS (n/c) · Perl/C | Conformidade de cliente/resolvedor IPv6 | Legado; não testa servidor | tahidns.org | Baixa |

#### 4.4.3 Observabilidade por mensagem

| Ferramenta | Tipo · licença · lang | O que entrega | Diferencial | URL | Relev. |
|---|---|---|---|---|---|
| **dnstap** | Formato + lib + CLI · Protobuf (n/c) | Log binário estruturado de mensagens DNS (AUTH/CLIENT/RESOLVER/FORWARDER) | Suportado por BIND, Unbound, Knot, NSD, CoreDNS, dnsdist, PowerDNS | dnstap.info | Média-alta |
| **dnscap** | FOSS · BSD · C | Captura passiva DNS (pcap, CBOR, texto) com plugins | Evidência forense e validação de tráfego | dns-oarc.net/tools/dnscap | Média |
| **DSC** | FOSS · BSD · Go | Agrega estatísticas de servidores ocupados | InfluxDB/Grafana | dns-oarc.net/tools/dsc | Média |
| **dnswasher** | FOSS · GPL-2.0 · C++ | Anonimiza IPs em PCAP mantendo consistência | Privacidade de corpus | docs.powerdns.com | Baixa |

### 4.5 Segurança, recon e fuzzing

> Ferramentas ofensivas só devem ser usadas em ativos próprios ou com
> **autorização escrita**. Várias são ruidosas e podem acionar anti-abuso.

#### 4.5.1 Reconhecimento e enumeração

| Ferramenta | Licença · lang | Transportes | O que testa | Relev. | URL |
|---|---|---|---|---|---|
| **dnsx** | MIT · Go | UDP, TCP, DoH, DoT | A/AAAA/CNAME/NS/TXT/SRV/PTR/MX/SOA/CAA/AXFR, RCODE, wildcard, ASN/CDN | **Alta** | github.com/projectdiscovery/dnsx |
| **massdns** | GPL-3 · C | UDP, TCP | Resolução em massa (milhões de nomes); saída parseável | **Alta** | github.com/blechschmidt/massdns |
| **dnsrecon** | GPL-2 · Python | UDP, TCP | AXFR em todos os NS, registros, SRV, TLD, wildcard, brute, PTR/CIDR, cache snooping | **Alta** | github.com/darkoperator/dnsrecon |
| **dnsenum** | GPL (n/c) · Perl | UDP, TCP | A/NS/MX, AXFR, scraping, brute, faixas C, PTR | **Alta** | github.com/fwaeytens/dnsenum |
| **fierce** | GPL-3 · Python | UDP, TCP | IP não contíguo, AXFR, brute | Média/alta | github.com/mschwager/fierce |
| **amass** | Apache-2.0 · Go | UDP/TCP + passivo | Superfície, AXFR, certificados, zone walking | Média | github.com/owasp-amass/amass |
| **subfinder** | MIT · Go | Passivo (HTTP) | Subdomínios sem tocar no alvo | Média | github.com/projectdiscovery/subfinder |
| **knockpy** | GPL-3 · Python | UDP, TCP | Passivo + brute, wildcard, AXFR, TLS/HTTP | Média | github.com/guelfoweb/knock |
| **gobuster dns** | Apache-2.0 · Go | UDP, TCP | Brute, wildcard, CNAME, resolver custom | **Alta** | github.com/OJ/gobuster |
| **shuffledns** | GPL-3 · Go | UDP, TCP | Brute + resolução em massa, wildcard | **Alta** | github.com/projectdiscovery/shuffledns |
| **puredns** | GPL-3 · Go | UDP, TCP | Massa + wildcard + anti-poisoning | **Alta** | github.com/d3mondev/puredns |
| **dnsvalidator** | GPL-3 · Python | UDP, TCP | Valida lista de resolvedores contra 1.1.1.1/8.8.8.8/9.9.9.9 | Média | github.com/vortexau/dnsvalidator |
| **dns-validator** (DhavalKapil) | n/c · Python | UDP, TCP | Casa request/response e detecta poisoning | Média | github.com/DhavalKapil/dns-validator |
| **dnsmap** | MIT · Python | UDP | Scraper + brute com wordlist | Média | github.com/pagvac/dnsmap |
| **Nmap `dns-brute`** | Nmap NPSL · Lua | UDP, TCP | Brute host/SRV; marca wildcard `*A`/`*AAAA` | Média | nmap.org/nsedoc/scripts/dns-brute.html |
| **Nmap `dns-*`** | Nmap NPSL · Lua | UDP, TCP | `dns-zone-transfer`, `dns-recursion`, `dns-nsec-enum`, `dns-nsec3-enum`, `dns-check-zone`, `dns-update`, `dns-fuzz` | **Alta** | nmap.org/nsedoc |
| **ZMap** | Apache-2.0 · C | UDP (1 pacote) | Descoberta de resolvedores abertos em escala | Média | github.com/zmap/zmap |
| **masscan** | AGPL-3 · C | TCP, UDP | Scan de 53/tcp e 53/udp | Média | github.com/robertdavidgraham/masscan |
| **zgrab2** | Apache-2.0 · Go | TCP | Fingerprint; **sem módulo DNS no master** | Baixa/média | github.com/zmap/zgrab2 |
| **dnsgen** | MIT · Python | — | Permutações de nomes para brute force | Média | github.com/AlephNullSK/dnsgen |
| **ffuf** | MIT · Go | HTTP | **Não tem modo DNS** (só vhost/web) | Baixa | github.com/ffuf/ffuf |

#### 4.5.2 Túneis, exfiltração, spoofing e rebinding (ofensivas)

| Ferramenta | Licença · lang | Transportes | O que testa | Relev. | URL |
|---|---|---|---|---|---|
| **dnscat2** | BSD-3 · C+Ruby | UDP/53 (TXT/CNAME/MX) | C2 criptografado, shell, túnel TCP | Média (detecção) | github.com/iagox86/dnscat2 |
| **iodine** | ISC · C | UDP/53 | IPv4 sobre DNS | Média (detecção) | github.com/yarrick/iodine |
| **dns2tcp** | GPL-2 · C | UDP/53 | TCP sobre DNS | Média (detecção) | github.com/alex-sector/dns2tcp |
| **DNSChef** | BSD-3 · Python | UDP, TCP | Proxy/spoof A/AAAA/CNAME/MX/NS/PTR/TXT/SOA/SRV | Média | github.com/iphelix/dnschef |
| **Invoke-DNSteal / DNSExfiltrator** | Variadas | UDP/53 (TXT) | Exfiltração de arquivos via DNS | Média (DLP) | github.com/JoelGMSec/Invoke-DNSteal · Arno0x/DNSExfiltrator |
| **dnsspoof (dsniff)** | BSD-style · C | UDP/53 | Respostas forjadas + ARP spoof | Baixa | monkey.org/~dugsong/dsniff |
| **Responder** | GPL-3 · Python | LLMNR/NBT-NS/mDNS/DNS/DHCP | Poisoning local + DNS rogue (EDNS0) | Média | github.com/lgandx/Responder |
| **mitm6** | GPL-2 · Python | DHCPv6 + DNS | Assume DNS via DHCPv6 | Média | github.com/dirkjanm/mitm6 |
| **rbndr** | GPL-3 · Go | UDP/53 | Nameserver que alterna A para rebinding | Baixa/média | github.com/taviso/rbndr |
| **1u.ms** | Serviço | UDP/53 | Rebinding `make-IP1-rebind-IP2-rr` | Baixa/média | 1u.ms |

#### 4.5.3 Fuzzing, robustez e DoS

| Ferramenta | Licença · lang | Transportes | O que testa | Relev. | URL |
|---|---|---|---|---|---|
| **AFL++** | AGPL-3 · C | Harness (arquivo/rede) | Fuzzing coverage-guided de parsers DNS | **Alta (impl.)** | github.com/AFLplusplus/AFLplusplus |
| **honggfuzz** | Apache-2.0 · C | Harness | Fuzzing feedback-driven, persistente, multi-thread | **Alta (impl.)** | github.com/google/honggfuzz |
| **boofuzz** | GPL-2 · Python | TCP, UDP | Fuzzing stateful de protocolos (sucessor do Sulley) | Média/alta | github.com/jtpereyda/boofuzz |
| **Nmap `dns-fuzz`** | Nmap NPSL · Lua | UDP, TCP | Injeta erros em pacotes válidos | Média | nmap.org/nsedoc/scripts/dns-fuzz.html |
| **dns-fuzz-server** | MIT (n/c) | UDP, TCP | Fuzza BIND/Unbound/PowerDNS/Knot com respostas forjadas | **Alta (impl.)** | github.com/sischkg/dns-fuzz-server |
| **ResolverFuzz** | MIT (n/c) | UDP, TCP | Fuzzing black-box + análise diferencial; 23 vulns/15 CVEs | **Alta (impl.)** | github.com/ResolverFuzz/ResolverFuzz |
| **Corpus CZ-NIC** | n/c | — | Pacotes DNS para AFL/libFuzzer | Média | github.com/CZ-NIC/dns-fuzzing |
| **dnspython (fuzz targets)** | ISC · Python | — | Parser DNS no OSS-Fuzz (2 fuzzers) | Média | github.com/rthalley/dnspython |
| **test.dns-oarc.net** | Serviço | UDP, TCP | Reply Size Test / buffer EDNS, fragmentação | **Alta** | dns-oarc.net/oarc/services/replysizetest |
| **dns_amplification_scanner** | n/c · Python | UDP | Audita open resolvers/amplificação (defensiva) | Média | github.com/pcastagnaro/dns_amplification_scanner |
| **DNS-Amplification (simulador)** | n/c | UDP + spoofing | Simula amplificação; **só laboratório isolado** | Baixa | github.com/arshadakl/DNS-Amplification |
| **dns-flood / randns** | n/c | UDP | Flood DNS; **projeto canônico não confirmado** | Baixa | — |
| **chopstix** | n/c | — | Detecção de exfiltração; **projeto oficial não localizado** | Baixa | — |

### 4.6 Propagação, higiene e cauda longa

| Ferramenta | Tipo · licença · lang | Transportes | O que faz | Diferencial | URL | Relev. |
|---|---|---|---|---|---|---|
| **dnsglobe** | FOSS · MIT · Rust | UDP (+TCP fallback) | TUI de propagação em 34 resolvers, ECS, NSID, mapa | 1.717★; visual e ativo | github.com/514-labs/dnsglobe | Média |
| **dug** | FOSS · MIT · C# | UDP | Checador global de propagação | Saída colorida, .NET, 370★ | github.com/unfrl/dug | Média |
| **dns-propagation-checker** | FOSS · MIT · Go | UDP/TCP | Consulta vários NS e compara | Migração de zona, 16 em voo | github.com/jeliasson/dns-propagation-checker | Média |
| **dnspropagation** | FOSS · MIT · Python | UDP | Propagação via lista customizada YAML/URL | Simples e scriptável | github.com/berkas1/dnspropagation | Baixa |
| **dnsleaktest** | FOSS · MIT · Batch | UDP/HTTP | Testa vazamento de DNS em VPN | 599★, Windows | github.com/macvk/dnsleaktest | Baixa |
| **dns-leak-detective** | FOSS · MIT · Python | UDP | Verifica se queries saem pelo servidor escolhido | Foco em leak | pypi.org/project/dns-leak-detective | Baixa |
| **dnswait / dns-stopwatch** | FOSS · MIT/n-c · Python | UDP | Espera propagação / mede tempo de resolução | Minúsculos | github.com/JulienPalard/dnswait · PyPI | Baixa |
| **dns-explorer / dns-check / dnslens** | FOSS (variada) · Python | UDP/TCP | Exploração, testes declarativos e UI de auditoria | `dnslens` tem UI web e DNSSEC | PyPI · github.com/cumulus13/dnslens | Baixa |
| **ednstest** | FOSS · AGPL · R | UDP | Conformidade EDNS/RFC 6891 | “DNS Flag Day” em R | github.com/hrbrmstr/ednstest | Média |
| **dns-poison-checker** | FOSS · MIT · Python | UDP | Compara DNS interno vs externo | Detecta spoofing | pypi.org/project/dns-poison-checker | Média |
| **dns-traffic-analysis** | FOSS · BSD-2 · Python | PCAP | Detecta consultas lentas em capturas | Análise offline | github.com/mragusa/dns-traffic-analysis | Baixa |
| **dns-crawler** (CZ.NIC) | FOSS · GPL-3 · Python | UDP/TCP | Crawler distribuído de domínios/serviços | Medição em escala | gitlab.nic.cz/adam/dns-crawler | Média |
| **dns-observe** | FOSS · MIT · Python | UDP (raw) | Observa poluição DNS (GFW) | Foco China | github.com/xavierskip/dns-observe | Baixa |
| **dnsReaper** | FOSS · n/c · Python | DNS + HTTP | Scanner de subdomain takeover/misconfig | 2.231★; blue team | github.com/punk-security/dnsReaper | Média |
| **dns-hygiene-checker** | FOSS · n/c · Python | DoH | Detecta registros dangling, CAA e DNSSEC | Higiene | git.canutethegreat.com | Baixa |
| **dns-sentinel** | FOSS · MIT · Python | UDP | Auditor read-only (SPF/DMARC/DKIM/CAA/DNSSEC) | Simples | github.com/kkevadiya54/dns-sentinel | Baixa |
| **check-dns-auth** | FOSS · Apache-2.0 · Python | UDP | Plugin Nagios/Icinga que compara todos os NS autoritativos | Alerta de divergência | github.com/Nimbus-Operations/check-dns-auth | Média |
| **check_dns_sync** | FOSS · BSD-2 · Python | UDP | Plugin Nagios de sincronismo de zona | Minúsculo | github.com/paulla/check_dns_sync | Baixa |
| **check_dnssec_expiry** | FOSS · MIT · Shell | UDP | Valida validade DNSSEC da zona | Plugin Icinga/Nagios | github.com/mrimann/check_dnssec_expiry | Média |
| **icinga-check-dns** | FOSS · GPL-2 · Python | UDP/TCP | Checagem abrangente via DNSViz | Integra DNSViz | github.com/pieterlexis/icinga-check-dns | Média |
| **check-dnssec-dnsviz** | FOSS · MIT · Python | UDP/TCP | Plugin de monitoração DNSSEC via DNSViz | PyPI | github.com/peteeckel/check-dnssec-dnsviz | Baixa |
| **mdaxfr** | FOSS · ISC · Shell | TCP (AXFR) | Testa transferência de zona em massa | AXFR em todos NS/IPs | github.com/acidvegas/mdaxfr | Média |

> A cauda longa de benchmarks sem licença ou com 0–5★ (ex.: `dns-speedtest`,
> `querymark`, `dns-race`, `DNSBench`, `dnsbench` npm) foi catalogada no anexo 04.
> Muitos são projetos de fim de semana: úteis como ideia, não como dependência.

---

## 5. Matriz de cobertura por transporte e capacidade

`●` = suporta/documenta · `○` = parcial/condicional · `–` = não · `?` = não confirmado.
**DNSSEC** aqui significa “exercita/valida DNSSEC” (não necessariamente valida a
cadeia completa). Capacidades de **DNS Scanner** e **ICANN RST** são declaradas
pelo fornecedor/spec, não auditadas de forma independente.

| Ferramenta | UDP | TCP | DoT | DoH | DoQ | EDNS | DNSSEC | Negativos | AXFR | Carga | Relatório/JSON |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Zonemaster** | ● | ● | – | – | – | ● | ● | ● | ? | – | ● severidade |
| **Gonemaster** | ● | ● | – | – | – | ● | ● | ● | ? | – | ● score A+–F |
| **DNSViz** | ● | ● | – | – | – | ● | ● | ● | – | – | ● grafo+JSON |
| **ZoneCheck** | ● | ● | – | – | – | ○ | ● | ● | ● | – | ● perfis |
| **ISC genreport** | ● | ● | – | – | – | ● | ○ | ○ | – | – | ● matriz |
| **ICANN RST v2.0** | ● | ● | ● | ● | ● | ● | ● | ● | ○ | – | ● pass/fail |
| **DNS Scanner** | ● | ● | ● | ● | ● | ● | ● | ● | ● | – | ● score A–F |
| **dns-test (hickory)** | ● | ● | – | – | – | ● | ● | ● | – | – | ● testes |
| **dns-rfc-lint** | pcap | pcap | pcap | pcap | pcap | ● | ○ | ○ | – | – | ● JSON |
| **dig** | ● | ● | ● | ● | – | ● | ● | ● | ● | ○ | – |
| **delv** | ● | ● | ? | ? | – | ● | ● | ● | – | – | ● trace |
| **kdig** | ● | ● | ● | ● | ● | ● | ● | ● | ● | ○ | – |
| **drill** | ● | ● | – | – | – | ● | ● | ● | ● | – | – |
| **DNSDiag** | ● | ● | ● | ● | ● | ● | ○ | ○ | – | ○ | ● métricas |
| **dnspython** | ● | ● | ● | ● | ● | ● | ● | ● | ● | – | – |
| **dnsperf** | ● | ● | ● | ● | – | ● | ● | ● | ○ | ● | ● JSON |
| **dnspyre** | ● | ● | ● | ● | ● | ● | ? | ? | – | ● | ● JSON/CSV |
| **flamethrower** | ● | ● | ● | ● | – | ● | ● | ? | – | ● | ● JSON |
| **kxdpgun** | ● | ● | – | – | ● | ● | ● | ? | – | ● | ● JSON |
| **dnsreplay** | ● | ● | – | – | – | ● | ○ | ● | – | ● replay | ● diff |
| **h2load** | – | – | – | ● | ● | – | – | – | – | ● | ● HTTP |
| **ThousandEyes** | ● | ● | – | – | – | ? | ● | ● | – | – | ● SaaS |
| **ManageEngine** | ● | ● | – | ● | – | ? | ● | ● | – | – | ● ITIM |
| **RIPE Atlas** | ● | ● | – | – | – | ● | ● | ○ | – | – | ● API |
| **dnsx** | ● | ● | ● | ● | – | ? | ? | ○ | ● | ○ | ● JSON |
| **dnsrecon** | ● | ● | – | – | – | – | – | ● | ● | ○ | ● texto |
| **validns** | – | – | – | – | – | – | ● | – | – | – | ● lint |
| **dnssec-verify** | – | – | – | – | – | – | ● | – | – | – | ● lint |
| **dnscompliance** | ● | ● | ● | ● | – | ● | ● | ● | ● | ○ latência | ● ANSI+JSON |

**Leitura da matriz:**

- **Cobertura total de transportes** (UDP/TCP/DoT/DoH/DoQ): ICANN RST (spec),
  DNS Scanner (SaaS), `kdig` (cliente), `dnspyre`/`godnsbench`/`dnsbench-cli`
  (carga) e `dnsdist` (proxy). Nenhum deles é um verificador de conformidade
  completo em CLI FOSS.
- **Cobertura total de semântica** (EDNS+DNSSEC+negativos+AXFR): Zonemaster,
  Gonemaster, DNS Scanner e RST. Só RST e DNS Scanner adicionam transportes
  cifrados.
- **O `dnscompliance` já é único na combinação** de transportes + semântica +
  latência + relatório ANSI/JSON com RFC por achado. As lacunas são DoQ,
  profundidade EDNS, modo de carga e rastreabilidade de regra.

---

## 6. Lacunas do mercado e posicionamento do dnscompliance

### 6.1 Necessidade × melhor ferramenta

| Necessidade | Melhores opções | Lacuna / implicação |
|---|---|---|
| Conformidade de delegação com veredito | Zonemaster, Gonemaster, ICANN RST | Nenhuma cobre DoT/DoH/DoQ + AXFR num só passe |
| Conformidade EDNS profunda | ISC genreport/ednscomp, DNSViz, RST | `genreport` é legado e pouco empacotado; regras dispersas |
| DNSSEC ponta a ponta | DNSViz, `delv`, Zonemaster, RST | Visualização e trace são fortes; falta correlação com outros grupos |
| Auditoria de transportes cifrados | ICANN RST, DNS Scanner, `kdig`, DNSDiag | Só SaaS fechado ou cliente manual; sem veredito RFC |
| Varredura de tipos de registro | `dnsx`, scripts próprios, `dig` | Nenhum entrega PASS/FAIL por tipo com RFC |
| Respostas negativas (NXDOMAIN/NODATA) | Zonemaster, DNSViz, `dig` | Poucos verificam SOA/AA/consistência junto com o resto |
| AXFR/TSIG | ZoneCheck, `dig`/`kdig`/`drill`, DNS Scanner, mdaxfr | Ausente nas suítes modernas de conformidade |
| Latência e estabilidade | DNSDiag, dnsperf, dnspyre, RIPE Atlas | Latência e conformidade vivem em ferramentas separadas |
| Carga/estresse | dnsperf, dnspyre, flamethrower, kxdpgun, DNS Shotgun | Nenhum integra carga + validação de resposta + RFC |
| CI/CD com JSON estável | `dns-rfc-lint`, dnsperf/dnspyre JSON, RST API | Falta um schema único de achados com RFC e severidade |
| Monitoramento contínuo | ThousandEyes, Site24x7, UptimeRobot, Zabbix | Alerta de disponibilidade, não homologação |
| Superfície e abuso | dnsx, dnsrecon, massdns, Nmap `dns-*` | Ofensivo/ruidoso; exige escopo e autorização |
| Robustez de parser | AFL++, boofuzz, corpus CZ-NIC | Requer harness; o projeto já tem invariante de “sem panic” |

### 6.2 Onde o `dnscompliance` ganha

1. **Um único run** cobre UDP, TCP, DoT, DoH, EDNS, tipos, negativos, DNSSEC,
   AXFR e segurança, com latência por transporte.
2. **Veredito por requisito**: PASS/FAIL/WARN/INFO/SKIP + RFC + `Required`,
   coisas que Zonemaster (só delegação), dnsperf (só carga) e SaaS (só
   disponibilidade) não entregam juntos.
3. **Binário Go sem dependências externas**, offline, com mock embutido — ideal
   para CI e laboratório.
4. **Saída dupla**: ANSI legível para humano e JSON puro para automação.
5. **Exit code honesto** (`--strict` opcional), distinguindo “não suportado” de
   “NODATA válido” de “não exercitado”.

### 6.3 Onde o `dnscompliance` perde

| Lacuna | Referência a copiar | Esforço |
|---|---|---|
| DoQ (RFC 9250) | `kdig`, DNSDiag, dnspyre, godnsbench | Médio (QUIC sem dependências é o desafio) |
| Catálogo de casos com ID/severidade | Zonemaster, ICANN RST, `dns-rfc-lint` | Baixo (mapear checks existentes) |
| EDNS completo (BADVERS, opção/flag desconhecida, truncamento) | ISC `genreport`, DNSViz, RST `nameserver10–13` | Médio |
| Modo de carga com percentis | dnspyre (design), dnsperf | Médio (stdlib, taxa+concorrência) |
| Diff de PCAP dourado | `dnsreplay`, drool/respdiff | Médio-alto |
| Fault injection no mock | deckard, CoreDNS `erratic`, ICANN `test-root` | Baixo |
| Fuzz nativo do codec | corpus CZ-NIC + `testing.F` | Baixo |
| Score/resumo executivo | Gonemaster (A+–F), DNS Scanner | Baixo |

---

## 7. Recomendações práticas

### 7.1 Curto prazo (sem novas dependências)

1. **Mapear cada `Result` para um ID estável** no estilo
   `RFC1035-4.1.1-ZBITS` / `RFC6891-6.1.2-...`, inspirado no `dns-rfc-lint`.
   Isso permite suprimir, comparar entre versões e citar no JSON.
2. **Adotar a taxonomia de casos do Zonemaster/RST** como checklist interno:
   `connectivity`, `delegation`, `consistency`, `dnssec`, `nameserver`,
   `address`, `zone`, `syntax`. Não é copiar código (BSD-2 permite, mas o
   projeto é Go e sem deps): é copiar a **organização e os critérios**.
3. **Fechar a matriz EDNS** com os casos do ISC: sem OPT, versão desconhecida
   (BADVERS), opção desconhecida, flag desconhecida, DO, cookie, truncamento a
   512 B, fallback EDNS→TCP.
4. **Adicionar um “resumo executivo”** ao relatório: contagem por status,
   transportes suportados, score simples (ex.: % de checks obrigatórios que
   passaram) e top 3 achados.
5. **Documentar a fronteira**: o projeto valida a **delegação publicada**, não
   o zonefile; e não substitui `validns`/`ldns-verify-zone` para validação de
   arquivo. Isso evita Expectativa errada.

### 7.2 Médio prazo

1. **Modo `-load` nativo** (opt-in, nunca default): taxa fixa + concorrência,
   reutilizando `internal/dnsmsg` e os transports existentes; medir QPS, perda,
   RCODE, p50/p95/p99; limite de duração e de QPS; recusar alvo sem `--yes`.
   Referência de design: `dnspyre`.
2. **DoQ** (RFC 9250) como transporte opcional, com a mesma semântica de
   `Result`; se QUIC sem dependências for inviável no stdlib, documentar como
   “não suportado” (WARN/INFO) em vez de fingir cobertura.
3. **Diff de PCAP dourado**: comando que replica um pcap e compara rcode,
   flags, RRsets e TTL (modelo `dnsreplay`/drool). Excelente para regressão
   antes/depois de mudanças no servidor.
4. **Fault injection no `internal/mockdns`**: modos `drop`, `delay`, `badvers`,
   `unknown-option`, `truncate`, `bad-nsec`, `wrong-sig`, `refused`, `servfail`.
   Referências: CoreDNS `erratic`, deckard, ICANN `test-root`.
5. **Fuzz harness** `testing.F` sobre `internal/dnsmsg` com o corpus CZ-NIC
   como seed; rodar `go test -fuzz` em CI noturna. Fecha a invariante “sem
   panic em pacote malformado”.

### 7.3 Longo prazo

1. **Perfil de homologação** configurável (ex.: `--profile=icann-rst`,
   `--profile=zonemaster`) que liga/desliga grupos e muda a severidade.
2. **Integração opcional com oráculos externos** (não dependência): exportar
   um comando que chama `zonemaster-cli`, `dnsviz probe` ou `dnsperf` quando
   presentes no PATH, e anexar o resultado ao relatório.
3. **Comparação multi-vantage** (RIPE Atlas/DNS-LG): mesmo nome, vários pontos,
   diff de respostas. É o que o mercado chama de “propagação”, mas com veredito.
4. **Schema JSON versionado** e publicação de um `report.schema.json`.

### 7.4 Licenças: o que pode inspirar e o que evitar

| Licença | Projetos | Uso seguro no `dnscompliance` |
|---|---|---|
| BSD-2/BSD-3 | Zonemaster, dnspython (ISC), DNSDiag, DNS-LG, validns, ldns | Ideias, casos, nomes de checks; atribuição se copiar texto |
| MIT/Apache-2.0 | dnspyre, hickory `dns-test`, `dns-rfc-lint` (MIT no README) | Design e algoritmos; cuidado com AGPL do PyPI |
| BSD-2 | Gonemaster, Zonemaster, DNSDiag, DNS-LG | Ideias, casos e nomes de checks |
| GPL-2.0/3.0 | DNSViz, `kdig`, dnsjit, PowerDNS tools | **Não copiar código** para projeto sem GPL |
| AGPL-3.0 | `dns-rfc-lint` (PyPI), AFL++ | Só ideias; AGPL é incompatível com uso embutido proprietário |
| Proprietário | ThousandEyes, DNS Scanner, appliances | Só benchmark de escopo; nunca copiar |

> O `AGENTS.md` proíbe módulos externos. Portanto, “adotar” aqui significa
> **reimplementar em stdlib** com referência ao comportamento documentado, não
> importar a ferramenta.

### 7.5 O que não fazer

- Não prometer “carga” no modo padrão: um testador de conformidade que dispara
  QPS alto por acidente é um incidente.
- Não usar `dnsperf.com` como benchmark de carga: é monitoramento.
- Não citar “DNSAFL” como ferramenta: não há projeto canônico confirmado.
- Não tratar `ffuf` como ferramenta DNS (não tem modo DNS) nem `zgrab2` como
  scanner DNS (não tem módulo no master).
- Não usar `dnsmeter`/`drool` como base nova: descontinuados.
- Não comparar QPS de appliance com QPS de CLI sem declarar hardware, tamanho
  de query, taxa de cache hit e perda.

---

## 8. Armadilhas, homônimos e itens não confirmados

### 8.1 Homônimos perigosos

| Nome | Confusão | Como citar corretamente |
|---|---|---|
| `dnstest` | (a) app Erlang do DNSimple; (b) pacote Go do CoreDNS; (c) `leonsmith/dnstest` (Python); (d) `vihai/dnstest` (Ruby, 2016) | Sempre com o namespace do repo |
| `dns-test` | Framework Rust do hickory/ferrous vs nome genérico | `hickory-dns/conformance` |
| `dnsblast` | `jedisct1/dnsblast` (C) vs `sandeeprenjith/dnsblast` (Go) | Pelo autor |
| `dnsperf` | DNS-OARC (referência) vs forks (`cobblau`, `DNSPerf`, `mgranderath`) | “dnsperf (DNS-OARC)” |
| `dnsperf.com` | Monitoramento SaaS, **não** o gerador de carga | “DNSperf.com/PerfOps” |
| `zonecheck` | AFNIC ZoneCheck vs `icann-dns/zonecheck` (Python) vs `icann/test-root` | Pelo mantenedor |
| `dnscheck` | `dnscheck.tools` (resolvedor do cliente) vs `dnschecker.org` (propagação) vs DNSCheck (.se, legado) | Pelo domínio |
| `dnsdiag` | Suíte `farrokhi/dnsdiag` vs domínio `dnsdiag.org` vs “DNSDiag” genérico | `farrokhi/dnsdiag` |
| `dnsviz` | Ferramenta vs serviço `dnsviz.net` | Mesmo projeto, contextos diferentes |
| `dnsmeter` | Ferramenta OARC (descontinuada) vs “DNS meter” genérico | “dnsmeter (DNS-OARC)” |

### 8.2 Itens não confirmados ou descontinuados

- **“DNSAFL”**: 18 buscas não acharam repositório canônico. O que existe:
  corpus `CZ-NIC/dns-fuzzing`, `tests-fuzz` do Knot, alvos BIND no OSS-Fuzz.
- **`chopstix`**: detecção de exfiltração citada, mas projeto oficial não
  localizado; alternativas: `dnscap` + Zeek/Suricata.
- **`dns-flood` / `randns`**: nomes genéricos sem projeto canônico; não usar
  como referência.
- **`dns-spoof`**: não há repo único; o clássico é `dnsspoof` (dsniff).
- **`DNSteal` original**: confirmados `Invoke-DNSteal` e `DNSExfiltrator`.
- **Ferramentas do L-root (ICANN)**: não há suíte pública específica localizada;
  a prática documentada é `dnsperf`/`dnstap`/`dig`.
- **`dnsmeter` e `drool`**: oficialmente descontinuados.
- **OpenDNSSEC**: EOL em out/2025; sucessor Cascade.
- **DNS Workbench (SIDN)**: em descontinuação (aviso no site).
- **ZoneCheck (AFNIC)**: site 502 em dez/2026; dados confirmados por Debian,
  FreshPorts e man page.
- **`kxdpgun`**: confirmado UDP/TCP/QUIC; **não** faz DoT/DoH.
- **`dnsperf`**: não entrega p95/p99 nativo; histograma sim.
- **Alegações de QPS** (Apposite 2M, Spirent, Keysight, `dnsmeter` 900k pps,
  flamethrower 100k QPS/core): **não auditadas**.

---

## 9. Ética, legalidade e operação

1. **Autorização escrita e escopo** são pré-requisitos para qualquer teste em
   ativo de terceiro — inclusive “só um AXFR” ou “só um ping”.
2. **Carga e stress não são neutros**: podem derrubar serviço, acionar scrubber
   e violar contrato de hospedagem. Use janela acordada, taxa limitada e kill
   switch. `dnsperf`/`dnspyre`/`kxdpgun` não são brinquedos.
3. **Ferramentas ofensivas** (dnscat2, iodine, dns2tcp, DNSChef, Responder,
   mitm6, dnsspoof, simuladores de amplificação) só em laboratório isolado ou
   pentest contratado. Fora disso, podem configurar crime.
4. **Brasil**: o art. 154-A do Código Penal (Lei 12.737/2012) tipifica invasão
   de dispositivo informático; a LGPD (Lei 13.709/2018) incide sobre dados
   pessoais coletados em logs/PCAPs. Divulgação responsável e minimização de
   dados são obrigatórias.
5. **PCAPs e logs** podem conter dados pessoais (nomes consultados, IPs).
   Anonimize com `dnswasher` antes de compartilhar.
6. **Rate limit e reputação**: `massdns`, `puredns`, `shuffledns`, `zmap` e
   `dnsrecon` geram volume e podem queimar reputação de IP/ASN. Prefira
   resolvedores de teste e listas acordadas.
7. **Não use dados de produção** em fixtures públicas sem revisão.

---

## 10. Fontes consolidadas

### Conformidade e homologação

- Zonemaster — https://github.com/zonemaster/zonemaster · https://zonemaster.net
- Gonemaster — https://codeberg.org/pawal/gonemaster
- DNSViz — https://github.com/dnsviz/dnsviz · https://dnsviz.net
- ZoneCheck (AFNIC) — https://zonecheck.fr (instável) · Debian `zonecheck`
- DNSCheck (.se) — https://dnscheck.iis.se
- ISC DNS Compliance Testing — https://gitlab.isc.org/isc-projects/DNS-Compliance-Testing
- ICANN RST v2.0 — https://icann.github.io/rst-test-specs · https://icann.org/resources/registry-system-testing-v2.0/
- ICANN Name Collision Observatory — https://newgtldprogram-nco.icann.org
- Internet.nl — https://internet.nl · https://github.com/internetstandards/Internet.nl
- SIDN Labs DNS Workbench — https://workbench.sidnlabs.nl
- DNS Scanner — https://dnsscanner.net/tests
- dns-test/conformance (hickory) — https://github.com/hickory-dns/hickory-dns
- Ferret — https://github.com/dns-groot/Ferret
- dns-rfc-lint — https://pypi.org/project/dns-rfc-lint
- DNSDiag — https://dnsdiag.org · https://github.com/farrokhi/dnsdiag
- DNS-LG — https://dns-lg.com
- Verisign DNSSEC Debugger — https://dnssec-analyzer.verisignlabs.com
- intoDNS — https://intodns.com
- MXToolbox — https://mxtoolbox.com
- DNS Checker — https://dnschecker.org
- dnscheck.tools — https://dnscheck.tools
- check-soa — https://framagit.org/bortzmeyer/check-soa
- DNSDoctor — http://dnsdoctor.org
- TAHI — http://tahi.org/dns
- Check My DNS (OARC) — https://cmdns.dns-oarc.net

### Carga, stress e benchmark

- dnsperf/resperf — https://www.dns-oarc.net/tools/dnsperf · https://github.com/DNS-OARC/dnsperf
- flamethrower — https://github.com/DNS-OARC/flamethrower
- dnsmeter — https://www.dns-oarc.net/tools/dnsmeter
- dnsjit/drool — https://www.dns-oarc.net/tools/dnsjit
- DNS Shotgun — https://dns-shotgun.readthedocs.io
- dnspyre — https://github.com/Tantalor93/dnspyre
- dnstrace — https://github.com/redsift/dnstrace
- dnsping — https://github.com/fortio/dnsping
- godnsbench — https://github.com/ameshkov/godnsbench
- kxdpgun — https://www.knot-dns.cz/docs/latest/html/man_kxdpgun.html
- PowerDNS `dnstcpbench` — https://doc.powerdns.com/authoritative/manpages/dnstcpbench.1.html
- PowerDNS `calidns` — https://doc.powerdns.com/authoritative/manpages/calidns.1.html
- PowerDNS `dnsreplay` — https://docs.powerdns.com/authoritative/manpages/dnsreplay.1.html
- PowerDNS `dnsbulktest` — https://doc.powerdns.com/authoritative/manpages/dnsbulktest.1.html
- h2load — https://nghttp2.org/documentation/h2load-howto.html
- Vegeta — https://github.com/tsenart/vegeta
- k6 DNS — https://grafana.com/docs/k6/latest/javascript-api/k6-x-dns/
- TRex — https://github.com/cisco-system-traffic-generator/trex-core
- tcpreplay — https://tcpreplay.appneta.com
- Apposite DNS Storm — https://www.apposite-tech.com/products/dns-storm/
- Spirent Avalanche — https://www.viavisolutions.com/en-us/products/avalanche
- Keysight IxLoad — https://www.keysight.com/us/en/products/network-test/ixload.html
- DNSperf.com — https://www.dnsperf.com
- dnscap — https://www.dns-oarc.net/tools/dnscap
- DSC — https://www.dns-oarc.net/tools/dsc

### Comercial, SaaS e ITIM

- ThousandEyes — https://www.thousandeyes.com
- LogicMonitor/Catchpoint — https://www.logicmonitor.com
- Datadog Synthetics — https://docs.datadoghq.com/synthetics
- UptimeRobot — https://uptimerobot.com
- Site24x7 — https://www.site24x7.com
- Dotcom-Monitor — https://www.dotcom-monitor.com
- Kentik — https://www.kentik.com
- Constellix/DigiCert — https://www.digicert.com/dns
- RIPE Atlas — https://atlas.ripe.net · https://atlas.ripe.net/docs
- DNSMON — https://atlas.ripe.net/dnsmon · https://github.com/RIPE-NCC/dnsmon
- SolarWinds SAM — https://www.solarwinds.com/server-application-monitor
- ManageEngine OpManager — https://www.manageengine.com/network-monitoring
- PRTG — https://www.paessler.com/prtg
- Nagios XI — https://www.nagios.com/products/nagios-xi
- Icinga — https://icinga.com/pricing
- Zabbix — https://www.zabbix.com
- Infoblox — https://www.infoblox.com
- BlueCat — https://bluecatnetworks.com
- EfficientIP — https://www.efficientip.com
- Cisco Umbrella — https://umbrella.cisco.com
- IBM NS1 — https://www.ibm.com/products/ns1-connect
- AWS Route 53 — https://aws.amazon.com/route53
- Azure DNS — https://azure.microsoft.com/products/dns
- Google Cloud DNS — https://cloud.google.com/dns
- Oracle Cloud DNS — https://www.oracle.com/cloud/networking/dns
- ClouDNS — https://www.cloudns.net
- Gcore DNS — https://gcore.com/dns
- Akamai Edge DNS — https://www.akamai.com/products/edge-dns
- Cloudflare DNS — https://www.cloudflare.com/dns
- Whatsmydns — https://www.whatsmydns.net

### Oráculos, harnesses e implementações

- BIND — https://bind9.readthedocs.io
- Knot DNS — https://www.knot-dns.cz/docs
- NLnet Labs ldns/drill — https://www.nlnetlabs.nl/projects/ldns
- Unbound — https://unbound.docs.nlnetlabs.nl
- dnspython — https://dnspython.readthedocs.io
- dnstap — https://dnstap.info
- dnsdist — https://www.dnsdist.org
- PowerDNS docs — https://doc.powerdns.com
- CoreDNS plugins — https://coredns.io/plugins/
- deckard — https://github.com/CZ-NIC/deckard
- DNSimple dnstest — https://github.com/dnsimple/dnstest
- CoreDNS dnstest — https://pkg.go.dev/github.com/coredns/coredns/plugin/pkg/dnstest
- dns-test-cli — https://github.com/yt1988/dns-test-cli
- ICANN test-root — https://github.com/icann/test-root
- ICANN resolver-testbed — https://github.com/icann/resolver-testbed
- ICANN zonecheck — https://github.com/icann-dns/zonecheck
- IETF Hackathon — https://wiki.ietf.org/en/meeting/124/hackathon
- RFC 8250 (PDM) — https://datatracker.ietf.org/doc/rfc8250/

### Segurança, recon e fuzzing

- dnsx — https://github.com/projectdiscovery/dnsx
- massdns — https://github.com/blechschmidt/massdns
- dnsrecon — https://github.com/darkoperator/dnsrecon
- dnsenum — https://github.com/fwaeytens/dnsenum
- fierce — https://github.com/mschwager/fierce
- amass — https://github.com/owasp-amass/amass
- subfinder — https://github.com/projectdiscovery/subfinder
- gobuster — https://github.com/OJ/gobuster
- shuffledns — https://github.com/projectdiscovery/shuffledns
- puredns — https://github.com/d3mondev/puredns
- dnsvalidator — https://github.com/vortexau/dnsvalidator
- Nmap NSE DNS — https://nmap.org/nsedoc
- ZMap — https://github.com/zmap/zmap
- masscan — https://github.com/robertdavidgraham/masscan
- dnscat2 — https://github.com/iagox86/dnscat2
- iodine — https://github.com/yarrick/iodine
- dns2tcp — https://github.com/alex-sector/dns2tcp
- DNSChef — https://github.com/iphelix/dnschef
- Responder — https://github.com/lgandx/Responder
- mitm6 — https://github.com/dirkjanm/mitm6
- rbndr — https://github.com/taviso/rbndr
- AFL++ — https://github.com/AFLplusplus/AFLplusplus
- honggfuzz — https://github.com/google/honggfuzz
- boofuzz — https://github.com/jtpereyda/boofuzz
- dns-fuzz-server — https://github.com/sischkg/dns-fuzz-server
- ResolverFuzz — https://github.com/ResolverFuzz/ResolverFuzz
- CZ-NIC corpus — https://github.com/CZ-NIC/dns-fuzzing
- Reply Size Test — https://www.dns-oarc.net/oarc/services/replysizetest

> As URLs completas por frente, com data de acesso, estão nos seis anexos.

---

## 11. Anexos

Os relatórios individuais dos subagentes foram preservados em `docs/research/`
para auditoria e para quem quiser o detalhe por ferramenta (incluindo fontes
adicionais, observações e itens descartados):

| Anexo | Conteúdo | Linhas |
|---|---|---|
| [`01-conformidade-homologacao.md`](docs/research/01-conformidade-homologacao.md) | 29 ferramentas/serviços de conformidade, matriz de capacidades, 12 buscas | 208 |
| [`02-stress-carga.md`](docs/research/02-stress-carga.md) | 41 entradas de carga/stress, receitas de medição, adequação ao projeto | 587 |
| [`03-comercial-saas.md`](docs/research/03-comercial-saas.md) | 34 produtos comerciais, preços públicos, lacunas | 177 |
| [`04-github-registries.md`](docs/research/04-github-registries.md) | 98 projetos, joias pouco conhecidas, 61 consultas GitHub | 247 |
| [`05-oarc-ripe-research.md`](docs/research/05-oarc-ripe-research.md) | 71 ferramentas OARC/RIPE/ICANN/IETF, validação e fuzzing | 344 |
| [`06-seguranca-fuzzing.md`](docs/research/06-seguranca-fuzzing.md) | 51 ferramentas de recon/segurança/fuzzing, notas éticas | 255 |

### Apêndice A — shortlist por cenário

| Cenário | Primeira escolha | Alternativas |
|---|---|---|
| Homologar delegação de um domínio | `zonemaster-cli` | Gonemaster, ICANN RST (se registro) |
| Diagnosticar DNSSEC quebrado | `dnsviz probe` + `delv +rtrace` | Verisign Debugger, Unbound `-v` |
| Verificar EDNS/flag day | ISC `genreport`/`ednscomp` | DNSViz, dns-rfc-lint |
| Testar DoT/DoH/DoQ manualmente | `kdig` | `dig +tls/+https`, DNSDiag |
| Comparar latência entre resolvedores | `dnsping`/`dnseval` | dnspyre, `dns-bench` |
| Carga UDP/TCP/DoT/DoH | `dnsperf` | flamethrower, dnspyre |
| Carga extrema/QUIC | `kxdpgun` | DNS Shotgun |
| Replay realista de produção | DNS Shotgun | `dnsreplay`, `dnsjit` |
| Regressão antes/depois | `dnsreplay` | diff de pcap próprio |
| Validar zonefile/DNSSEC | `ldns-verify-zone` | validns, `dnssec-verify`, kzonecheck |
| Inventário/AXFR/wildcard | `dnsx` + `dnsrecon` | Nmap `dns-*`, `puredns` |
| Robustez de parser | AFL++/honggfuzz + corpus CZ-NIC | `go test -fuzz` no `internal/dnsmsg` |
| Monitorar disponibilidade | ThousandEyes | UptimeRobot, Site24x7, Zabbix |
| Ver propagação global | dnsglobe | `dug`, DNS Checker, RIPE Atlas |
| Auditoria em CI | `dns-rfc-lint` + `dnscompliance -json` | dnspyre JSON, RST API |

### Apêndice B — “top 10” por eixo

- **Conformidade:** Zonemaster, Gonemaster, DNSViz, ICANN RST, DNS Scanner,
  ISC genreport, dns-rfc-lint, ZoneCheck, dns-test (hickory), Check My DNS.
- **Carga:** dnsperf, dnspyre, flamethrower, kxdpgun, DNS Shotgun, dnsreplay,
  dnstcpbench, calidns, dnsmeter, h2load.
- **Comercial:** ThousandEyes, Catchpoint/LogicMonitor, Dotcom-Monitor,
  Site24x7, UptimeRobot, ManageEngine, PRTG, RIPE Atlas, Kentik, Constellix.
- **Segurança:** dnsx, dnsrecon, massdns, Nmap `dns-*`, puredns, dnsvalidator,
  AFL++, boofuzz, dns-fuzz-server, dnssec-verify.
- **Joias pouco conhecidas:** dns-rfc-lint, deckard, dnsmeter, dnsjit,
  dnssec-rollercoaster, unboundcheck, check-dns-auth, ednstest, dnszonetest,
  dns_sprockets.

---

**Conclusão:** o mercado é rico em ferramentas especializadas e pobre em
**homologação aberta de ponta a ponta**. O `dnscompliance` não precisa competir
com `dnsperf` em QPS, com Zonemaster em delegação ou com DNSViz em DNSSEC;
precisa ser o **relatório único** que amarra transporte, semântica, RFC,
latência e reprodutibilidade — e usar os especialistas como oráculos e como
fonte de casos. As cinco evoluções de maior retorno são: IDs de regra estáveis,
matriz EDNS completa, modo de carga opt-in, DoQ opcional e fault injection no
mock.

---

## 12. Análise do código atual vs. recomendações (12/dez/2026)

Análise do código e do `DNS-TOOLS-RESEARCH.md` (com os anexos em
`docs/research/`). O `make check` está passando na baseline.

### 12.1 Resposta curta

**Sim.** O documento não é só um panorama: a seção 7 e a conclusão listam
evoluções que ainda **não estão implementadas** ou estão **parciais**. As
lacunas mais concretas são:

- IDs estáveis por verificação (e severidade);
- matriz EDNS incompleta (faltam `noopt` e “flag desconhecida”);
- resumo executivo com score e top achados;
- modo `-load`;
- fault injection no mock;
- documentação explícita sobre DoQ e sobre “delegação publicada ≠ zonefile”.

### 12.2 O que já está implementado

- UDP, TCP, DoT e DoH, com latência por transporte
  (`internal/checker/transports.go`).
- EDNS0: OPT, UDP size, BADVERS, opção desconhecida, NSID e Cookies
  (`internal/checker/edns.go`).
- Truncamento em 512 B e fallback para TCP
  (`internal/checker/protocol.go`).
- Negativos NXDOMAIN/NODATA, CNAME, DNSSEC básico, AXFR e `version.bind`.
- Relatório ANSI + JSON, capacidades, percentis p50/p95 e exit code honesto.
- Fuzz harness nativo em `internal/dnsmsg/wire_test.go` (`FuzzUnpack`) — o
  relatório diz que ele “falta”, mas essa parte já foi feita.

### 12.3 O que requer implementação

| Recomendação do relatório | Estado | Evidência no código |
|---|---|---|
| ID estável por `Result` + severidade MUST/SHOULD (§7.1.1) | **Ausente** | `Result` em `internal/checker/report.go:20-32` não tem `ID` nem severidade; só `Required` |
| Taxonomia Zonemaster/RST (`connectivity`, `delegation`, `consistency`…) (§7.1.2) | **Parcial** | Grupos atuais são por função: `Transports`, `Protocol`, `EDNS0`, `Record Types` etc. |
| Matriz EDNS completa (§7.1.3) | **Parcial** | Faltam “sem OPT” e “flag desconhecida”. Os demais 6 de 8 testes clássicos existem |
| Resumo executivo com score e top 3 (§7.1.4) | **Parcial** | Há contagens e capacidades, mas não há score nem top achados em `report.go`/`ui.go` |
| Documentar fronteira delegação vs zonefile (§7.1.5) | **Parcial** | `README.md` diz que não substitui Zonemaster/DNSViz, mas não explicita a distinção |
| Modo `-load` opt-in (§7.2.1) | **Ausente** | Não há flags `-load*` em `cmd/dnscompliance/main.go` |
| DoQ/RFC 9250 (§7.2.2) | **Ausente** | Não há suporte; a própria pesquisa admite documentar como “não suportado” por limitação da stdlib |
| Diff de PCAP dourado (§7.2.3) | **Ausente** | Não existe comando/leitor de PCAP |
| Fault injection no mock (§7.2.4) | **Ausente** | `mockdns.Options` só tem opções de transporte; não há `drop`, `delay`, `servfail` etc. |
| Fuzz harness (§7.2.5) | **Parcial** | `FuzzUnpack` existe, mas sem corpus CZ-NIC e sem execução noturna no CI |
| Perfis `--profile` (§7.3.1) | **Ausente** | Não há flag de perfil |
| Oráculos externos opcionais (§7.3.2) | **Ausente** | Não há integração com `zonemaster-cli`, `dnsviz`, `dnsperf` |
| Comparação multi-vantage (§7.3.3) | **Ausente** | Não há suporte a múltiplos pontos/RIPE Atlas/DNS-LG |
| Schema JSON versionado (§7.3.4) | **Ausente** | `Report.JSON()` não tem `schema_version` nem `report.schema.json` |

### 12.4 Prioridade sugerida

Seguindo a própria conclusão do relatório (linhas 942–944), a ordem de
implementação sugerida é:

1. **IDs estáveis + severidade** no `Result` e no JSON.
2. **Fechar a matriz EDNS**: consulta sem OPT e flag desconhecida.
3. **Resumo executivo**: score e top 3 achados no ANSI e no JSON.
4. **Fault injection no `internal/mockdns`**: `drop`, `delay`, `badvers`,
   `unknown-option`, `truncate`, `servfail`, `refused`.
5. **Modo `-load`** (UDP/TCP primeiro; DoT/DoH depois), sempre opt-in e com
   validação de ID/pergunta/RCODE.
6. **Documentar DoQ como não suportado** (não fingir cobertura) e explicitar a
   fronteira “delegação publicada vs zonefile”.
7. **Anexar corpus de seed ao fuzz** e rodar `go test -fuzz` em CI noturna.
8. Deixar PCAP diff, perfis, schema versionado, oráculos externos e
   multi-vantage para uma fase seguinte.

### 12.5 Conclusão

O relatório **exige implementação sim**, principalmente nos itens de curto
prazo da §7.1 e em quatro dos cinco itens que ele mesmo aponta como maior
retorno. A exceção é DoQ, que deve ser **documentado como não suportado**
enquanto a regra “somente stdlib” existir.

Nenhuma alteração de código foi feita nesta análise. O próximo passo natural é
implementar o bloco de maior retorno (IDs estáveis, EDNS completo, resumo
executivo e fault injection), com testes no mock e `make check` ao final.

