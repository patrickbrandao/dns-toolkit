# 01 — Teste de conformidade e homologação de DNS (software/serviços)

Data da pesquisa: 2026-12-11. Escopo: ferramentas/serviços que **testam a conformidade
ou a qualidade de uma zona/delegação/servidor DNS** (não medição de carga).
Alvo de comparação: um CLI em Go, `dnscompliance`, que testa UDP/TCP/DoT/DoH + EDNS +
varredura de registros + respostas negativas + DNSSEC + AXFR.

Todas as linhas foram conferidas em fonte primária (site oficial, docs ou API do
GitHub/Codeberg/PyPI/MetaCPAN). Onde não houve confirmação, o texto diz
"(não confirmado)". Nada foi instalado ou executado.

---

## 1. Metodologia

### 1.1 Buscas web (10+ consultas distintas)

| # | Consulta | Objetivo |
|---|---|---|
| 1 | `DNS conformity testing tools Zonemaster DNSViz Zonecheck comparison` | panorama e concorrentes |
| 2 | `DNS compliance test suite RFC 1035 7766 6891 open source CLI` | suítes FOSS e regras RFC |
| 3 | `ICANN DNS checker name collision DNSSEC test site` | ICANN (checker, colisão de nomes) |
| 4 | `SIDN Labs DNS tools "DNSiag" OR "dnscheck" OR "Zonecheck" test delegation` | SIDN Labs / workbench / ZoneCheck |
| 5 | `"check-soa" DNS tool NLnet Labs consistency` | check-soa e consistência de SOA |
| 6 | `Zonemaster DoT DoH DoQ support test case transport encrypted` | transportes cobertos pelo Zonemaster |
| 7 | `ferrous-systems dns-test conformance-tests Rust DNS implementation test framework` | dns-test / conformance-tests |
| 8 | `"dns-lg" looking glass open source repository DNS` | DNS-LG e looking glasses |
| 9 | `ZoneCheck AFNIC perl DNS zone checking software license GPL version` | licença/linguagem/versão do ZoneCheck |
| 10 | `internet.nl test DNSSEC DoT DoH DANE domain test` | Internet.nl (DANE/DNSSEC/DMARC) |
| 11 | `ICANN "DNS checker" tool domain delegation test official` | RST v2.0 e self-test tools |
| 12 | `ICANN Registry System Testing DNS test suite RFC 1035 DNSSEC DoT DoH DoQ` | specs do RST (transportes/EDNS) |

### 1.2 Fontes primárias abertas (fetch/API)

- GitHub REST: `api.github.com/repos/...` e `api.github.com/search/repositories`
  (stars, licença SPDX, linguagem, `pushed_at`, arquivado).
- Codeberg API: `codeberg.org/api/v1/repos/pawal/gonemaster`.
- PyPI JSON: `pypi.org/pypi/{dnsviz,dnsdiag,dnspython,dns-rfc-lint}/json`.
- MetaCPAN: `fastapi.metacpan.org/v1/release/{Zonemaster-CLI,Zonemaster-Engine}`.
- Sites/docs: dnsviz.net + README do repo, doc.zonemaster.net, zonemaster.net (FAQ),
  bind9.readthedocs.io (manpages dig/delv), knot-dns.cz (man kdig),
  ednscomp.isc.org + GitLab ISC, icann.github.io/rst-test-specs,
  dnssec-analyzer.verisignlabs.com, intodns.com, mxtoolbox.com, dnschecker.org,
  dnscheck.tools, dnsscanner.net, workbench.sidnlabs.nl, internet.nl,
  dnsdiag.org, dns-lg.com, framagit.org/bortzmeyer/check-soa.

Limitações: a API do GitHub entrou em rate-limit (429/403) em parte da coleta; nesses
casos usei README bruto, PyPI/MetaCPAN, Codeberg ou o HTML público. O site
`zonecheck.fr` respondeu **502** e o Framagit exigiu desafio anti-bot; dados do
ZoneCheck vêm do anúncio oficial da AFNIC, do pacote Debian/FreshPorts e do man page.

---

## 2. Tabela principal (visão completa)

Legenda de relevância para o `dnscompliance`: **Alta** = cobre a maior parte do escopo
ou serve de referência de arquitetura/regras; **Média** = cobre parte (ex.: só DNSSEC,
só EDNS, só transporte); **Baixa** = adjacente ou apenas propagação/latência.
"n/c" = não confirmado.

| # | Ferramenta / serviço | Categoria | Tipo · licença · linguagem | Transportes | O que testa | RFCs declaradas | Diferenciais | URL · atividade | Relevância |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **Zonemaster** (`zonemaster-engine`, `-backend`, `-cli`, `-gui`) | suíte de qualidade de delegação | FOSS · BSD-2-Clause · Perl | UDP, TCP (CONNECTIVITY01/02). DoT/DoH/DoQ **não** constam nos casos | ~dezenas de casos (Basic, Delegation, Consistency, DNSSEC, Address, Nameserver, Connectivity, Zone, Syntax): NS/glue, reachability, SOA/serial, wildcard, NXDOMAIN/NODATA, DS↔DNSKEY, assinaturas, algoritmos | cada caso cita RFC: 1034/1035, 2181, 2308, 4033–4035, 5155, 6840, 8080, 8624, 8906… | engine + CLI + API JSON-RPC + GUI; testa domínio **não delegado** e DS antes da publicação; histórico; perfis (ex.: ICANN RST) | github.com/zonemaster/zonemaster · CLI 8.0.3 / Engine 9.0.1 (2026-10) | **Alta** — melhor modelo de casos e severidade; lacuna: transportes cifrados e AXFR |
| 2 | **Gonemaster** | suíte de qualidade (reimplementação Go) | FOSS · BSD-2 (estilo Zonemaster) · Go | UDP, TCP | 80+ casos: delegação, consistência, DNSSEC, blocklist de chaves comprometidas, RSA fraca, cookies, EDE, NSID, ZONEMD, CSYNC, CAA, limite de SPF | 9615, 7873 (cookies), 8914 (EDE), 5001 (NSID), 8976 (ZONEMD), 7477 (CSYNC), 8659 (CAA), 7208 (SPF) + base Zonemaster | CLI + HTTP/UI + plugin Nagios + cliente de automação + ponte MCP; score 0–100 e nota A+–F; `--save/--restore` de respostas | codeberg.org/pawal/gonemaster · 91 releases, ativo 2026-12 | **Alta** — referência direta em Go (arquitetura, score, testes) |
| 3 | **DNSViz** (`probe`, `grok`, `graph`, `print`, `query`) | análise de cadeia DNSSEC + visualização | FOSS · GPL-2.0+ · Python | UDP, TCP (DoT/DoH não documentados) | cadeia de confiança do root ao filho, DS/DNSKEY/RRSIG, NSEC/NSEC3, referrals, glue, erros de configuração; pré-deploy com zone files | foco 4033–4035, 5155, 6840, 8624 (não enumera tudo na doc) | JSON (`probe`) + grafos (PNG/SVG/HTML) + `dnsviz.net`; análise a partir de servidores autoritativos explícitos | github.com/dnsviz/dnsviz · 0.11.2 (2026-10-03), 1.286★ | **Alta** — diagnóstico DNSSEC/delegação; sem transportes cifrados |
| 4 | **ZoneCheck** (AFNIC) | suíte de verificação pré-delegação | FOSS · GPLv3 (3.x; GPLv2+ na 2.x) · Ruby | UDP, TCP, ICMP; teste de AXFR | ~30+ verificações: conectividade, NS/glue, lame, sub-rede, 512 B, SOA/MX, perfis (`.fr`, reverse, RFC), DNSSEC | 1033/1034/1035, 1912, 2181, 4033–4035, 5155 | perfis XML por registro/país; CLI + CGI + GUI + inetd + batch; usado no registro `.fr` | zonecheck.fr (502 em 2026-12) · 3.0.5 (~2010), Debian `3.0.5-3` | **Média** — histórico e ideias de perfil; legado, superado pelo Zonemaster |
| 5 | **DNSCheck** (IIS/.se) | suíte legada de delegação | FOSS (n/c) · Perl | UDP, TCP | delegação, NS, SOA, DNSSEC básico | 1034/1035, 1912, 2181, 4033–4035 | antecessor do Zonemaster; `dnscheck.iis.se` hoje roda Zonemaster | dnscheck.iis.se · descontinuado | **Baixa** — valor histórico/conceitual |
| 6 | **ISC DNS Compliance Testing** (`genreport`, `ednscomp.isc.org`) | conformidade EDNS em escala | FOSS (projeto ISC; licença n/c) · C | UDP, TCP | matriz EDNS: sem OPT, EDNS0, versão desconhecida (BADVERS), opção desconhecida, flag desconhecida, DO, cookie, truncamento a 512 B, EDNS→TCP, lista de opções | 6891 (núcleo), 1035, 7873, 8906 | `genreport` em lote (~14 min para todo o `.GOV`); séries temporais de conformidade EDNS | gitlab.isc.org/isc-projects/DNS-Compliance-Testing · atividade n/c | **Alta** — melhor catálogo EDNS para copiar casos |
| 7 | **ICANN RST v2.0** (DNS + DNSSEC + DNSSEC Ops) | homologação oficial de registros/TLDs | specs públicas (GitHub `icann/rst-test-specs`); runner fechado/SaaS | UDP, TCP, **DoT, DoH, DoQ** (sem validação de certificado no teste de consistência) | suíte DNS derivada do Zonemaster v2023.1.4; consistência entre transportes, apex SOA/NS/DNSKEY/NSEC3PARAM/TXT, glue, DS↔DNSKEY, rollover ZSK/KSK/algoritmo | mapeia IDs Zonemaster + 4033–4035, 5155, 6781, 8906; EDNS DO/NSID/ZONEVERSION | teste distribuído (5–100+ nós), OT&E, API REST, self-test via Zonemaster | icann.github.io/rst-test-specs · specs v2026.07 | **Alta** — única referência pública que cobre DoT/DoH/DoQ + EDNS em homologação |
| 8 | **ICANN Name Collision Observatory** | risco de colisão de nomes | serviço público (fechado) | n/a (dados de consulta) | magnitude de consultas por string/TLD, risco de colisão, dados históricos | n/a | comparação entre fontes (root, 1.1.1.1, QAX); lançado em 2026 | newgtldprogram-nco.icann.org · 2026 | **Baixa** — não é conformidade de protocolo |
| 9 | **Internet.nl** | homologação de padrões (site/e-mail/conexão) | FOSS (repo público; licença n/c) + SaaS · Python | HTTP(S) para o teste; DNS via resolvedor | DNSSEC (assinatura do SOA), DANE/TLSA, STARTTLS, DMARC/DKIM/SPF, IPv6, RPKI; score por subteste | 4033–4035, 6698/7671 (DANE), 8461, 7208/6376/7489, 3207 | norma holandesa “pas-toe-of-leg-uit”; API de lote; relatório explicativo | internet.nl · v1.12.1 (2026) | **Média** — referência para DANE/e-mail; não cobre DoT/DoH de servidor autoritativo |
| 10 | **SIDN Labs DNS Workbench** | fixtures/zonas de teste comparativas | FOSS · SIDN/workbench (licença n/c) + SaaS | UDP, TCP; AXFR/TSIG | 421 zonas em 5 implementações (BIND, NSD, Knot, PowerDNS, YADIFA): RR types exóticos, árvore `bad-dnssec`, delegações encadeadas, CNAME no apex, NSEC3 opt-out, transferências/TSIG | 1034/1035, 4033–4035, 5155, 5936, 8945 | árvore de DNSSEC deliberadamente quebrada para testar **validadores**; zonas públicas por AXFR | workbench.sidnlabs.nl · em descontinuação (aviso no site) | **Média** — ótimo corpus de fixtures, não é suíte de veredito |
| 11 | **DNS Scanner** (dnsscanner.net) | suíte SaaS de conformidade | comercial/SaaS (preço e licença n/c) | UDP, TCP, **DoT, DoH, DoQ**, DDR, ECH | 141 testes/18 categorias: protocolo, fragmentação/TC, malformados, EDNS/cookies/EDE, DNSSEC chain, AXFR, open resolver, amplificação, consistência de SOA/NS, 0x20, RRL | 1035, 6891, 7766, 7858, 8484, 9250, 9462, 7873, 8914, 4033–4035 | cobertura de transportes + segurança + score A–F; página pública de catálogo de testes | dnsscanner.net/tests · ativo 2026 (n/c) | **Alta** — concorrente funcional mais próximo (benchmark de escopo) |
| 12 | **dns-test / conformance-tests** (ferrous-systems → hickory-dns) | framework de conformidade de implementações | FOSS · Apache-2.0 + MIT · Rust | UDP, TCP (redes Docker; `dig`, `delv`, `tshark`) | conformidade de resolver/NS/forwarder: DNSSEC, negativos, CNAME/DNAME, tipos desconhecidos, opcodes, EDNS, pipeline TCP | 4035, 3597, 8906, 9619, 8482, 6891, 7766, 2181, 2308 | redes efêmeras isoladas, sem Internet; sujeito trocável (`DNS_TEST_SUBJECT`); comparação com Unbound/BIND | github.com/hickory-dns/hickory-dns (`conformance/`) · ativo 2026 | **Média** — modelo de testes determinísticos; não testa domínio remoto |
| 13 | **Ferret + FerretDataset** | geração automática de testes RFC | FOSS · MIT · C# + Docker | UDP, TCP | gera zona+consulta e faz teste diferencial de implementações (BIND, NSD, Knot, PowerDNS); ~13,5 mil testes; achou ~30 bugs | 1034/1035, 2181, 2308, 3597, 4033–4035, 5155 | execução simbólica (Zen) do modelo de resolução; dataset público de zonas válidas/inválidas | github.com/dns-groot/Ferret · ~2021/2022 | **Média/Baixa** — pesquisa reprodutível; não é ferramenta operacional |
| 14 | **dns-rfc-lint** | lint de conformidade sobre pcap | FOSS · AGPL-3.0+ (PyPI) / README diz MIT (divergente) · Python | offline (pcap), qualquer transporte capturado | 29 regras: RFC 1035 (17) + RFC 6891 (8) + análise stateful query↔resposta; NODATA informativo; JSON para CI | 1035 §2.3/3.6/4.1/4.2, 6891 §6/7 | regras com ID estável (`RFC1035-4.1.1-ZBITS`), níveis MUST/SHOULD, 75 testes | pypi.org/project/dns-rfc-lint · 1.0.0 (2026-03-22) | **Alta** — catálogo de regras/IDs ideal para o `dnscompliance` |
| 15 | **BIND `dig`** | cliente/CLI de consulta | FOSS · MPL-2.0 · C | UDP, TCP, **DoT** (`+tls`), **DoH** (`+https`, GET/POST); DoQ não encontrado | consulta arbitrária, EDNS/bufsize, DO/`+dnssec`, cookies, TSIG, AXFR/IXFR, `+trace`, 0x20 | 1035, 6891, 4034/4035, 7873, 7766, 7858, 8484, 8945, 5936 | referência de fato; saída estável e scripting | bind9.readthedocs.io (BIND 9.21.30-dev, 2026) | **Alta** — referência de flags/semântica de transporte |
| 16 | **BIND `delv`** | validador DNSSEC de linha de comando | FOSS · MPL-2.0 · C | UDP, TCP (DoT/DoH não documentados) | validação com a mesma lógica do `named`: trust anchor, cadeia, `+rtrace`, `-a`, `-s` | 4033–4035, 5011, 6840 | mostra o raciocínio da validação (trace), ótimo para depurar “bogus” | idem · 2026 | **Média** — validação DNSSEC, não conformidade ampla |
| 17 | **Knot `kdig`** | cliente/CLI avançado | FOSS · GPL-3.0 · C | UDP, TCP, **DoT**, **DoH**, **DoQ**, TLS pinning, keepopen | consulta, EDNS/padding/cookies/EDE, AXFR/IXFR, NOTIFY, TSIG, TLS estrito/oportunista | 1035, 6891, 7766, 7858, 8484, 9250, 7873, 5936/1995 | melhor cobertura de transportes em CLI FOSS; exemplos prontos de DoH/DoT | knot-dns.cz/docs (Knot 3.6.3, 2026) | **Alta** — matriz de transportes de referência |
| 18 | **ldns `drill`** | cliente/CLI DNSSEC | FOSS · BSD-3-Clause · C | UDP, TCP; AXFR | consulta, `-S` (chase de assinatura), `-T` (trace), TSIG, AXFR | 1035, 4033–4035, 5155, 5936, 2845 | leve, usado como cliente de teste em laboratório | nlnetlabs.nl/projects/ldns · versão n/c | **Média** — DNSSEC/AXFR, sem transportes cifrados |
| 19 | **Unbound / `unbound-host`** | validador recursivo | FOSS · BSD-3-Clause · C | UDP, TCP; DoT/DoH como upstream (quando configurado) | validação DNSSEC, negative trust anchors, `unbound-host -v` para depurar cadeia | 4033–4035, 6840, 7858, 8484 | validador de referência para testes de zonas “bogus” | nlnetlabs.nl/projects/unbound · ativo | **Média** — oráculo de validação, não suíte de relatório |
| 20 | **dnspython** | biblioteca | FOSS · ISC · Python | UDP, TCP, **DoT, DoH, DoQ** | construção/parse de mensagens, `dns.query`, `dns.dnssec`, `dns.zone`, `dns.resolver`; base de DNSViz e de muitos validadores | 1035, 6891, 4033–4035, 5155, 7858, 8484, 9250, 5936 | toolkit completo, amplamente usado para escrever validadores próprios | pypi.org/project/dnspython · 2.9.2 (2026-11-03) | **Alta** — referência de API e de cobertura de transporte |
| 21 | **check-soa** (Bortzmeyer) | checagem rápida de consistência | FOSS · BSD-2-Clause · C | UDP, TCP | consulta o SOA em todos os NS/IPv4/IPv6 e compara serial; exit code por erro/timeout | 1035 (SOA), 1034 | leve e rápido; alternativa ao Zonemaster quando só se quer serial | framagit.org/bortzmeyer/check-soa · 86 commits, ativo | **Média** — inspiração para checagem de consistência e exit codes |
| 22 | **DNSDiag** (`dnsping`, `dnstraceroute`, `dnseval`) | medição/diagnóstico/auditoria | FOSS · BSD-2-Clause · Python | UDP, TCP, **DoT, DoH, DoQ, DoH3** | latência/jitter/perda, caminho e interceptação, comparação de resolvedores, flags/EDNS, DNSSEC (SERVFAIL), ECS | 1035, 6891, 7766, 7858, 8484, 9250, 7873 | um dos poucos FOSS com DoQ/DoH3; foco em medição, não em veredito RFC | dnsdiag.org · 2.10.1 (2026-11-05) | **Alta** — referência de transportes e de métricas de latência |
| 23 | **DNS-LG** (dns-lg / RRDA) | looking glass multi-localidade | FOSS · BSD-2-Clause · Python + SaaS | UDP, TCP (`tcp=1`), EDNS buffer, DO bit | consulta de qualquer tipo a partir de 16 nós; JSON/XML/HTML; verificação de propagação/geo/anycast | 1035 (consulta), EDNS básico | API REST simples e multi-vantage; código do servidor público | dns-lg.com · ativo (n/c) | **Média** — útil como fonte de verdade multi-ponto, não conformidade |
| 24 | **Verisign DNSSEC Debugger** | debugger DNSSEC | SaaS gratuito, fechado | UDP, TCP | cadeia DNSSEC, trust anchor avulso (DS/DNSKEY), servidores alternativos, explicações por etapa | 4033–4035, 5155, 6840, 8624 | debugger “clássico”, didático; independente do DNSViz | dnssec-analyzer.verisignlabs.com · 2011–2026 | **Média** — segunda opinião em DNSSEC |
| 25 | **intoDNS** | relatório de saúde DNS/e-mail | SaaS gratuito, fechado | UDP, TCP | pai/filho (NS, glue, lame), SOA, MX, SPF, DNSBL, sugestões de correção | 1034/1035, 1912, 2181, 7208/6376/7489 | relatório textual com “como corrigir” e referências | intodns.com · ativo (Hosterion) | **Baixa/Média** — ideias de UX de relatório |
| 26 | **MXToolbox** (DNS/SPF/DMARC/DKIM) | SaaS de diagnóstico | comercial (free tier + API paga) | UDP, TCP (consulta) | lookup DNS, SPF (sintaxe/limites), DMARC, DKIM, blacklists, cabeçalhos | 7208, 6376, 7489, 1035 | ecossistema amplo de ferramentas de e-mail; API | mxtoolbox.com · 2004–2026 | **Baixa/Média** — referência para checagens de e-mail (fora do núcleo) |
| 27 | **DNS Checker** (dnschecker.org) | propagação | SaaS gratuito, fechado | UDP (via resolvedores públicos) | compara resposta entre dezenas/centenas de resolvedores; A/AAAA/CNAME/MX/NS/PTR/SRV/SOA/TXT/CAA/DS/DNSKEY; valor esperado/regex | n/a (não é conformidade) | cobertura geográfica de resolvedores, app/extensão | dnschecker.org · ativo 2026 | **Baixa** — propagação, não homologação |
| 28 | **dnscheck.tools** | diagnóstico do resolvedor do usuário | FOSS (`brianshea2/addr.tools`) + SaaS | DoH/DoT/53 conforme o resolvedor do cliente | IPs vistos, ECS, resolvedores, **validação DNSSEC**, ECH (ferramenta separada) | 4033–4035 (validação), 7871 (ECS) | mostra o que o **seu** resolvedor faz, não o servidor autoritativo | dnscheck.tools · ativo 2026 | **Baixa** — lado cliente/resolvedor |
| 29 | **`dnstest`** (homônimo) | ambíguo | `vihai/dnstest`: Ruby, LGPL-2.1, 2011–2016, 2★ | n/c | projeto antigo de teste de DNS, sem documentação de conformidade | n/c | — | github.com/vihai/dnstest · parado em 2016 | **Baixa** — provável homônimo; não confundir com `dns-test` (linha 12) |

---

## 3. Matriz de capacidades (subconjunto relevante)

`●` = suporta/documenta; `○` = parcial/condicional; `–` = não; `?` = não confirmado.

| Ferramenta | UDP | TCP | DoT | DoH | DoQ | EDNS | DNSSEC | Negativos (NXDOMAIN/NODATA) | AXFR | Relatório/score | CLI/API |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Zonemaster | ● | ● | – | – | – | ● | ● | ● | ? | ● severidade | CLI + API |
| Gonemaster | ● | ● | – | – | – | ● | ● | ● | ? | ● score A+–F | CLI + HTTP |
| DNSViz | ● | ● | – | – | – | ● | ● | ● | – | ● grafo+JSON | CLI |
| ZoneCheck | ● | ● | – | – | – | ○ | ● | ● | ● | ● perfis | CLI+CGI |
| ISC genreport | ● | ● | – | – | – | ● | ○ | ○ | – | ● matriz | CLI |
| ICANN RST | ● | ● | ● | ● | ● | ● | ● | ● | ○ | ● pass/fail | API |
| DNS Scanner | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● score A–F | Web |
| dns-test | ● | ● | – | – | – | ● | ● | ● | – | ● testes | Rust |
| dns-rfc-lint | (pcap) | (pcap) | (pcap) | (pcap) | (pcap) | ● | ○ | ○ | – | ● JSON | CLI |
| `dig` | ● | ● | ● | ● | – | ● | ● | ● | ● | – | CLI |
| `delv` | ● | ● | ? | ? | – | ● | ● | ● | – | ● trace | CLI |
| `kdig` | ● | ● | ● | ● | ● | ● | ● | ● | ● | – | CLI |
| `drill` | ● | ● | – | – | – | ● | ● | ● | ● | – | CLI |
| DNSDiag | ● | ● | ● | ● | ● | ● | ○ | ○ | – | métricas | CLI |
| DNS-LG | ● | ● | – | – | – | ● | ○ | – | – | – | API |
| Verisign Debugger | ● | ● | – | – | – | ? | ● | ● | – | ● explicação | Web |
| dnspython | ● | ● | ● | ● | ● | ● | ● | ● | ● | – | lib |

---

## 4. Observações

1. **Nenhuma ferramenta FOSS de linha de comando cobre exatamente o escopo do
   `dnscompliance`.** As suítes amplas (Zonemaster, Gonemaster, ZoneCheck, DNSViz)
   param em UDP/TCP e não avaliam DoT/DoH/DoQ. As ferramentas com transportes
   cifrados (kdig, DNSDiag, dnspython, dig) fazem consulta/medição, não veredito de
   conformidade por requisito. A única oferta que combina “transportes cifrados +
   EDNS + DNSSEC + AXFR + score” é o **DNS Scanner** (SaaS).
2. **Zonemaster é o padrão de fato em homologação de delegação.** É a base do
   self-test do ICANN RST (suíte DNS derivada da v2023.1.4) e substituiu DNSCheck
   (.se) e ZoneCheck (AFNIC). Copiar seu modelo de **ID de caso + severidade +
   detalhe + referência RFC** é a decisão mais alinhada ao `AGENTS.md` do projeto.
3. **Gonemaster é o concorrente conceitual mais próximo em Go**: 80+ casos, score
   A+–F, `--save/--restore`, plugin Nagios e ponte MCP. Vale acompanhar de perto —
   inclusive para não duplicar escopo sem diferencial (transportes cifrados e AXFR
   ainda são lacuna lá também).
4. **EDNS tem um dono claro**: a matriz do ISC (`genreport`/`ednscomp`). Os oito
   testes clássicos (noopt, edns=0, BADVERS, opção desconhecida, flag desconhecida,
   DO, 512 B, EDNS→TCP) são o mínimo que o `dnscompliance` deveria reproduzir; o
   `dns-rfc-lint` complementa com **regras MUST/SHOULD nomeadas** para o relatório.
5. **AXFR é pouco coberto.** Quem testa: ZoneCheck, `kdig`/`dig`/`drill`, DNS Scanner
   e o workbench da SIDN (zonas públicas transferíveis). Zonemaster/DNSViz não
   parecem fazer AXFR — não confirmado. Para o `dnscompliance`, AXFR/IXFR + recusa
   de AXFR é um diferencial barato e verificável.
6. **AXFR/IXFR e DoQ são os maiores gaps de FOSS**: só `kdig` e DNSDiag oferecem DoQ
   entre as ferramentas abertas listadas; `dig` (BIND 9.21) documenta DoT e DoH, mas
   não encontrei `+quic`.
7. **Cuidado com homônimos e nomes antigos**: `dnstest` (Ruby, 2016) ≠ `dns-test`
   (Rust, hickory-dns); `dnsdiag` aqui é o de Babak Farrokhi (não há repo
   `PowerDNS/dnsdiag`); `DNS-LG` é o serviço de Bortzmeyer/Cambus, não um validador;
   `ZoneCheck` (AFNIC, Ruby) ≠ checagens de zona genéricas.
8. **Sites fora do ar/instáveis** durante a coleta: `zonecheck.fr` (502) e
   `dns-lg.com` (502 no primeiro fetch, depois ok via `www`). Framagit exige desafio
   anti-bot. Isso reforça a necessidade de citar versões/ datas ao usar esses dados.
9. **Para posicionamento do produto**: o `dnscompliance` pode se diferenciar por
   (a) ser um binário Go único, offline-first; (b) cobrir UDP/TCP/DoT/DoH **com o
   mesmo conjunto de casos** e comparação entre transportes (como o RST faz);
   (c) incluir AXFR/IXFR; (d) separar “não suportado” de “NODATA válido” e de “não
   exercitado” — exatamente a invariante já descrita no `AGENTS.md`.
10. **Licenças a evitar na inspiração de código**: DNSViz (GPL-2.0+), `kdig`
    (GPL-3.0), `dns-rfc-lint` (AGPL-3.0+ no PyPI). Zonemaster/Gonemaster (BSD-2),
    dnspython (ISC), DNSDiag/DNS-LG (BSD-2) e `dns-test` (Apache/MIT) são compatíveis
    com um projeto Go sem dependências externas.

---

## 5. Fontes (URLs)

**Suítes e serviços**
- https://github.com/zonemaster/zonemaster · https://github.com/zonemaster/zonemaster-cli · https://github.com/zonemaster/zonemaster-engine · https://github.com/zonemaster/zonemaster-backend
- https://doc.zonemaster.net/latest/specifications/tests/README.html · https://doc.zonemaster.net/latest/specifications/tests/MasterTestPlan.html · https://doc.zonemaster.net/latest/specifications/tests/ImplementedTestCases.html
- https://zonemaster.net/en/faq · https://zonemaster.ripe.net/ · https://dnscheck.ripe.net/ · https://dnscheck.iis.se/
- https://codeberg.org/pawal/gonemaster · https://gonemaster.evilbit.de/
- https://github.com/dnsviz/dnsviz · https://dnsviz.net/
- https://www.afnic.fr/en/observatory-and-resources/news/afnic-launches-zonecheck-version-3 · https://carta.tech/man/zonecheck/1 · https://www.freshports.org/dns/zonecheck · https://www.icann.org/en/ccnso/resources/documents/zonecheck-01-01-2020-en
- https://internetstiftelsen.se/dns-labs/tech/meet-our-new-tool-zonemaster
- https://ednscomp.isc.org/ · https://ednscomp.isc.org/ednscomp · https://gitlab.isc.org/isc-projects/DNS-Compliance-Testing · https://kb.isc.org/docs/edns-compatibility-dig-queries
- https://icann.github.io/rst-test-specs · https://icann.github.io/v2026.07/rst-test-specs.html · https://www.icann.org/en/contracted-parties/registry-operators/registry-system-testing · https://icann.org/resources/registry-system-testing-v2.0
- https://www.icann.org/name-collision · https://newgtldprogram-nco.icann.org/
- https://internet.nl/ · https://internet.nl/test-site/ · https://internet.nl/test-mail/ · https://internet.nl/faqs/dnssec/
- https://workbench.sidnlabs.nl/ · https://workbench.sidnlabs.nl/bad-dnssec.html · https://workbench.sidnlabs.nl/delegations.html · https://workbench.sidnlabs.nl/transfers.html · https://github.com/SIDN/workbench
- https://dnsscanner.net/ · https://dnsscanner.net/tests
- https://github.com/hickory-dns/hickory-dns/tree/main/conformance · https://github.com/ferrous-systems/dnssec-tests · https://ferrous-systems.com/blog/hickory-dns-client · https://www.memorysafety.org/blog/hickory-update-2025
- https://github.com/dns-groot/Ferret · https://github.com/dns-groot/FerretDataset
- https://pypi.org/project/dns-rfc-lint

**CLIs, bibliotecas e validadores**
- https://bind9.readthedocs.io/en/latest/manpages.html (dig, delv; BIND 9.21.30-dev)
- https://knot-dns.cz/docs/latest/html/man_kdig.html (Knot DNS 3.6.3)
- https://www.nlnetlabs.nl/projects/ldns/ · https://www.nlnetlabs.nl/projects/unbound/
- https://pypi.org/project/dnspython · https://dnspython.org
- https://framagit.org/bortzmeyer/check-soa · https://github.com/bortzmeyer/check-soa · https://www.bortzmeyer.org/check-soa-go.html
- https://dnsdiag.org/ · https://pypi.org/project/dnsdiag · https://github.com/farrokhi/dnsdiag
- https://www.dns-lg.com/ · https://www.dns-lg.com/documentation/ · https://framagit.org/bortzmeyer/dns-lg · https://www.bortzmeyer.org/dns-lg.html
- https://github.com/CENTRprojects/awesome-dns (lista de ferramentas)

**SaaS de diagnóstico**
- https://dnssec-analyzer.verisignlabs.com/ (DNSSEC Debugger)
- https://intodns.com/
- https://mxtoolbox.com/DNSLookup.aspx · https://mxtoolbox.com/spf.aspx · https://mxtoolbox.com/dmarc.aspx
- https://dnschecker.org/
- https://dnscheck.tools/ · https://github.com/brianshea2/addr.tools

**Metadados/versões**
- https://api.github.com/repos/{zonemaster/zonemaster,dnsviz/dnsviz,hickory-dns/hickory-dns,rthalley/dnspython}
- https://pypi.org/pypi/{dnsviz,dnsdiag,dnspython,dns-rfc-lint}/json
- https://fastapi.metacpan.org/v1/release/{Zonemaster-CLI,Zonemaster-Engine}
- https://codeberg.org/api/v1/repos/pawal/gonemaster
