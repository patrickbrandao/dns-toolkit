# Plataformas comerciais e SaaS para testes, monitoramento e homologação de DNS

**Data da pesquisa:** dezembro de 2026  
**Escopo:** produtos comerciais/SaaS que consultam DNS ativamente, monitoram disponibilidade/propagação, gerenciam DNS autoritativo com health checks ou atuam em DDI/segurança de DNS.  
**Objetivo:** mapear o que existe no mercado, o que cada categoria realmente testa e onde há sobreposição com o `dnscompliance` (conformidade RFC 1035/7766, UDP/TCP/DoT/DoH, DNSSEC/EDNS, varredura de tipos de registro, relatório PASS/FAIL/WARN).

---

## 1. Método

1. **Descoberta** por busca web com termos variados: “DNS synthetic monitoring”, “DNSSEC validation monitoring”, “DNS propagation checker”, “authoritative DNS health check”, “DDI observability”, “DNS test from multiple locations”, “DoH monitoring”, “DNS compliance test”.
2. **Verificação na fonte primária**: página oficial do produto, documentação técnica ou página de preços do fornecedor. Quando a página oficial bloqueou acesso (403/503) ou não publicou preço, o campo foi marcado **“(não confirmado)”** em vez de estimado.
3. **Sem cadastro, trial ou compra.** Nenhum teste foi executado dentro das plataformas; as capacidades descritas vêm de documentação pública.
4. **Preços** são de lista, em USD salvo indicação, e podem variar por região, contrato anual, volume e add-ons. A data de referência é dezembro/2026.
5. **Critério de inclusão:** o produto precisa (a) emitir consultas DNS, (b) monitorar DNS de forma dedicada ou (c) ser uma plataforma DDI/authoritative frequentemente confundida com “teste de DNS”. Registradores, resolvers públicos e IPAM sem DNS ficaram fora.

### Categorias

| Código | Categoria | O que faz |
|---|---|---|
| **SM** | Monitoramento sintético | Sonda DNS de locations/agentes distribuídos, com alertas e histórico. |
| **ITIM** | Monitoramento de infraestrutura on-prem | Sensor/plugin DNS dentro de uma suíte de monitoramento. |
| **DDI** | DNS/DHCP/IPAM e segurança | Gerencia zonas, endereçamento e políticas; não é suíte de homologação. |
| **AUTH** | Provedor DNS autoritativo | Serve zonas e oferece health check/failover/analytics. |
| **TOOL** | Ferramenta de diagnóstico | Consulta manual e visualização de propagação. |

### Como ler “sobreposição com o dnscompliance”

- **Alto:** cobre DNSSEC, vários tipos de registro e múltiplos transportes/localidades; ainda assim não emite veredito normativo por RFC.
- **Médio:** cobre 2–3 dimensões (ex.: DNSSEC + propagação, ou resposta esperada + multi-resolver), sem suíte de conformidade.
- **Baixo:** cobre uma dimensão (disponibilidade, latência ou gestão), sem teste RFC.
- **Nenhum:** não faz teste DNS dedicado.
- **EDNS/NSID:** raramente configurável. A exceção relevante é o RIPE Atlas, que permite flags DO/CD, classe CHAOS e NSID.

---

## 2. Monitoramento sintético SaaS

| # | Produto (fornecedor) | Tipo | Transportes e query types | Recursos | Cobrança pública | URL | Sobreposição |
|---|---|---|---|---|---|---|---|
| 1 | **LogicMonitor / Catchpoint** (LogicMonitor) | SM + observabilidade | Testes DNS de locations internas, externas e globais; caminho completo root → TLD → autoritativo; resolução de registros e propagação | Latência/disponibilidade, precisão de resposta, alertas, Edwin AI; Catchpoint incorporado em “Digital Experience” | US$ 19–50/HU/mês (Essentials–Signature); trial 14 dias | https://www.logicmonitor.com/ | **Médio** |
| 2 | **Cisco ThousandEyes** (Cisco) | SM | DNS Server, DNS Trace e DNSSEC; UDP por padrão, TCP em truncamento; A, AAAA, ANY, CNAME, DNSKEY, DS, MX, NS, NSEC, PTR, RRSIG, SOA, TXT | Validação DNSSEC, retries, alertas, agentes globais, histórico | Sob consulta (não confirmado) | https://www.thousandeyes.com/ | **Alto** |
| 3 | **Datadog Synthetics** (Datadog) | SM + observabilidade | Teste DNS via API test; servidor/porta customizáveis; A, AAAA, CNAME, MX, NS, TXT; locations gerenciadas ou privadas | Asserções sobre a resposta, alertas, CI/CD; **sem SOA**; validação DNSSEC não confirmada | Por volume de testes de API (valor não confirmado) | https://docs.datadoghq.com/synthetics/ | **Baixo** |
| 4 | **UptimeRobot** (UptimeRobot) | SM | Monitor DNS com A, AAAA, CNAME, MX, NS, TXT e tipos DNSSEC (DS, DNSKEY, NSEC/NSEC3) | Detecção de mudança de resposta, múltiplas locations, rechecagem, alertas | Free US$ 0; Solo US$ 9–10; Team US$ 35–41; Scale US$ 65–77/mês | https://uptimerobot.com/ | **Médio** |
| 5 | **Site24x7** (Zoho) | SM | DNS monitoring em 130+ locations; 12 tipos de registro; DNSSEC | Propagação, detecção de mudança, métricas de DNS cloud, RCA, relatórios de SLA | Pago a partir de US$ 9/mês; trial 30 dias | https://www.site24x7.com/ | **Médio** |
| 6 | **Dotcom-Monitor** (Dotcom-Monitor) | SM | Consulta direta ao autoritativo (sem cache), 30+ locations; validação DNSSEC DS → DNSKEY → RRSIG | Multi-resolver, intervalo mínimo de 1 min, alertas, SLA 99,99% | Plano Internet Infrastructure US$ 39,95/mês | https://www.dotcom-monitor.com/ | **Médio** |
| 7 | **Kentik Synthetic Monitoring** (Kentik) | SM + observabilidade | DNS sintético + disponibilidade web; 200+ agentes públicos e agentes privados | Tempo de resolução, resultado (IP/MX), alertas por falha/desvio, API | Trial 30 dias; Pro a partir de US$ 2.000/mês (anual, US$ 24.000); Premier sob consulta | https://www.kentik.com/ | **Baixo** |
| 8 | **Constellix Sonar / DigiCert DNS** (DigiCert) | SM | Consulta um nameserver específico para um FQDN, com resposta esperada opcional; agentes/regiões | Intervalos e políticas de verificação, grupos de contato, alertas, relatórios; hoje sob o guarda-chuva DigiCert UltraDNS | Sob consulta (site Constellix indisponível; UltraDNS por domínios/consultas) | https://www.digicert.com/dns | **Médio** |
| 9 | **RIPE Atlas** (RIPE NCC) | Rede pública de medição | UDM DNS em UDP/TCP; classes IN/CHAOS; flags RD/DO/CD; NSID; resolver alvo ou resolver da sonda; 50–1.000 probes | Medições históricas, API, comparação entre probes; não é SaaS de conformidade | Gratuito com créditos: UDP 10/resultado, TCP 20; 50 mil créditos iniciais; 1 milhão/mês para membros RIPE NCC | https://atlas.ripe.net/ | **Alto (manual)** |
| 10 | **Dynatrace** (Dynatrace) | Observabilidade | Synthetic Classic cobre browser, HTTP e NAM; **nenhum monitor DNS dedicado localizado** | APM/infra, não teste DNS | Sob consulta/consumo (não confirmado) | https://www.dynatrace.com/ | **Nenhum** |
| 11 | **New Relic Synthetics** (New Relic) | Observabilidade | Ping, browser simples/script, API, step, certificado e broken links; **nenhum monitor DNS dedicado localizado** | Monitoramento de endpoints e experiência | Por consumo (não confirmado) | https://newrelic.com/ | **Nenhum** |
| 12 | **Pingdom** (SolarWinds) | Observabilidade | Uptime, page speed, transação e RUM; **nenhum monitor DNS dedicado localizado** | Uptime e experiência web | Planos pagos (valores não confirmados) | https://www.pingdom.com/ | **Nenhum** |

---

## 3. Monitoramento de infraestrutura on-prem (ITIM)

| # | Produto (fornecedor) | Tipo | Transportes e query types | Recursos | Cobrança pública | URL | Sobreposição |
|---|---|---|---|---|---|---|---|
| 13 | **SolarWinds SAM** (SolarWinds) | ITIM on-prem | DNS Monitor UDP (consulta de registro, limiar de tempo, porta 53); DNS Monitor TCP (A fixo para `a.root-servers.net`); DNS User Experience (compara resposta com lista de IPs) | Limiares, alertas, histórico; sem DNSSEC/DoT/DoH dedicado | A partir de US$ 2.900, assinatura por nó; trial 30 dias | https://www.solarwinds.com/server-application-monitor | **Médio** |
| 14 | **ManageEngine OpManager / Nexus** (ManageEngine) | ITIM on-prem | DNS Server monitor com **DoH** e TCP/UDP; A, AAAA, CNAME, NS, MX, SOA, PTR, SRV, TXT, DNSKEY, CAA, DS | Validação DNSSEC, validação de resposta (inclui regex), alerta de TTL, mudança de registro, IPv6, locations globais; 10/15/30 s em planos superiores, padrão 1 min | Standard US$ 245/25 devices; Professional US$ 345/25; Enterprise US$ 4.595/250 | https://www.manageengine.com/network-monitoring/ | **Alto** |
| 15 | **PRTG Network Monitor** (Paessler) | ITIM on-prem | Sensor DNS v2; A, AAAA, CNAME, MX, NAPTR, NS, PTR, SOA, TXT, ANY; transporte não confirmado | Filtro exato/wildcard, timeout até 900 s, alertas, mapas | US$ 200–1.642/mês para 500–10.000 sensores (anual); faixa gratuita de 100 sensores | https://www.paessler.com/prtg | **Médio** |
| 16 | **Nagios XI + check_dns** (Nagios) | ITIM on-prem | `check_dns` usa `nslookup`; servidor opcional, IP/CIDR/host esperado, `-n` para NXDOMAIN, `-A` para autoritativo, `-L` para todos os endereços; timeout padrão 10 s | Limiares de latência, alertas, escalonamento; sem DoT/DoH/DNSSEC | Standard a partir de US$ 2.595 perpétuo/100 nós; Enterprise US$ 4.690; grátis 7 nós/100 serviços | https://www.nagios.com/products/nagios-xi/ | **Médio** |
| 17 | **Icinga 2 + check_dns** (Icinga) | ITIM on-prem | Mesmo plugin `check_dns` do projeto Monitoring Plugins (base `nslookup`); comportamento equivalente ao Nagios | Alertas, dependências, cluster, API; sem DoT/DoH/DNSSEC no plugin | Open source grátis; Repository €5.000/ano; Module €2.000/ano; Support a partir de €15.000/ano | https://icinga.com/pricing/ | **Médio** |
| 18 | **Zabbix** (Zabbix) | ITIM on-prem | `net.dns`, `net.dns.perf`, `net.dns.record`; UDP padrão ou TCP; ANY, A, NS, CNAME, MB, MG, MR, PTR, MD, MF, MX, SOA, NULL, WKS, HINFO, MINFO, TXT, SRV | Timeout/contagem, triggers, gráficos; **sem DNSSEC** | Open source grátis; Silver US$ 325/mês; Gold a partir de US$ 825/mês; Platinum/Enterprise/Global sob consulta | https://www.zabbix.com/ | **Médio** |

---

## 4. DDI e segurança de DNS

| # | Produto (fornecedor) | Tipo | Transportes e query types | Recursos | Cobrança pública | URL | Sobreposição |
|---|---|---|---|---|---|---|---|
| 19 | **Infoblox BloxOne DDI** (Infoblox) | DDI cloud | DNS/DHCP/IPAM gerenciado; resolução local, ZTP, VM/container/appliance | Gestão de zonas e políticas, visibilidade; **não há sonda sintética de DNS explícita** | Sob consulta | https://www.infoblox.com/ | **Baixo** |
| 20 | **BlueCat (Integrity, Micetro, Horizon, Edge, LiveAssurance)** (BlueCat) | DDI + observabilidade | Gestão de DNS/DHCP/IPAM e assurance; não é sonda de conformidade | Integridade, automação, visibilidade; Men&Mice foi incorporada à BlueCat | Sob consulta | https://bluecatnetworks.com/ | **Baixo** |
| 21 | **EfficientIP SOLIDserver / DNS Guardian** (EfficientIP) | DDI + segurança | DDI, Observability Center, DNS Cloud, DNS Firewall/Guardian/Blast | Gestão, segurança e observabilidade de DNS; **nenhum produto de probe sintético localizado** | Sob consulta | https://www.efficientip.com/ | **Baixo** |
| 22 | **Cisco Umbrella** (Cisco) | Segurança DNS/SWG | Resolução DNS de protegida na nuvem, camada de segurança; não é ferramenta de teste | Bloqueio de domínios maliciosos, políticas, relatórios; 700 bi+ requisições/dia | Sob consulta; trial 14 dias | https://umbrella.cisco.com/ | **Baixo** |

---

## 5. Provedores DNS autoritativos

> Nestas linhas, “transportes/qtypes” descreve o serviço autoritativo, não uma suíte de testes. O valor para homologação está em health checks, DNSSEC e analytics — não em veredito RFC.

| # | Produto (fornecedor) | Tipo | Transportes e query types | Recursos | Cobrança pública | URL | Sobreposição |
|---|---|---|---|---|---|---|---|
| 23 | **IBM NS1 Connect** (IBM) | AUTH | DNS autoritativo gerenciado; health-check monitors e traffic steering | SLA 100%, DNS Insights, failover, filtros por região/ASN | Essentials US$ 108/mês (promo US$ 43,20); Standard US$ 380/mês (promo US$ 152); Premium sob consulta; trial 30 dias | https://www.ibm.com/products/ns1-connect | **Baixo** |
| 24 | **AWS Route 53** (AWS) | AUTH | DNS autoritativo, health checks, failover ativo-ativo/ativo-passivo, alias com Evaluate Target Health | Métricas CloudWatch, alarmes, DNSSEC em zonas; sem suíte de teste | Por zona hospedada e consultas (valores não confirmados nesta pesquisa) | https://aws.amazon.com/route53/ | **Baixo** |
| 25 | **Azure DNS** (Microsoft) | AUTH | DNS público/privado, Private Resolver, Traffic Manager | Métricas, alertas, Resolver Policy, integração Azure | Por zona e consultas (valores não confirmados) | https://azure.microsoft.com/products/dns | **Baixo** |
| 26 | **Google Cloud DNS** (Google) | AUTH | Zonas públicas/privadas, DNSSEC, DNS64, forwarding, anycast | Propagação documentada, DNS Armor, métricas | Por zona e consultas (valores não confirmados) | https://cloud.google.com/dns | **Baixo** |
| 27 | **Oracle Cloud DNS** (Oracle) | AUTH | Zonas, traffic management com health de endpoint, DNS privado | Failover, políticas; **DNSSEC não confirmado** | Por zona/consulta (não confirmado) | https://www.oracle.com/cloud/networking/dns/ | **Baixo** |
| 28 | **ClouDNS** (ClouDNS) | AUTH | DNS autoritativo com monitoramento, DNSSEC, failover, GeoDNS/ECS | Health checks, alertas, anycast, API | Free para sempre; Premium a partir de US$ 2,95/mês; DDoS a partir de US$ 5,95; GeoDNS a partir de US$ 9,95 | https://www.cloudns.net/ | **Baixo** |
| 29 | **Gcore DNS** (Gcore) | AUTH | DNS gerenciado, 210+ servidores anycast, DNSSEC, GeoDNS | Health checks/failover, analytics, API | Free tier; Pro US$ 2,49/mês (10 mi requisições); Enterprise sob consulta | https://gcore.com/dns | **Baixo** |
| 30 | **Akamai Edge DNS** (Akamai) | AUTH | Zonas primárias/secundárias/alias, AXFR/TSIG, DNSSEC Sign & Serve/Serve e multi-signer | Amplo suporte a RR types (A, AAAA, CAA, CDNSKEY, CDS, CNAME, DNSKEY, DS, HTTPS, MX, NAPTR, NS, NSEC, NSEC3, PTR, RRSIG, SOA, SRV, SVCB, TLSA, TXT, ZONEMD); TTL mínimo 300 s | Não público (contrato; página de preços 403) | https://www.akamai.com/products/edge-dns | **Baixo** |
| 31 | **Cloudflare DNS** (Cloudflare) | AUTH | DNS autoritativo, DNSSEC e multi-signer, CNAME flattening | Analytics por nome/tipo/rcode/data center/IP/protocolo; retenção 30–62 dias; Logpush no Enterprise | Free; Pro US$ 20–25/mês; Business US$ 200–250; Enterprise sob consulta | https://www.cloudflare.com/dns/ | **Baixo** |

---

## 6. Ferramentas de diagnóstico e propagação

| # | Produto (fornecedor) | Tipo | Transportes e query types | Recursos | Cobrança pública | URL | Sobreposição |
|---|---|---|---|---|---|---|---|
| 32 | **MXToolbox DNS Lookup** (MXToolbox) | TOOL | Consulta direta ao servidor autoritativo; tipos usuais (A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT, etc.) | Diagnóstico manual, histórico e API paga | Ferramenta manual gratuita; planos/API pagos (preços não confirmados) | https://mxtoolbox.com/DNSLookup.aspx | **Médio** |
| 33 | **DNS Checker** (DNS Checker) | TOOL | 100+ servidores globais; muitos tipos; flag CD; servidor customizado | Propagação, comparação de respostas, valor esperado | Gratuito | https://dnschecker.org/ | **Médio** |
| 34 | **Whatsmydns** (Whatsmydns) | TOOL | Consulta global; A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT, CAA | Propagação visual, comparação entre resolvers | Gratuito | https://www.whatsmydns.net/ | **Médio** |

---

## 7. Observações

1. **Nenhuma plataforma comercial pesquisada faz “homologação RFC” de ponta a ponta.** Elas testam disponibilidade, resposta esperada, DNSSEC, propagação ou latência. Não há relatório com PASS/FAIL por seção de RFC 1035/7766, nem combinação sistemática de UDP, TCP, DoT e DoH no mesmo veredito.
2. **ThousandEyes é o concorrente funcional mais próximo** em cobertura de tipos e DNSSEC: testa DNS Server, Trace e DNSSEC, com A/AAAA/ANY/CNAME/DNSKEY/DS/MX/NS/NSEC/PTR/RRSIG/SOA/TXT e fallback UDP→TCP. Ainda assim, não cobre DoT/DoH como transporte de teste nem emite parecer normativo.
3. **ManageEngine OpManager é o ITIM com maior sobreposição**: é o único da categoria com DoH explícito, validação DNSSEC, TCP/UDP e 12 tipos de registro, incluindo CAA, DS e DNSKEY. Falta a varredura ampla e o relatório RFC.
4. **Monitoramento sintético x DDI são mercados diferentes.** Infoblox, BlueCat, EfficientIP e Umbrella resolvem gestão/segurança; não substituem um teste de conformidade e não devem ser comparados por “cobertura de qtypes”.
5. **Provedores autoritativos não são ferramentas de teste.** Route 53, Azure DNS, Cloud DNS, NS1, Akamai, Cloudflare, ClouDNS e Gcore ajudam com health check, DNSSEC e analytics, mas o teste é sempre do cliente, não do provedor.
6. **EDNS é o ponto mais fraco do mercado.** Quase nenhum produto permite inspecionar OPT, tamanho de UDP, NSID ou flags DO/CD. O RIPE Atlas é a exceção: UDM DNS com DO/CD, CHAOS e NSID, 50–1.000 probes, mas operação manual e sem veredito.
7. **Preço raramente é comparável.** Monitoramento sintético cobra por teste/localidade, ITIM por nó/sensor, DDI por domínio/consulta e autoritativo por zona/consulta. Os valores de lista mudam com contrato anual e região; campos sem fonte oficial foram marcados como não confirmados.
8. **Mudanças de marca relevantes em 2026:** Catchpoint agora é LogicMonitor; Men&Mice foi absorvida pela BlueCat; Constellix está sob DigiCert (UltraDNS); DNSstuff virou site de conteúdo da SolarWinds, não produto independente. Pingdom, New Relic e Dynatrace não têm monitor DNS dedicado nas páginas oficiais consultadas.
9. **O espaço do `dnscompliance`** é a combinação de: múltiplos transportes no mesmo run (UDP/TCP/DoT/DoH), DNSSEC e EDNS explícitos, varredura de tipos, respostas negativas, segurança e relatório PASS/FAIL/WARN com seção RFC. As plataformas cobrem partes isoladas disso, não o conjunto.
10. **Oportunidade de posicionamento:** usar as plataformas comerciais como complemento (monitoração contínua multi-localidade) e o `dnscompliance` como ferramenta de aceitação/homologação antes de publicar zona, migrar provedor ou assinar DNSSEC.

---

## 8. Lacunas frente ao `dnscompliance`

| Dimensão | Cobertura comercial típica | Cobertura do `dnscompliance` |
|---|---|---|
| UDP e TCP | Comum | Sim, no mesmo relatório |
| DoT | Raro (ITIM/SaaS quase nunca) | Sim |
| DoH | Apenas ManageEngine entre os ITIM; raro em SaaS | Sim |
| DNSSEC | ThousandEyes, Dotcom-Monitor, Site24x7, UptimeRobot, ManageEngine, RIPE Atlas | Sim, com validação e diagnóstico |
| EDNS/NSID/DO/CD | Praticamente só RIPE Atlas | Sim, helpers OPT/EDNS |
| Varredura de tipos de registro | Parcial (listas fixas) | Sim, sweeping configurável |
| Respostas negativas (NXDOMAIN/NODATA/SOA) | Parcial (UptimeRobot, Nagios `-n`) | Sim, com interpretação |
| Multi-resolver/propagação | Forte (DNS Checker, Whatsmydns, Site24x7, Dotcom-Monitor) | Comparação de resolvedores, não mapa global |
| Relatório RFC PASS/FAIL/WARN | Não | Sim |
| Alertas contínuos e SLA | Forte | Não é o foco |

---

## 9. Fontes

1. LogicMonitor — https://www.logicmonitor.com/ e https://www.logicmonitor.com/pricing
2. Cisco ThousandEyes — https://www.thousandeyes.com/
3. Datadog Synthetics DNS — https://docs.datadoghq.com/synthetics/
4. UptimeRobot — https://uptimerobot.com/ e https://uptimerobot.com/pricing/
5. Site24x7 DNS Monitoring — https://www.site24x7.com/
6. Dotcom-Monitor — https://www.dotcom-monitor.com/
7. Kentik — https://www.kentik.com/
8. DigiCert DNS / Constellix — https://www.digicert.com/dns
9. RIPE Atlas — https://atlas.ripe.net/ e https://atlas.ripe.net/docs/getting-started/credits
10. Dynatrace — https://www.dynatrace.com/
11. New Relic — https://newrelic.com/
12. Pingdom — https://www.pingdom.com/
13. SolarWinds SAM — https://www.solarwinds.com/server-application-monitor
14. ManageEngine OpManager — https://www.manageengine.com/network-monitoring/
15. Paessler PRTG — https://www.paessler.com/prtg
16. Nagios XI — https://www.nagios.com/products/nagios-xi/ ; plugin `check_dns` — https://www.monitoring-plugins.org/doc/man/check_dns.html
17. Icinga — https://icinga.com/pricing/
18. Zabbix — https://www.zabbix.com/ e documentação do agent (`net.dns*`)
19. Infoblox — https://www.infoblox.com/
20. BlueCat — https://bluecatnetworks.com/
21. EfficientIP — https://www.efficientip.com/
22. Cisco Umbrella — https://umbrella.cisco.com/
23. IBM NS1 Connect — https://www.ibm.com/products/ns1-connect
24. AWS Route 53 — https://aws.amazon.com/route53/
25. Azure DNS — https://azure.microsoft.com/products/dns
26. Google Cloud DNS — https://cloud.google.com/dns
27. Oracle Cloud DNS — https://www.oracle.com/cloud/networking/dns/
28. ClouDNS — https://www.cloudns.net/
29. Gcore DNS — https://gcore.com/dns
30. Akamai Edge DNS — https://www.akamai.com/products/edge-dns
31. Cloudflare DNS — https://www.cloudflare.com/dns/ e https://www.cloudflare.com/plans/network-cdn/
32. MXToolbox — https://mxtoolbox.com/DNSLookup.aspx
33. DNS Checker — https://dnschecker.org/
34. Whatsmydns — https://www.whatsmydns.net/

> **Nota de transparência:** páginas da Akamai (403), Constellix (503) e MXToolbox (erro temporário) não puderam ser lidas por completo; esses itens usam documentação secundária/oficial disponível e marcações explícitas de “não confirmado”. Nenhum preço foi inferido.
