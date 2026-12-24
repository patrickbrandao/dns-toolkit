# 06 — Ferramentas de segurança, reconhecimento e fuzzing de DNS

> Pesquisa documental para homologação/auditoria **defensiva** de servidores DNS.
> Data da consulta: **2026-12-11**. Nenhuma ferramenta ofensiva foi executada.
> Incertezas estão marcadas explicitamente como **(não confirmado)**.

## 1. Metodologia

1. Busca web em fontes primárias e secundárias (READMEs oficiais, documentação
   ISC/BIND, Nmap NSEDoc, DNS-OARC, Codeberg, PyPI) e consulta à API pública do
   GitHub (`/repos/{owner}/{repo}`) para confirmar licença, linguagem, atividade
   e status de arquivamento.
2. Critério de inclusão: a ferramenta (a) fala DNS diretamente, (b) produz
   evidência útil para homologar um servidor/resolvedor DNS, ou (c) é um serviço
   de referência usado nesse tipo de teste.
3. Critério de "atividade": data do último `push` retornada pela API quando
   disponível; caso contrário `n/d` (não verificado).
4. Quando o nome citado na demanda não corresponde a um projeto oficial
   localizável, o item é mantido na tabela com a ressalva **(não confirmado)** e,
   quando possível, são indicados equivalentes confirmados.
5. Não foram feitos testes contra redes públicas; nenhuma consulta de fuzzing,
   spoofing, amplificação ou túnel foi disparada.

### 1.1 Como ler a coluna "Relevância defensiva"

- **Alta** — gera evidência direta e reproduzível sobre uma propriedade do
  servidor (AXFR, recursão aberta, EDNS, DNSSEC, wildcard, rate limit, túnel).
- **Média** — útil como apoio/inventário ou para testar a *detecção* do ambiente.
- **Baixa** — ferramenta de outra camada (cliente, rede local, performance) ou
  cujo uso defensivo é indireto.
- **Ofensiva** — a ferramenta foi desenhada para ataque; só deve ser usada em
  laboratório ou pentest autorizado.

## 2. Visão geral por categoria

| # | Ferramenta | Categoria | Tipo / implementação | Licença | Transportes | O que faz / o que testa | Atividade | URL | Relevância defensiva |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **dnsx** (ProjectDiscovery) | Recon | CLI, Go | MIT | UDP, TCP, DoH, DoT | Resolve/bruteforça A, AAAA, CNAME, NS, TXT, SRV, PTR, MX, SOA, CAA, AXFR; filtro por RCODE; wildcard; ASN/CDN | ativo (push 2026-12-11) | github.com/projectdiscovery/dnsx | **Alta**: inventário de registros e consistência entre transportes/resolvedores |
| 2 | **massdns** | Recon | CLI, C | GPL-3.0 | UDP, TCP | Resolvedor stub de alto desempenho para milhões de nomes; saída parseável | ativo (push 2026-09-27) | github.com/blechschmidt/massdns | **Alta**: teste de carga/rate limit e enumeração em massa (com autorização) |
| 3 | **dnsrecon** | Recon | CLI, Python | GPL-2.0 | UDP, TCP | AXFR em todos os NS, enumeração de registros, SRV, TLD expansion, wildcard, brute force, PTR/CIDR, cache snooping | ativo (push 2026-12-09) | github.com/darkoperator/dnsrecon | **Alta**: cobre AXFR, recursão/cache e wildcard em um só passe |
| 4 | **dnsenum** | Recon | Script, Perl | GPL (não confirmado) | UDP, TCP | A, NS, MX, AXFR, scraping, brute force, faixas C, PTR | n/d | github.com/fwaeytens/dnsenum | **Alta**: AXFR e blocos não contíguos; útil em relatório |
| 5 | **fierce** | Recon | CLI, Python | GPL-3.0 | UDP, TCP | Localiza espaço de IP não contíguo; tenta AXFR e brute force | ativo (push 2024-08-28) | github.com/mschwager/fierce | **Média/Alta**: AXFR e nomes fora do bloco principal |
| 6 | **amass** (OWASP) | Recon | CLI/biblioteca, Go | Apache-2.0 | UDP, TCP (e fontes passivas) | Mapeamento de superfície: fontes passivas, resolução, AXFR, certificados, DNS | ativo (push 2026-12-12) | github.com/owasp-amass/amass | **Média**: superfície/zone walking; ruidoso, exige escopo |
| 7 | **subfinder** | Recon | CLI, Go | MIT | Passivo (HTTP APIs) | Enumeração passiva de subdomínios; **não consulta o alvo** | ativo (push 2026-12-11) | github.com/projectdiscovery/subfinder | **Média**: inventário passivo; não valida o servidor |
| 8 | **knockpy** (`knock`) | Recon | CLI, Python | GPL-3.0 | UDP, TCP | Passivo + brute force, wildcard, AXFR no domínio raiz, TLS/HTTP | ativo (push 2026-02-19) | github.com/guelfoweb/knock | **Média**: AXFR e wildcard com validação HTTP |
| 9 | **gobuster dns** | Recon | CLI, Go | Apache-2.0 | UDP, TCP | Brute force de subdomínios, wildcard, CNAME, servidor DNS customizado | ativo (push 2026-12-10) | github.com/OJ/gobuster | **Alta**: brute force controlado e detecção de wildcard |
| 10 | **ffuf** | Web fuzzer (premissa corrigida) | CLI, Go | MIT | HTTP/HTTPS | **Não possui modo DNS**; faz vhost/fuzz web. Descoberta de vhost "sem registros DNS" via Host header | ativo (push 2026-09-26) | github.com/ffuf/ffuf | **Baixa** para DNS; útil só para vhost/HTTP |
| 11 | **dnsgen** | Recon (permutação) | CLI, Python | MIT | — (gera nomes) | Gera permutações/combinações de nomes a partir de wordlist | n/d | github.com/AlephNullSK/dnsgen | **Média**: alimenta brute force para testar wildcard/colisões |
| 12 | **shuffledns** | Recon | CLI, Go (wrapper massdns) | GPL-3.0 | UDP, TCP | Brute force ativo + resolução em massa, wildcard, entrada/saída | ativo (push 2026-12-11) | github.com/projectdiscovery/shuffledns | **Alta**: volume + filtro de wildcard |
| 13 | **puredns** | Recon | CLI, Go (wrapper massdns) | GPL-3.0 | UDP, TCP | Resolução/brute force em massa; filtra wildcard e respostas envenenadas usando resolvedores confiáveis | ativo (2026) | github.com/d3mondev/puredns | **Alta**: validação cruzada contra poisoning |
| 14 | **dnsvalidator** | Recon (validação de resolvedores) | CLI, Python | GPL-3.0 | UDP, TCP | Valida lista de resolvedores contra 1.1.1.1/8.8.8.8/9.9.9.9; testa NXDOMAIN de domínios comumente falsificados | ativo (push 2026-09-14) | github.com/vortexau/dnsvalidator | **Média**: escolhe forwarders confiáveis; não audita o alvo diretamente |
| 15 | **dns-validator** (DhavalKapil) | Segurança (detecção) | Biblioteca/CLI, Python | n/d | UDP, TCP | Casa cada requisição com a resposta e detecta *DNS poisoning*/respostas forjadas | n/d | github.com/DhavalKapil/dns-validator | **Média**: detecção de spoofing em laboratório |
| 16 | **dnsmap** | Recon | CLI, Python (nova versão) | MIT | UDP | Scraper + brute force de subdomínios com wordlist embutida | n/d | github.com/pagvac/dnsmap | **Média**: brute force simples; pouco profundo |
| 17 | **dns-brute** (Nmap NSE) | Recon | Script NSE, Lua | Licença Nmap (GPL-2.0/NPSL) | UDP, TCP | Brute force de hostnames e SRV; marca wildcard `*A`/`*AAAA` | ativo (Nmap) | nmap.org/nsedoc/scripts/dns-brute.html | **Média**: rápido para confirmar wildcard |
| 18 | **nmap `--script dns-*`** | Recon/Segurança | NSE, Lua | Licença Nmap | UDP, TCP | `dns-zone-transfer`, `dns-recursion`, `dns-nsec-enum`, `dns-nsec3-enum`, `dns-check-zone`, `dns-update`, `dns-service-discovery`, `dns-ip6-arpa-scan`, `dns-fuzz` | ativo | nmap.org/nsedoc/categories/discovery.html | **Alta**: AXFR, recursão aberta, NSEC walk, checagem de zona e fuzz |
| 19 | **ZMap** | Varredura | CLI, C | Apache-2.0 | UDP (single-packet), TCP via módulos | Varredura de Internet inteira; pode achar resolvedores abertos na 53/UDP | ativo (push 2026-12-11) | github.com/zmap/zmap | **Média**: descoberta em escala — só com escopo formal |
| 20 | **masscan** | Varredura | CLI, C | AGPL-3.0 | TCP, UDP | Scanner assíncrono de portas; identifica 53/udp e 53/tcp | ativo (push 2026-10-05) | github.com/robertdavidgraham/masscan | **Média**: inventário de serviços; ruidoso |
| 21 | **zgrab2** | Varredura/fingerprint | CLI, Go | Apache-2.0 | TCP (módulos) | Scanner de camada de aplicação; **não há módulo DNS no master** (verificado: `modules/dns*` retorna 404); "módulo dns" **(não confirmado)** | ativo (push 2026-10-22) | github.com/zmap/zgrab2 | **Baixa/Média**: fingerprint de serviços, não de protocolo DNS |
| 22 | **dnscat2** | Túnel/C2 (ofensiva) | Cliente C + servidor Ruby | BSD-3-Clause | UDP/53 (TXT/CNAME/MX), conexão direta | Canal C2 criptografado sobre DNS; shell, upload/download, tunelamento TCP | n/d | github.com/iagox86/dnscat2 | **Média (defensiva)**: testar detecção/bloqueio de túnel; uso ofensivo |
| 23 | **iodine** | Túnel (ofensiva) | Cliente/servidor, C | ISC | UDP/53 | IPv4 sobre DNS; cria interface de rede pelo túnel | ativo (push 2026-12-11) | github.com/yarrick/iodine | **Média (defensiva)**: validar detecção de tunelamento e políticas |
| 24 | **dns2tcp** | Túnel (ofensiva) | Cliente/servidor, C | GPL-2.0 | UDP/53 | Encapsula TCP sobre DNS (fork de Olivier Dembour) | ativo (push 2024-06-08) | github.com/alex-sector/dns2tcp | **Média (defensiva)**: teste de exfiltração/C2 |
| 25 | **DNSChef** | Segurança (proxy/spoof) | CLI, Python | BSD-3-Clause | UDP, TCP | Proxy DNS para pentest; responde A/AAAA/CNAME/MX/NS/PTR/TXT/SOA/SRV com dados falsos; encaminha ou intercepta | ativo (push 2024-08-16) | github.com/iphelix/dnschef | **Média**: simular respostas e testar clientes/resolvedores |
| 26 | **DNSteal / Invoke-DNSteal / DNSExfiltrator** | Exfiltração (ofensiva) | Diversos (PowerShell, Python) | variadas | UDP/53 (TXT) | Exfiltração de arquivos/dados via consultas DNS; servidor DNS customizado recebe os chunks | ativo (Invoke-DNSteal/DNSExfiltrator) | github.com/JoelGMSec/Invoke-DNSteal · github.com/Arno0x/DNSExfiltrator | **Média (defensiva)**: testar DLP/detecção; DNSteal original **(não confirmado)** |
| 27 | **dnsspoof** (dsniff) | Spoofing (ofensiva) | CLI, C | BSD-style (dsniff) | UDP/53 (respostas forjadas) | Forja respostas DNS em rede local (com ARP spoofing); "dns-spoof" como repositório específico **(não confirmado)** | n/d (clássico) | monkey.org/~dugsong/dsniff | **Baixa/Média**: só laboratório; testa detecção de spoofing |
| 28 | **Responder** | Spoofing/MITM (ofensiva) | CLI, Python | GPL-3.0 | LLMNR (5355), NBT-NS (137), mDNS (5353), DNS (53), DHCP/DHCPv6 | Envenena resolução de nomes local e captura credenciais; DNS rogue com filtro de domínio e EDNS0 | ativo (push 2026-06-10) | github.com/lgandx/Responder | **Média**: testa exposição de LLMNR/NBT-NS/mDNS na rede local (não no autoritativo) |
| 29 | **mitm6** | Spoofing/MITM (ofensiva) | CLI, Python | GPL-2.0 | DHCPv6 (547/UDP) + DNS | Assume o DNS via DHCPv6 e encaminha consultas para atacante | ativo (push 2024-02-20) | github.com/dirkjanm/mitm6 | **Média**: testa dependência de DHCPv6/DNS em redes Windows |
| 30 | **AFL++** | Fuzzing | Framework, C/C++ | AGPL-3.0 | Arquivo/rede via harness | Fuzzer coverage-guided; usado para fuzzar parsers DNS (com harness próprio) | ativo | github.com/AFLplusplus/AFLplusplus | **Alta (impl.)**: encontra crashes em parsers; requer código/binário |
| 31 | **honggfuzz** | Fuzzing | Framework, C | Apache-2.0 | Arquivo/rede via harness | Fuzzer feedback-driven (SW/HW coverage), persistente, multi-thread | ativo (push 2026-09-25) | github.com/google/honggfuzz | **Alta (impl.)**: fuzzing de implementações DNS |
| 32 | **boofuzz** | Fuzzing | Biblioteca, Python | GPL-2.0 | TCP, UDP, serial | Fuzzer de protocolos de rede (sucessor do Sulley); blocos DNS customizados | ativo (0.4.2) | github.com/jtpereyda/boofuzz | **Média/Alta**: fuzz stateful de servidores DNS |
| 33 | **nmap `dns-fuzz`** | Fuzzing | NSE, Lua | Licença Nmap | UDP, TCP | Injeta erros em pacotes DNS válidos e observa falhas | ativo | nmap.org/nsedoc/scripts/dns-fuzz.html | **Média**: fuzz rápido e barato |
| 34 | **dns-fuzz-server** | Fuzzing | Ferramenta (n/d) | n/d | UDP, TCP | Fuzza resolvedores full-service (BIND, Unbound, PowerDNS Recursor, Knot Resolver) com respostas forjadas | ativo (2026) | github.com/sischkg/dns-fuzz-server | **Alta (impl.)**: testa robustez do resolvedor a respostas malformadas |
| 35 | **ResolverFuzz** | Fuzzing (pesquisa) | Ferramenta (n/d) | n/d | UDP, TCP | Fuzzing black-box/grammar-based de resolvedores com análise diferencial | 2024 (paper) | github.com/ResolverFuzz/ResolverFuzz | **Alta (impl.)**: acha bugs lógicos em resolvedores |
| 36 | **DNS fuzzing corpus (CZ-NIC)** | Fuzzing (corpus) | Corpus | n/d | — | Pacotes DNS únicos/malformados para alimentar AFL/libFuzzer | ativo | github.com/CZ-NIC/dns-fuzzing | **Média**: sementes para fuzzing de parsers |
| 37 | **dnspython (fuzz targets)** | Fuzzing (biblioteca) | Biblioteca, Python | ISC | — | Parser/gerador DNS; integrado ao OSS-Fuzz com 2 fuzzers | ativo | github.com/rthalley/dnspython | **Média**: fuzz do parser usado por várias ferramentas |
| 38 | **dnscap** (DNS-OARC) | Captura/análise | CLI, C | BSD-style (DNS-OARC) | UDP, TCP, fragmentos IP | Captura passiva especializada em DNS (pcap, CBOR, texto); plugins de anonimização e parsing | ativo (release 2.5.3, 2026-11) | codeberg.org/DNS-OARC/dnscap | **Média**: evidência forense e validação de tráfego |
| 39 | **chopstix** | Detecção de exfiltração | — | — | — | Suposta ferramenta de detecção de túnel/exfil DNS; **não localizado projeto oficial (não confirmado)** | — | — | **Baixa (não confirmado)**: usar alternativas (dnscap + regras, Zeek/Suricata) |
| 40 | **dnssec-verify** (BIND 9) | DNSSEC | CLI, C | MPL-2.0 | — (arquivo de zona) | Verifica se uma zona está corretamente assinada (NSEC/NSEC3, assinaturas, chaves) | ativo | bind9.readthedocs.io | **Alta**: homologação de zona assinada |
| 41 | **delv** (BIND 9) | DNSSEC | CLI, C | MPL-2.0 | UDP, TCP | Resolve e valida com a mesma lógica do `named`; traça cadeia de confiança; `+vtrace`, `+rtrace` | ativo | bind9.readthedocs.io/en/latest/manpages.html | **Alta**: validação DNSSEC ponta a ponta |
| 42 | **validns** (DNS-OARC) | DNSSEC | CLI, C | BSD-2-Clause | — (arquivo de zona) | Valida zona RFC 1034/1035 + DNSSEC (sintaxe, semântica, assinaturas) | ativo (2026) | codeberg.org/DNS-OARC/validns | **Alta**: validação estática de zona |
| 43 | **DNSViz** | DNSSEC (visualização) | Web/CLI, Python | GPL-2.0 | UDP, TCP | Visualiza e diagnostica a cadeia DNSSEC de uma zona, incluindo algoritmos e delegações | ativo (push 2026-11-27) | dnsviz.net · github.com/dnsviz/dnsviz | **Alta**: diagnóstico de falhas de validação |
| 44 | **rbndr** (taviso) | DNS rebinding | Serviço/binário, Go? | GPL-3.0 | UDP/53 | Nameserver simples que alterna respostas A para testar vulnerabilidades de rebinding | clássico (n/d) | github.com/taviso/rbndr | **Baixa/Média**: testa clientes/SSRF, não o autoritativo |
| 45 | **1u.ms** | DNS rebinding | Serviço público | — | UDP/53 | Gera nomes `make-IP1-rebind-IP2-rr.1u.ms` com troca de IP por tempo/contagem | ativo | 1u.ms | **Baixa/Média**: teste de SSRF/rebinding em aplicações |
| 46 | **test.dns-oarc.net** (Reply Size Test) | EDNS/referência | Serviço público | — | UDP, TCP | Mede o maior tamanho de resposta que o resolvedor do cliente aceita e o buffer EDNS anunciado | ativo | dns-oarc.net/oarc/services/replysizetest | **Alta**: valida EDNS/buffer e fragmentação |
| 47 | **Check My DNS** (DNS-OARC) | EDNS/referência | Serviço público | — | UDP, TCP, DoH | Cria subdomínios delegados dinamicamente para testar comportamento de resolvedores | ativo | dns-oarc.net/oarc/services/cmdns | **Média**: testes de resolução e EDNS |
| 48 | **dns_amplification_scanner** | DoS/segurança | Script, Python | n/d | UDP | Verifica se domínios/resolvedores são vulneráveis a amplificação (resposta maior que consulta) | ativo | github.com/pcastagnaro/dns_amplification_scanner | **Média (defensiva)**: auditar open resolvers; **não** executar amplificação |
| 49 | **DNS-Amplification (simulador)** | DoS (ofensiva) | Script (n/d) | n/d | UDP (IP spoofing) | Simula ataque de amplificação com IP de origem falsificado | ativo | github.com/arshadakl/DNS-Amplification | **Baixa**: apenas laboratório isolado; crime fora dele |
| 50 | **dns-flood / randns** | DoS (ofensiva) | — | — | UDP | Ferramentas citadas para flood de DNS; **não foi possível confirmar projeto oficial (não confirmado)** | — | — | **Baixa**: catalogar apenas; uso antiético/ilegal fora de laboratório |
| 51 | **dnsperf / resperf** | Performance (fora de escopo) | CLI, C | Apache-2.0 | UDP, TCP | Mede latência/throughput sob carga; não é ferramenta de segurança | ativo | github.com/DNS-OARC/dnsperf | **Média**: baseline de desempenho antes/depois de hardening |

> Itens citados na demanda e deliberadamente **fora do escopo** desta nota:
> SPF/DKIM/DMARC (foco em e-mail), `dnsperf` como ferramenta de segurança
> (é performance) e nomes genéricos sem projeto oficial confirmado.

## 3. O que cada grupo entrega para a homologação

### 3.1 Reconhecimento e enumeração
- **Evidência de configuração**: AXFR aberto (`dnsrecon`, `dnsenum`, `fierce`,
  `knock`, `nmap dns-zone-transfer`), wildcard (`dnsx`, `gobuster`, `dns-brute`,
  `shuffledns`, `puredns`), registros esquecidos (`dnsx -recon`, `amass`).
- **Cuidado com volume**: `massdns`, `shuffledns`, `puredns` e `gobuster` geram
  milhares de qps; use listas pequenas, `-t`/`-rl` baixos e janela acordada.
- **Passivo ≠ ativo**: `subfinder` não toca o alvo; `amass` pode fazer resolução
  ativa. Declare no relatório qual foi o caso.

### 3.2 Fuzzing e robustez de parser
- Fuzzers genéricos (`AFL++`, `honggfuzz`, `boofuzz`) exigem harness/binário e
  são mais úteis para **implementações** (BIND, Unbound, Knot, PowerDNS) do que
  para um servidor remoto de produção.
- `nmap dns-fuzz`, `dns-fuzz-server`, `ResolverFuzz` e o corpus `CZ-NIC` atacam
  a superfície de parsing com pacotes malformados; sempre em ambiente isolado.
- `dnspython` no OSS-Fuzz é referência de como fuzzar parser DNS em Python.

### 3.3 Túneis, exfiltração e C2
- `dnscat2`, `iodine`, `dns2tcp`, `DNSteal`/`Invoke-DNSteal`/`DNSExfiltrator`
  servem para **testar a detecção** (Zeek, Suricata, RPZ, resposta a
  anomalias de TXT/NXDOMAIN) — não para “provar” que o servidor é seguro.
- Um túnel funcionando contra um resolvedor autoritativo corporativo é achado
  de **política de saída**, não de protocolo.

### 3.4 Spoofing, MITM e rebinding
- `Responder` e `mitm6` atuam na **rede local** (LLMNR/NBT-NS/mDNS/DHCPv6), não
  no servidor autoritativo; relevantes para o ambiente que usa o DNS.
- `dnsspoof`, `DNSChef`, `rbndr` e `1u.ms` testam clientes/aplicações
  (SSRF, cache poisoning, TOCTOU). Em servidor autoritativo, o teste equivalente
  é “aceita resposta fora de bailiwick?” e “valida 0x20/porta/ID?”.

### 3.5 DNSSEC
- `dnssec-verify` e `validns` validam **zona assinada** (offline).
- `delv` e `DNSViz` validam a **cadeia em produção** (DS→DNSKEY→RRSIG,
  algoritmos, NSEC/NSEC3, delegações).
- Combine com `dig +dnssec`, `dig +cd` e `dnssec-failed.org` para checar se o
  resolvedor realmente valida (e não apenas seta o bit AD).

### 3.6 EDNS, tamanho de resposta e transporte
- `test.dns-oarc.net` (Reply Size Test) e `Check My DNS` medem buffer EDNS,
  truncamento (TC) e comportamento de resolvedores.
- `dnsx` cobre UDP/TCP/DoH/DoT; `dig` cobre `+tcp`, `+https`, `+bufsize`,
  `+ednsopt`; `delv` cobre validação sobre UDP/TCP.

### 3.7 Varredura em escala e DoS
- `ZMap`, `masscan` e `zgrab2` são para **inventário** de resolvedores abertos,
  não para “testar” um servidor específico.
- Ferramentas de amplificação/flood (`dns_amplification_scanner`,
  `DNS-Amplification`, `dns-flood`/`randns`) só podem ser usadas para
  **auditar a própria infraestrutura**, com janela e alvo acordados; qualquer
  uso com IP falsificado é crime.

## 4. Notas éticas e legais (leia antes de executar)

1. **Autorização escrita e escopo** são obrigatórios. “É só um teste” não é
   defesa legal. No Brasil, o art. 154-A do Código Penal (Lei 12.737/2012)
   tipifica invasão de dispositivo informático; o Marco Civil (Lei 12.965/2014)
   e a LGPD (Lei 13.709/2018) também se aplicam a dados capturados.
2. **Nunca** execute `dnscat2`, `iodine`, `dns2tcp`, `DNSteal`,
   `dns_amplification_scanner` ou `DNS-Amplification` contra terceiros.
   Túnel, exfiltração e amplificação não são “scan”; são abuso de protocolo.
3. **Spoofing** (`dnsspoof`, `Responder`, `mitm6`) em rede de produção pode
   derrubar autenticação e capturar credenciais. Use VLAN/lab isolado.
4. **Rate limit e respeito ao serviço**: ferramentas de brute force em massa
   podem acionar anti-abuso do provedor e derrubar o alvo. Combine janela,
   threads e lista com o responsável.
5. **Dados sensíveis**: capturas (`dnscap`) e respostas podem conter PII;
   armazene com controle de acesso, retenção curta e anonimização (plugins
   `cryptopan`/`anonmask`).
6. **Divulgação responsável**: achados de segurança devem seguir política de
   disclosure do provedor; não publique dados exploráveis.
7. **Fuzzing** em serviço de produção pode causar indisponibilidade; faça em
   réplica/lab e com limite de taxa/concorrência.

## 5. Lacunas e itens não confirmados

| Item | Situação | Observação |
|---|---|---|
| **DNSAFL** | **(não confirmado)** | Não foi localizado repositório/página oficial com esse nome. Existem `AFL++`, `dns-fuzz-server`, `ResolverFuzz` e o corpus `CZ-NIC` como alternativas confirmadas. |
| **chopstix** | **(não confirmado)** | Não foi localizado projeto oficial de detecção de exfil DNS com esse nome. Alternativas: `dnscap` + Zeek/Suricata + regras de túnel. |
| **dnsfuzz** | **(não confirmado como projeto único)** | Nome genérico; o que existe é `nmap dns-fuzz`, `dns-fuzz-server`, `ResolverFuzz` e corpus `CZ-NIC`. |
| **dns-flood / randns** | **(não confirmado)** | Citados como ferramentas de DoS, mas sem repositório canônico localizado; categoria catalogada apenas para alerta ético. |
| **ffuf “modo DNS”** | **premissa incorreta** | `ffuf` é fuzzer web; não tem módulo DNS. Para DNS use `dnsx`, `gobuster dns`, `shuffledns`, `puredns`. |
| **zgrab2 “módulo dns”** | **(não confirmado)** | Verificado no master: `modules/dns*` não existe (404). Use ZMap/masscan para descoberta e `dig`/`dnsx` para o protocolo. |
| **DNSteal original** | **(não confirmado)** | Implementações confirmadas: `Invoke-DNSteal` (PowerShell) e `DNSExfiltrator` (servidor Python + cliente PowerShell). |
| **dns-spoof** | **(não confirmado como repo)** | O clássico é `dnsspoof` do dsniff; “dns-spoof” como projeto específico não foi confirmado. |
| **Licença do dnsenum** | **(não confirmado)** | Repositório não traz `LICENSE`/`COPYING` na raiz; script original indica GPL. |
| **Licença do dns-validator (DhavalKapil)** | **(não confirmado)** | Verificar no repositório antes de redistribuir. |

## 6. Checklist rápido de homologação (mapeado às ferramentas)

| Propriedade a homologar | Ferramenta(s) sugerida(s) | Evidência esperada |
|---|---|---|
| UDP 53 responde e IDs batem | `dig`, `dnsx`, `dnsrecon` | resposta com QR/ID corretos, sem timeout |
| TCP 53 e truncamento (TC) | `dig +tcp`, `dnsx`, `gobuster dns` | TC=1 em UDP grande e resposta completa em TCP |
| DoT/DoH (se ofertado) | `dnsx -r`, `dig +https`, `delv` | handshake, certificado, resposta válida |
| EDNS/buffer/fragmentação | `test.dns-oarc.net`, `dig +bufsize`, `dig +ednsopt` | tamanho máximo recebido, sem FORMERR inesperado |
| AXFR/IXFR | `dnsrecon`, `dnsenum`, `fierce`, `nmap dns-zone-transfer` | transferência negada (esperado) ou dump (achado) |
| Recursão aberta | `nmap dns-recursion`, `dnsrecon` | resposta para nome de terceiro = achado |
| Wildcard | `dnsx -wd/-auto-wildcard`, `dns-brute`, `puredns` | `*A`/`*AAAA` e nomes falsos positivos |
| NSEC/NSEC3 walking | `nmap dns-nsec-enum`, `dns-nsec3-enum`, `dnsviz` | enumeração de nomes não assinados |
| DNSSEC (zona) | `dnssec-verify`, `validns` | assinaturas válidas, NSEC/NSEC3 coerentes |
| DNSSEC (cadeia) | `delv`, `DNSViz` | validação completa DS→DNSKEY→RRSIG |
| Cache snooping / poisoning | `dnsrecon`, `dns-validator` | respostas não solicitadas/cache indevido |
| Túnel/exfil | `dnscat2`, `iodine`, `dns2tcp`, `DNSteal` (lab) | detecção/bloqueio pelo ambiente |
| Spoofing local | `dnsspoof`, `DNSChef`, `Responder`, `mitm6` (lab) | cliente aceita resposta forjada? |
| Rebinding/SSRF | `rbndr`, `1u.ms` | aplicação cliente revalida IP? |
| Rate limit/abuso | `massdns`, `shuffledns`, `dnsperf` | limite de qps, SERVFAIL/REFUSED sob carga |
| Robustez de parser | `AFL++`, `honggfuzz`, `boofuzz`, `nmap dns-fuzz` (lab) | crashes/hangs com pacotes malformados |

## 7. Fontes consultadas

- dnsx — https://github.com/projectdiscovery/dnsx (README e API GitHub)
- massdns — https://github.com/blechschmidt/massdns
- dnsrecon — https://github.com/darkoperator/dnsrecon
- dnsenum — https://github.com/fwaeytens/dnsenum
- fierce — https://github.com/mschwager/fierce · https://www.kali.org/tools/fierce/
- amass — https://github.com/owasp-amass/amass
- subfinder — https://github.com/projectdiscovery/subfinder
- knockpy — https://github.com/guelfoweb/knock
- gobuster — https://github.com/OJ/gobuster
- ffuf — https://github.com/ffuf/ffuf
- dnsgen — https://github.com/AlephNullSK/dnsgen · https://www.kali.org/tools/dnsgen/
- shuffledns — https://github.com/projectdiscovery/shuffledns
- puredns — https://github.com/d3mondev/puredns
- dnsvalidator — https://github.com/vortexau/dnsvalidator
- dns-validator — https://github.com/DhavalKapil/dns-validator
- dnsmap — https://github.com/pagvac/dnsmap · https://www.kali.org/tools/dnsmap/
- dns-brute (Nmap) — https://nmap.org/nsedoc/scripts/dns-brute.html
- Nmap DNS scripts — https://nmap.org/nsedoc/scripts/dns-zone-transfer.html · https://nmap.org/nsedoc/scripts/dns-recursion.html · https://nmap.org/nsedoc/scripts/dns-fuzz.html
- ZMap — https://github.com/zmap/zmap
- masscan — https://github.com/robertdavidgraham/masscan
- zgrab2 — https://github.com/zmap/zgrab2
- dnscat2 — https://github.com/iagox86/dnscat2
- iodine — https://github.com/yarrick/iodine
- dns2tcp — https://github.com/alex-sector/dns2tcp
- DNSChef — https://github.com/iphelix/dnschef
- Invoke-DNSteal — https://github.com/JoelGMSec/Invoke-DNSteal
- DNSExfiltrator — https://github.com/Arno0x/DNSExfiltrator
- dsniff/dnsspoof — https://www.monkey.org/~dugsong/dsniff/
- Responder — https://github.com/lgandx/Responder
- mitm6 — https://github.com/dirkjanm/mitm6
- AFL++ — https://github.com/AFLplusplus/AFLplusplus · https://aflplus.plus/
- honggfuzz — https://github.com/google/honggfuzz
- boofuzz — https://github.com/jtpereyda/boofuzz · https://pypi.org/project/boofuzz/
- dns-fuzz-server — https://github.com/sischkg/dns-fuzz-server
- ResolverFuzz — https://github.com/ResolverFuzz/ResolverFuzz · https://arxiv.org/html/2310.03202v1
- CZ-NIC dns-fuzzing — https://github.com/CZ-NIC/dns-fuzzing
- dnspython / OSS-Fuzz — https://github.com/rthalley/dnspython · https://introspector.oss-fuzz.com/project-profile?project=dnspython
- dnscap — https://codeberg.org/DNS-OARC/dnscap · https://www.dns-oarc.net/tools/dnscap
- dnssec-verify / delv — https://bind9.readthedocs.io/en/latest/manpages.html
- validns — https://codeberg.org/DNS-OARC/validns · https://packages.debian.org/sid/net/validns
- DNSViz — https://dnsviz.net/ · https://github.com/dnsviz/dnsviz
- rbndr — https://github.com/taviso/rbndr · https://lock.cmpxchg8b.com/rebinder.html
- 1u.ms — http://1u.ms/
- DNS-OARC Reply Size Test — https://www.dns-oarc.net/oarc/services/replysizetest
- DNS-OARC Check My DNS — https://www.dns-oarc.net/oarc/services/cmdns
- dns_amplification_scanner — https://github.com/pcastagnaro/dns_amplification_scanner
- DNS-Amplification — https://github.com/arshadakl/DNS-Amplification
- dnsperf — https://github.com/DNS-OARC/dnsperf
