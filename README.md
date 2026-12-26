# dns-toolkit

Conjunto de programas para testar servidores DNS, escritos em Go, sem dependências
externas (só o `dns-mcp` usa uma, o SQLite). Cada programa é independente e usa as mesmas bibliotecas:

| Programa | Função |
|---|---|
| `dns-compliance` | Testa a conformidade de um servidor com as RFCs de DNS |
| `dns-compare` | Mostra diferenças entre servidores, ou antes e depois de uma mudança; reenvia as consultas de uma captura ([documentação](docs/DNS-COMPARE.md)) |
| `dns-delegation` | Verifica a delegação de uma zona: pai, glue, servidores, consistência e DS ([documentação](docs/DNS-DELEGATION.md)) |
| `dns-monitor` | Monitora servidores recursivos e autoritativos e avisa falhas ([documentação](docs/DNS-MONITOR.md)) |
| `dns-propagation` | Mostra quais resolvedores públicos já têm a resposta atual ([documentação](docs/DNS-PROPAGATION.md)) |
| `dns-amp-scan` | Encontra servidores DNS que amplificam ataques DDoS ([documentação](docs/DNS-AMP-SCAN.md)) |
| `dns-bench` | Mede um servidor sob carga, com taxa e duração limitadas ([documentação](docs/DNS-BENCH.md)) |
| `dns-resolver-burn` | Gerador de estresse de alto desempenho e baixo consumo para endurecer resolvedores ([documentação](docs/DNS-RESOLVER-BURN.md)) |
| `dns-query` | Consulta com controle total: EDNS, TSIG, AXFR, NOTIFY, DoT e DoH ([documentação](docs/DNS-QUERY.md)) |
| `dns-trace` | Mostra o caminho da raiz à resposta, com o que cada servidor disse ([documentação](docs/DNS-TRACE.md)) |
| `dns-validate` | Valida DNSSEC da raiz à resposta, testa resolvedores e DANE ([documentação](docs/DNS-VALIDATE.md)) |
| `dns-keys` | Confere chaves DNSSEC, DS, CDS, âncoras e datas ([documentação](docs/DNS-KEYS.md)) |
| `dns-zonecheck` | Confere uma zona inteira, de arquivo ou AXFR ([documentação](docs/DNS-ZONECHECK.md)) |
| `dns-update` | Testa e envia atualizações dinâmicas ([documentação](docs/DNS-UPDATE.md)) |
| `dns-capture` | Conta e lista mensagens DNS de capturas ([documentação](docs/DNS-CAPTURE.md)) |
| `dns-mdns` | Consulta a rede local por mDNS e descobre serviços ([documentação](docs/DNS-MDNS.md)) |
| `dns-mcp` | Servidor MCP: todas as ferramentas, e diagnósticos próprios, para um agente de IA ([documentação](docs/DNS-MCP.md)) |
| `dns-mock` | Sobe um servidor DNS de laboratório (UDP/TCP/DoT/DoH), que pode simular falhas ([documentação](docs/DNS-MOCK.md)) |

A relação com `dig`, `delv`, `nsupdate`, `dnstop`, `dnsperf` e outras ferramentas conhecidas está
em [docs/EQUIVALENCIAS.md](docs/EQUIVALENCIAS.md).

O que vem a seguir está em [docs/ROADMAP.md](docs/ROADMAP.md).

O `dns-compliance` verifica UDP, TCP, DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), EDNS0, tipos de
registro, respostas negativas, DNSSEC, transferência de zona e aspectos de
segurança — sempre mostrando latência, recursos suportados e não suportados,
erros e a RFC relacionada a cada verificação.

![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Deps](https://img.shields.io/badge/depend%C3%AAncias-stdlib%20apenas-success)

## Instalação

Binários para Linux e macOS (amd64 e arm64) estão na
[última release](https://github.com/patrickbrandao/dns-toolkit/releases/latest). As imagens
Docker estão no [Docker Hub](https://hub.docker.com/u/tmsoftbrasil); veja [Docker](#docker).

Para compilar no Debian 13, no Ubuntu 24.04 ou mais novos (é preciso Go 1.22; no Debian 12, instale o
`golang-go` de `bookworm-backports`):

```bash
sudo apt update
sudo apt install -y golang-go make
# opcional, útil para comparar resultados:
sudo apt install -y bind9-dnsutils ca-certificates
```

```bash
git clone https://github.com/patrickbrandao/dns-toolkit.git && cd dns-toolkit
make build          # gera todos os programas em bin/
make dns-compliance  # gera só um programa
make test           # testes unitários + integração com servidor mock
make dns-mcp        # o servidor MCP; o comando go baixa sozinho o Go 1.26, que ele exige
make demo           # sobe o mock e roda um relatório completo
make homologation   # testa binários e imagens contra BIND, dig e internet (docs/HOMOLOGACAO.md)
```

Em uma máquina Debian 13 limpa, `sudo bash scripts/dev-setup.sh` instala o
toolchain via apt, formata, roda vet/build/testes e executa a demonstração
offline.

## Docker

Há uma imagem por programa, com o nome do programa (`tmsoftbrasil/<programa>`), e a imagem
`tmsoftbrasil/dns-toolkit`, com todas as 18 ferramentas. Todas são publicadas para `amd64` e
`arm64` e executam sem root (usuário `65532:65532`).

Para gerar as imagens localmente, use `make docker` ou, para uma só,
`make docker-dns-compliance`. Para outro registro, passe o prefixo:
`make docker IMAGE_PREFIX=registro.exemplo/projeto`.

Veja abaixo como usar as ferramentas em
[Docker temporário (comando único)](#exemplos-com-docker-temporário-comando-único) ou em um
[contêiner Docker via shell](#contêiner-docker-via-shell).

## Exemplos com Docker temporário (comando único)

Com `docker run --rm`, o Docker cria um contêiner descartável, executa uma única ferramenta e
remove o contêiner ao terminar. Os exemplos abaixo usam a imagem dedicada de cada programa;
todos também funcionam com o pacote completo usando `tmsoftbrasil/dns-toolkit <programa> ...`
(por exemplo, `docker run --rm tmsoftbrasil/dns-toolkit dns-compliance 1.1.1.1 example.com`).

Quando o comando lê arquivos locais (zona, captura `.pcap` ou configuração), monte a pasta com
`-v "$PWD:/data:ro"`. Para gravar arquivos no host (como `-save` no `dns-compare`), acrescente
`-u "$(id -u):$(id -g)"` e monte `-v "$PWD:/data"`. Em `dns-amp-scan`, `dns-bench` e
`dns-resolver-burn`, alvos fora de redes privadas exigem `-yes`.

```bash
# 1. dns-compliance — testa conformidade com as RFCs (UDP, TCP, DoT, DoH, EDNS0, DNSSEC)
docker run --rm tmsoftbrasil/dns-compliance 1.1.1.1 example.com

# 2. dns-compare — compara respostas entre servidores (o primeiro é a referência)
docker run --rm tmsoftbrasil/dns-compare -servers 1.1.1.1,8.8.8.8 example.com

# 3. dns-delegation — verifica a delegação de uma zona desde os servidores raiz
docker run --rm tmsoftbrasil/dns-delegation example.com

# 4. dns-monitor — faz uma verificação única de saúde do servidor
docker run --rm tmsoftbrasil/dns-monitor -once 1.1.1.1 example.com

# 5. dns-propagation — verifica propagação nos resolvedores públicos
docker run --rm tmsoftbrasil/dns-propagation www.example.com

# 6. dns-amp-scan — detecta resolvedor aberto e amplificação na rede local
docker run --rm tmsoftbrasil/dns-amp-scan 192.168.0.53

# 7. dns-bench — mede taxa, perda e latência sob carga fixa na rede local
docker run --rm tmsoftbrasil/dns-bench -qps 200 -duration 10s 192.168.0.53 example.com

# 8. dns-resolver-burn — gera estresse de alto desempenho no resolvedor da rede local
docker run --rm tmsoftbrasil/dns-resolver-burn -profile water-torture -qps 5000 -duration 15s 192.168.0.53 example.com

# 9. dns-query — consulta DNS detalhada (suporta UDP, tcp://, dot:// e https://)
docker run --rm tmsoftbrasil/dns-query @1.1.1.1 example.com A AAAA MX

# 10. dns-trace — segue as delegações da raiz até os servidores autoritativos
docker run --rm tmsoftbrasil/dns-trace www.example.com

# 11. dns-validate — valida a cadeia DNSSEC da raiz até a resposta
docker run --rm tmsoftbrasil/dns-validate -strict www.example.com

# 12. dns-keys — confere chaves DNSKEY, DS, CDS e assinaturas da zona
docker run --rm tmsoftbrasil/dns-keys example.com

# 13. dns-zonecheck — valida um arquivo de zona local montado no contêiner
docker run --rm -v "$PWD:/data:ro" tmsoftbrasil/dns-zonecheck example.com /data/db.example.com

# 14. dns-update — testa se o servidor aceita atualizações dinâmicas (RFC 2136) sem alterar a zona
docker run --rm tmsoftbrasil/dns-update 192.168.0.53 example.com

# 15. dns-capture — analisa um arquivo pcap/pcapng/dnstap (ao vivo no Linux: --network host --cap-add NET_RAW -u 0 -i any -duration 1m)
docker run --rm -v "$PWD:/data:ro" tmsoftbrasil/dns-capture /data/trafego.pcap

# 16. dns-mdns — descobre serviços mDNS na rede local (--network host necessário no Linux)
docker run --rm --network host tmsoftbrasil/dns-mdns

# 17. dns-mock — sobe servidor DNS de laboratório, só para este computador (UDP/TCP/DoT/DoH; encerre com Ctrl-C)
docker run --rm -p 127.0.0.1:5533:5533/udp -p 127.0.0.1:5533:5533/tcp -p 127.0.0.1:8853:8853 -p 127.0.0.1:8443:8443 tmsoftbrasil/dns-mock

# 18. dns-mcp — servidor MCP para agentes de IA; aqui por stdio, como um cliente o chama
docker run --rm -i tmsoftbrasil/dns-mcp -stdio
```

## Contêiner Docker via shell

Para rodar várias ferramentas em sequência, combinar saídas ou manter um ambiente de testes
aberto, use o shell embutido nas imagens. A pasta inicial `/home/dns` aceita gravação e todos
os programas da imagem já ficam no `PATH`.

### Criar, rodar e obter o shell

**Sessão interativa temporária** (cria, abre o shell com todos os 18 programas e remove ao sair):

```bash
docker run --rm -it --name dns-lab tmsoftbrasil/dns-toolkit
```

**Contêiner persistente** (criar, rodar em segundo plano e abrir o shell quantas vezes quiser):

```bash
# 1. Criar o contêiner (montando a pasta atual em /home/dns/work para ler/gravar arquivos)
docker create -it --name dns-lab -v "$PWD:/home/dns/work" tmsoftbrasil/dns-toolkit

# 2. Rodar (iniciar) o contêiner em segundo plano
docker start dns-lab

# (Opcional: os passos 1 e 2 podem ser feitos juntos com um único comando)
# docker run -dit --name dns-lab -v "$PWD:/home/dns/work" tmsoftbrasil/dns-toolkit

# 3. Obter o shell no contêiner em execução
docker exec -it dns-lab /bin/sh
```

Dentro do shell, `exit` fecha apenas o terminal sem derrubar o contêiner persistente. Quando
terminar, você pode pausar ou remover o contêiner no host:

```bash
docker stop dns-lab     # para o contêiner (pode iniciar de novo com "docker start dns-lab")
docker rm -f dns-lab    # remove o contêiner
```

**Shell em uma imagem individual** (um programa só): passe explicitamente `/bin/sh` — um `sh`
sozinho é repassado como argumento ao programa, porque `.sh` também é uma zona DNS:

```bash
docker run --rm -it tmsoftbrasil/dns-query /bin/sh
```

> **Rede local e captura ao vivo (Linux):** para usar `dns-mdns` dentro do shell, crie o
> contêiner com `--network host`. Para capturar pacotes ao vivo com `dns-capture -i`, inclua
> também `--cap-add NET_RAW -u 0`.

### Exemplos de comandos dentro do shell

Já dentro do prompt do contêiner (`dns-toolkit:~$`), basta chamar cada programa pelo nome (um
exemplo por ferramenta):

```sh
# 1. dns-compliance — conformidade RFC de um resolvedor
dns-compliance 1.1.1.1 example.com

# 2. dns-compare — compara respostas entre dois servidores
dns-compare -servers 1.1.1.1,8.8.8.8 example.com

# 3. dns-delegation — verifica delegação completa a partir da raiz
dns-delegation example.com

# 4. dns-monitor — checagem pontual de disponibilidade
dns-monitor -once 1.1.1.1 example.com

# 5. dns-propagation — confere propagação nos resolvedores públicos
dns-propagation www.example.com

# 6. dns-amp-scan — testa resolvedor aberto e fator de amplificação na rede local
dns-amp-scan 192.168.0.53

# 7. dns-bench — mede taxa e latência em servidor da rede local
dns-bench -qps 200 -duration 10s 192.168.0.53 example.com

# 8. dns-resolver-burn — estresse de alto desempenho no resolvedor da rede local
dns-resolver-burn -profile water-torture -qps 5000 -duration 15s 192.168.0.53 example.com

# 9. dns-query — consulta registros A, AAAA e MX diretamente em 1.1.1.1
dns-query @1.1.1.1 example.com A AAAA MX

# 10. dns-trace — traça o caminho da raiz até a resposta autoritativa
dns-trace www.example.com

# 11. dns-validate — valida DNSSEC da raiz até o nome consultado
dns-validate -strict www.example.com

# 12. dns-keys — inspeciona chaves DNSKEY, DS e CDS da zona
dns-keys example.com

# 13. dns-zonecheck — valida um registro ou um arquivo de zona (ex.: dns-zonecheck example.com ~/work/db.example.com)
dns-zonecheck -record "www.example.com 300 A 192.0.2.10"

# 14. dns-update — verifica se o servidor aceita atualizações RFC 2136 sem alterar a zona
dns-update 192.168.0.53 example.com

# 15. dns-capture — resume tráfego DNS de um arquivo montado em ~/work
dns-capture ~/work/trafego.pcap

# 16. dns-mdns — descobre serviços mDNS na rede local (requer --network host no Linux)
dns-mdns

# 17. dns-mock — inicia o servidor de laboratório (use "&" para testar localmente em 127.0.0.1:5533)
dns-mock -port 5533 -tls-port 8853 -doh-port 8443

# 18. dns-mcp — chama uma ferramenta do servidor MCP, sem cliente
dns-mcp -call dns_health -args '{"name":"example.com"}'
```

## Uso

```bash
dns-compliance [flags] <servidor> <nome> [nome...]
```

Exemplos:

```bash
# Resolvedor público
./bin/dns-compliance 1.1.1.1 example.com

# Vários nomes e apenas alguns tipos de registro
./bin/dns-compliance -types A,AAAA,MX,TXT -samples 10 8.8.8.8 example.com example.org

# DoH explícito (Google) e DoT na porta 853
./bin/dns-compliance -doh-url https://dns.google/dns-query dns.google example.com

# Servidor com certificado privado / laboratório
./bin/dns-compliance -insecure -tls-server-name dns.lab.test -doh-url https://dns.lab.test/dns-query 192.0.2.53 lab.test

# Saída JSON (para CI)
./bin/dns-compliance -json 1.1.1.1 example.com > report.json

# Servidor mock local, sem internet
make mock           # terminal 1
./bin/dns-compliance -insecure -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test   # terminal 2
```

### Formatos de saída

Todos os programas escrevem em texto, em JSON (`-json`) ou em JSON Lines (`-jsonl`), com cores
no terminal e sem elas em arquivos. `-color` e `-no-color` mudam isso nos três formatos. Os
detalhes, e a exceção do `dns-monitor`, estão em [docs/SAIDA.md](docs/SAIDA.md).

### Flags do `dns-compliance`

| Flag | Padrão | Descrição |
|---|---|---|
| `-port` | `53` | Porta UDP/TCP |
| `-tls-port` | `853` | Porta DoT |
| `-doh-url` | `https://<servidor>/dns-query` | Endpoint DoH |
| `-tls-server-name` | servidor | SNI/nome do certificado para DoT |
| `-doh-server-name` | host da URL | SNI para DoH |
| `-insecure` | `false` | Não valida certificados TLS (laboratório) |
| `-timeout` | `2s` | Timeout por consulta; por UDP há uma segunda tentativa |
| `-types` | todos | Lista separada por vírgula (A,AAAA,MX,DS,...) |
| `-open-resolver-name` | primeiro nome | Nome que o servidor não hospeda, para testar se ele resolve para qualquer um |
| `-samples` | `5` | Amostras de latência por transporte |
| `-profile` | — | Verificações e severidades inspiradas em outra suíte: `zonemaster` ou `icann-rst` ([docs/PERFIS.md](docs/PERFIS.md)) |
| `-format` | `text` | `text`, `json` ou `jsonl` |
| `-json` / `-jsonl` | — | Atalhos de `-format json` e `-format jsonl` |
| `-no-color` / `-color` | auto | Desliga/força cores ANSI, em texto e em JSON |
| `-strict` | `false` | Sai com código 1 também para avisos |
| `-version` | — | Versão |

Cada resultado do JSON traz um `id` estável (por exemplo `transport.udp`,
`edns.badvers` ou `types.aaaa`), que não muda quando o título muda. A lista está
em [docs/RFC-CHECKLIST.md](docs/RFC-CHECKLIST.md).

O campo `verdict` resume a execução: `compliant`, `compliant-core` (só itens
opcionais falharam), `inconclusive` (o servidor não responde pelo nome testado,
por exemplo com REFUSED, ou só indica outros servidores) ou `non-compliant`. Um
resultado inconclusivo sai com código `0`, ou `1` com `-strict`.

O relatório termina com uma nota de 0 a 100 e até três achados principais (`score` e
`top_findings` no JSON). O `dns-zonecheck` e o `dns-query -check` dão também uma
[nota a cada registro](docs/DNS-ZONECHECK.md#nota-dos-registros). A nota do relatório é a parte das verificações que passaram: um aviso vale metade,
um item obrigatório conta como cinco, e INFO e SKIP não contam. Com uma falha obrigatória, a
nota não passa de 49. Um resultado inconclusivo não tem nota.

O JSON segue o esquema [docs/report.schema.json](docs/report.schema.json), também usado por
`dns-delegation`, `dns-keys`, `dns-update`, `dns-validate` e `dns-zonecheck`. O campo
`schema_version` só muda quando um campo é removido ou muda de sentido; campos novos podem
aparecer sem aviso.

Códigos de saída: `0` = todos os testes obrigatórios passaram; `1` = alguma
verificação obrigatória falhou (ou aviso, com `-strict`); `2` = erro de uso.

## O que é testado

### Transportes
- **UDP** (RFC 1035 §4.2.1) e **TCP** (RFC 1035 §4.2.2, RFC 7766 §5) — obrigatórios.
- Reuso de conexão TCP (RFC 7766 §6.2.1).
- **DoT** na 853 (RFC 7858): handshake, ALPN `dot`, certificado, consulta.
- **DoH** (RFC 8484): POST e GET com `application/dns-message`.
- Cabeçalho: QR, opcode, eco de pergunta, RCODE, flags AA/TC/RD/RA/AD/CD.

### Protocolo e EDNS0
- Truncamento com buffer de 512 bytes: TC=1 e recuperação via TCP (RFC 1035, RFC 2181).
- ANY minimalista / recusa (RFC 8482).
- Eco de caixa 0x20 (informativo).
- EDNS0: presença do OPT, tamanho anunciado, versão, negociação BADVERS (RFC 6891),
  opção e flag desconhecidas ignoradas, consulta sem EDNS respondida sem OPT, NSID (RFC 5001),
  DNS Cookies (RFC 7873).
- Recursão (RD/RA) e comportamento com RD=0.

### Tipos de registro
Varredura configurável: A, AAAA, CNAME, MX, NS, SOA, TXT, SRV, CAA, NAPTR, TLSA,
DS, DNSKEY, SVCB, HTTPS. Para cada tipo: RCODE, número de respostas, NODATA,
formato da primeira resposta e latência.

### Respostas negativas e DNSSEC
- NXDOMAIN e NODATA, com SOA/NSEC na seção authority para cache negativo (RFC 2308).
- Cadeias CNAME.
- DNSKEY com DO=1, presença de RRSIG, bit AD (RFC 4034/4035). DNSSEC é informativo.

### Segurança
- AXFR deve ser recusado (RFC 5936) — falha opcional se a zona for exposta.
- Divulgação de `version.bind` (informativo).
- Resolvedor aberto e amplificação medida (RFC 5358): aviso se o servidor resolve nomes em um
  endereço público, porque quem executa pode ser um cliente legítimo; em rede privada, só
  informa. Para um autoritativo, use `-open-resolver-name` com um nome que ele não hospeda. O
  [`dns-amp-scan`](docs/DNS-AMP-SCAN.md) testa redes inteiras, também por mDNS.

### Latência
Amostras por transporte com mínimo, média, p50, p95 e máximo.

## Instalação via apt (desenvolvimento)

```bash
sudo apt update
sudo apt install -y golang-go make git ca-certificates bind9-dnsutils openssl
```

## Estrutura

```
cmd/dns-compliance/   testador de conformidade
cmd/dns-amp-scan/     detector de amplificação
cmd/dns-bench/        medidor de carga
cmd/dns-compare/      comparador de respostas
cmd/dns-delegation/   verificador de delegação
cmd/dns-monitor/      monitor de servidores
cmd/dns-propagation/  verificador de propagação
cmd/dns-query/        consulta com controle total
cmd/dns-resolver-burn/  gerador de estresse de alto desempenho para resolvedores
cmd/dns-trace/        caminho da raiz à resposta
cmd/dns-validate/     validador DNSSEC
cmd/dns-keys/         chaves, DS e âncoras
cmd/dns-zonecheck/    verificador de zonas
cmd/dns-update/       atualizações dinâmicas
cmd/dns-capture/      análise de capturas
cmd/dns-mdns/         DNS multicast
cmd/dns-mock/         servidor DNS de laboratório (UDP/TCP/DoT/DoH)
internal/dnsmsg/     codec DNS (wire format) sem dependências
internal/client/     trocas DNS por UDP, TCP, DoT e DoH
internal/checker/    verificações e registro com IDs
internal/report/     modelo de resultados, estatísticas e JSON
internal/iterate/    percurso das delegações a partir da raiz
internal/delegation/ verificações de delegação
internal/answer/     respostas em forma comparável
internal/compare/    diferenças e arquivos de referência
internal/propagation/  resposta atual e estado de cada resolvedor
internal/atlas/      sondas do RIPE Atlas
internal/replay/     reenvio das consultas de uma captura
internal/external/   ferramentas de outros projetos instaladas na máquina
internal/pool/       concorrência limitada
internal/profile/    perfis: escolha de verificações e severidade
internal/exposure/   recursão aberta, fator de amplificação e mDNS exposto
internal/bench/      carga a taxa fixa e medidas
internal/burn/       motor de estresse de alto desempenho e baixo consumo
internal/query/      consultas com todas as opções
internal/transfer/   AXFR e IXFR
internal/tsig/       assinatura TSIG
internal/update/     atualizações dinâmicas
internal/zonefile/   leitura de arquivos de zona
internal/zonecheck/  verificações de zona
internal/rrcheck/    regras do conteúdo de cada tipo de registro
internal/dnssec/     assinaturas, NSEC e NSEC3
internal/validate/   cadeia de confiança e DANE
internal/keys/       verificações de chaves
internal/trace/      percurso com a resposta de cada servidor
internal/capture/    pcap, pcapng, dnstap e estatísticas
internal/mdns/       DNS multicast
internal/cli/        flags e saída comuns
internal/sensor/     cadastro e validação de sensores
internal/monitor/    sondagem e mudança de estado
internal/notify/     stdout, JSON Lines, syslog e webhook
internal/ui/         renderização ANSI
internal/mockdns/    zona de teste + servidor mock
docker/               entrada e shell das imagens
scripts/homologation/  casos de homologação
scripts/fuzzcorpus/  grava pacotes do mock como entrada do fuzzing
docs/SAIDA.md          formatos de saída
docs/RFC-CHECKLIST.md  mapa verificação → RFC
docs/PERFIS.md         perfis zonemaster e icann-rst, e o que não cobrem
docs/FUZZING.md        entradas ao acaso nos leitores, local e toda noite no GitHub
docs/DECISIONS.md     decisões que valem para o projeto, com o motivo
docs/report.schema.json  esquema do JSON dos relatórios
```

## Limitações

- O `dns-compliance` é um smoke test de conformidade e interoperabilidade, não uma validação
  exaustiva de cada RFC. Não substitui ferramentas como `zonemaster` e `dnsviz`, nem com `-profile`;
  o `dns-delegation -external` pode chamá-las, se instaladas.
- O `dns-compliance` e o `dns-delegation` testam o que está publicado nos servidores. Para
  conferir o arquivo de zona, use o `dns-zonecheck`.
- DNS sobre QUIC (DoQ, RFC 9250) não é testado: a biblioteca padrão do Go (1.27) não oferece QUIC, só o
  aperto de mãos TLS dele.
- DoT/DoH são opcionais por natureza: indisponibilidade gera **WARN**, não falha
  obrigatória. AXFR aceito gera **FAIL** (opcional) por risco de segurança.
- Testes de truncamento dependem de respostas grandes; se o nome não produzir
  resposta > 512 bytes, o teste é marcado como informativo.

## Licença

Copyright 2026 Patrick Brandão. Apache License 2.0 — veja [LICENSE](LICENSE) e
[NOTICE](NOTICE).
