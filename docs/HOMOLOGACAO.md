# Homologação

Execução de 24/12/2026, versão 1.3.1: **75 casos aprovados, nenhum reprovado**, em duas
rodadas completas seguidas. Outros 7 não se aplicam ao ambiente. **Aprovada pelo
responsável do projeto em 24/12/2026.**

| Ambiente | Detalhes |
|---|---|
| Mac (terminal) | macOS 27.2.1, arm64, binários de `make build` |
| Linux (Docker) | Docker 29.10.2, linux/arm64, imagens de `make docker` |
| Linux (Docker), depois da aprovação | As imagens linux/amd64, sob emulação: 38 casos aprovados |

Na 1.4.0 os comandos ganharam o hífen (`dnsbench` passou a `dns-bench`, por exemplo), e os
nomes abaixo são os novos. Os mesmos casos foram repetidos com eles e aprovados.

## Como repetir

```bash
make homologation
```

Leva cerca de um minuto. Precisa de Docker, da imagem
`internetsystemsconsortium/bind9:9.20` e de internet. Para outras opções:

```bash
go run ./scripts/homologation -h
```

Os mesmos casos rodam nos binários do Mac e em cada imagem. Os servidores de teste ficam em
uma rede Docker própria, removida no fim.

## Com o que os resultados são comparados

Para não depender só do código do projeto:

- **BIND 9.20:** raiz, TLD, dois autoritativos e um resolvedor que valida DNSSEC, com zona
  assinada pelo `dnssec-signzone`, DoT, DoH e IPv6.
- **`dig` 9.20:** confere as respostas do `dns-mock`, os valores do `dns-compare` e os
  servidores listados pelo `dns-delegation`.
- **Receptores próprios:** syslog, webhook e um servidor que conta as consultas do
  `dns-bench` e descarta uma quantidade conhecida.

## Defeitos encontrados e corrigidos na 1.3.1

| Ferramenta | Defeito | Correção |
|---|---|---|
| `dns-compliance` | Um pacote UDP perdido reprovava o servidor, com saída 1 | A consulta é repetida uma vez, e o relatório informa a repetição |
| `dns-delegation` | Com rota IPv6 que não chega à internet, os servidores IPv6 da zona saíam como falha obrigatória | O IPv6 só é usado se um servidor raiz responder por ele |
| `dns-monitor` | `"server": "host:porta"` no arquivo era aceito, mas o alvo ficava sempre em falha | A porta é reconhecida, como na linha de comando |
| `dns-compare`, `dns-compliance` | Parâmetros de SVCB e HTTPS apareciam em hexadecimal | Formato da RFC 9460, igual ao do `dig` |
| `dns-mock` | O registro HTTPS do laboratório era malformado | ALPN corrigido |

Arquivos gravados com `dns-compare -save` na 1.3.0 que tenham SVCB ou HTTPS vão acusar
diferença na 1.3.1; grave-os de novo.

## O que não foi coberto

- **`dns-delegation` no Mac:** foi testado só com zonas da internet. O laboratório e o BIND
  usam endereços que o Mac não alcança, e esses casos rodaram no Docker.
- **IPv6 na internet:** a rede usada não tem. IPv6 foi testado em rede local, no Docker e
  em `::1` no Mac.
- **Linux amd64 em hardware real:** as imagens amd64 passaram nos mesmos 38 casos do
  Docker, mas sob emulação.
- **Linux fora do Docker Desktop** e uso contínuo por horas ou dias.
- **`dns-bench` em taxas altas:** o caso mais rápido usa 2.000 consultas por segundo.
- **Syslog por TCP:** só nos testes unitários.

## Resultados

| Ferramenta | Caso | Ambiente | Resultado | Evidência |
|---|---|---|---|---|
| `dns-bench` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-bench` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-compare` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-compare` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-compliance` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-compliance` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-delegation` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-delegation` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-mock` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-mock` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-monitor` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-monitor` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-propagation` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dns-propagation` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dns-compliance` | 1.1.1.1 com certificado válido | mac | PASS | compliant-core |
| `dns-compliance` | 1.1.1.1 com certificado válido | docker | PASS | compliant-core |
| `dns-compliance` | 8.8.8.8 com certificado válido | mac | PASS | compliant-core |
| `dns-compliance` | 8.8.8.8 com certificado válido | docker | PASS | compliant-core |
| `dns-delegation` | example.com conferida com o dig | mac | PASS | os mesmos 2 NS |
| `dns-delegation` | example.com conferida com o dig | docker | PASS | os mesmos 2 NS |
| `dns-delegation` | iana.org conferida com o dig | mac | PASS | os mesmos 4 NS |
| `dns-delegation` | iana.org conferida com o dig | docker | PASS | os mesmos 4 NS |
| `dns-delegation` | nic.br conferida com o dig | mac | PASS | os mesmos 5 NS |
| `dns-delegation` | nic.br conferida com o dig | docker | PASS | os mesmos 5 NS |
| `dns-delegation` | com.br conferida com o dig | mac | PASS | os mesmos 6 NS |
| `dns-delegation` | com.br conferida com o dig | docker | PASS | os mesmos 6 NS |
| `dns-compliance` | resolvedor BIND em todos os transportes | mac | PASS | 38 PASS, 1 WARN, 0 FAIL |
| `dns-compliance` | resolvedor BIND em todos os transportes | docker | PASS | 37 PASS, 2 WARN, 0 FAIL |
| `dns-compliance` | autoritativo e nome não servido | mac | PASS | zona servida: conforme; REFUSED: inconclusivo |
| `dns-compliance` | autoritativo e nome não servido | docker | PASS | zona servida: conforme; REFUSED: inconclusivo |
| `dns-compliance` | transferência de zona aberta e -strict | mac | PASS | AXFR aberto detectado |
| `dns-compliance` | transferência de zona aberta e -strict | docker | PASS | AXFR aberto detectado |
| `dns-compliance` | servidor sem TCP, sem UDP e desligado | mac | PASS | desligado: termina em 0 s |
| `dns-compliance` | servidor sem TCP, sem UDP e desligado | docker | PASS | desligado: termina em 15 s |
| `dns-compliance` | um pacote UDP perdido | mac | PASS | repetida e informada no relatório |
| `dns-compliance` | um pacote UDP perdido | docker | PASS | repetida e informada no relatório |
| `dns-mock` | respostas conferidas com o dig | mac | PASS | UDP, TCP, DoT e DoH |
| `dns-mock` | respostas conferidas com o dig | docker | PASS | UDP, TCP, DoT e DoH |
| `dns-mock` | encerramento e porta ocupada | mac | PASS |  |
| `dns-mock` | encerramento e porta ocupada | docker | PASS |  |
| `dns-mock` | aviso de -lab no macOS | mac | PASS |  |
| `dns-mock` | aviso de -lab no macOS | docker | N/A | no Linux o laboratório funciona |
| `dns-mock` | IPv6 (::1) com as outras ferramentas | mac | PASS | cinco ferramentas por ::1 |
| `dns-mock` | IPv6 (::1) com as outras ferramentas | docker | N/A | o IPv6 do Docker é testado no dns-delegation |
| `dns-monitor` | -once nos quatro transportes | mac | PASS | UDP, TCP, DoT e DoH; recursivo e autoritativo |
| `dns-monitor` | -once nos quatro transportes | docker | PASS | UDP, TCP, DoT e DoH; recursivo e autoritativo |
| `dns-monitor` | -once com falhas | mac | PASS | NXDOMAIN, SERVFAIL de DNSSEC, REFUSED, sem recursão, lento e desligado |
| `dns-monitor` | -once com falhas | docker | PASS | NXDOMAIN, SERVFAIL de DNSSEC, REFUSED, sem recursão, lento e desligado |
| `dns-monitor` | contínuo: queda, volta e todos os destinos | mac | PASS | 1 queda e 1 volta em stdout, JSONL, syslog e webhook |
| `dns-monitor` | contínuo: queda, volta e todos os destinos | docker | PASS | 1 queda e 1 volta em stdout, JSONL, syslog e webhook |
| `dns-monitor` | syslog local | mac | PASS | encontrado no log unificado |
| `dns-monitor` | syslog local | docker | N/A | não há soquete de syslog no contêiner |
| `dns-delegation` | zona correta e zona divergente no BIND, por IPv4 e IPv6 | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dns-delegation` | zona correta e zona divergente no BIND, por IPv4 e IPv6 | docker | PASS | DS e assinaturas do dnssec-signzone aceitos; 4 endereços, 2 deles IPv6 |
| `dns-delegation` | 14 zonas do laboratório | mac | N/A | o macOS só tem 127.0.0.1; o laboratório roda no Docker |
| `dns-delegation` | 14 zonas do laboratório | docker | PASS | 14 zonas com o achado esperado |
| `dns-delegation` | zona real com DNSSEC quebrado e zona inexistente | mac | PASS | DS de dnssec-failed.org reprovado |
| `dns-delegation` | zona real com DNSSEC quebrado e zona inexistente | docker | PASS | DS de dnssec-failed.org reprovado |
| `dns-compare` | valores iguais aos do dig em 14 tipos | mac | PASS | 16 respostas idênticas às do dig, uma delas truncada em UDP |
| `dns-compare` | valores iguais aos do dig em 14 tipos | docker | PASS | 16 respostas idênticas às do dig, uma delas truncada em UDP |
| `dns-compare` | diferenças entre servidores | mac | PASS | UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada |
| `dns-compare` | diferenças entre servidores | docker | PASS | UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada |
| `dns-compare` | antes e depois de uma mudança real | mac | PASS | mudança feita com nsupdate detectada |
| `dns-compare` | antes e depois de uma mudança real | docker | PASS | mudança feita com nsupdate detectada |
| `dns-propagation` | estado de cada resolvedor | mac | PASS | current, outdated, failing e unavailable |
| `dns-propagation` | estado de cada resolvedor | docker | PASS | current, outdated, failing e unavailable |
| `dns-propagation` | -wait até a mudança chegar | mac | PASS | completou 5 s depois de iniciar; a mudança foi aos 3 s |
| `dns-propagation` | -wait até a mudança chegar | docker | PASS | completou 5 s depois de iniciar; a mudança foi aos 3 s |
| `dns-propagation` | resposta atual a partir da raiz | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dns-propagation` | resposta atual a partir da raiz | docker | PASS | A, CNAME e NXDOMAIN; zona divergente não completa |
| `dns-propagation` | resolvedores públicos | mac | PASS | 17 de 17 com a resposta atual, 0 sem resposta |
| `dns-propagation` | resolvedores públicos | docker | PASS | 17 de 17 com a resposta atual, 0 sem resposta |
| `dns-bench` | consultas contadas no servidor | mac | PASS | 6000 enviadas, 6000 contadas no servidor, 2000/s |
| `dns-bench` | consultas contadas no servidor | docker | PASS | 6000 enviadas, 6000 contadas no servidor, 2000/s |
| `dns-bench` | perda conhecida de 10% | mac | PASS | mediu 10.00% |
| `dns-bench` | perda conhecida de 10% | docker | PASS | mediu 10.00% |
| `dns-bench` | BIND nos quatro transportes | mac | PASS | 127.0.0.1 p50 0.9 ms; tcp p50 0.5 ms; dot p50 0.5 ms; https p50 0.6 ms |
| `dns-bench` | BIND nos quatro transportes | docker | PASS | r p50 0.3 ms; tcp p50 0.2 ms; dot p50 0.3 ms; https p50 0.5 ms |
| `dns-bench` | limites, -yes e Ctrl-C | mac | PASS | recusou 3 endereços externos sem -yes |
| `dns-bench` | limites, -yes e Ctrl-C | docker | PASS | recusou 3 endereços externos sem -yes |
| `bundle` | todos os programas na imagem | mac | N/A | só se aplica às imagens |
| `bundle` | todos os programas na imagem | docker | PASS | 7 programas; nenhuma imagem usa root |
