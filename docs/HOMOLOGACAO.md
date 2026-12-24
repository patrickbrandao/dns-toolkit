# Homologação

Execução de 24/12/2026, versão 1.3.1: **75 casos aprovados, nenhum reprovado**, em duas
rodadas completas seguidas. Outros 7 não se aplicam ao ambiente. **Aprovada pelo
responsável do projeto em 24/12/2026.**

| Ambiente | Detalhes |
|---|---|
| Mac (terminal) | macOS 27.2.1, arm64, binários de `make build` |
| Linux (Docker) | Docker 29.10.2, linux/arm64, imagens de `make docker` |
| Linux (Docker), depois da aprovação | As imagens linux/amd64, sob emulação: 38 casos aprovados |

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
- **`dig` 9.20:** confere as respostas do `dnsmock`, os valores do `dnscompare` e os
  servidores listados pelo `dnsdelegation`.
- **Receptores próprios:** syslog, webhook e um servidor que conta as consultas do
  `dnsbench` e descarta uma quantidade conhecida.

## Defeitos encontrados e corrigidos na 1.3.1

| Ferramenta | Defeito | Correção |
|---|---|---|
| `dnscompliance` | Um pacote UDP perdido reprovava o servidor, com saída 1 | A consulta é repetida uma vez, e o relatório informa a repetição |
| `dnsdelegation` | Com rota IPv6 que não chega à internet, os servidores IPv6 da zona saíam como falha obrigatória | O IPv6 só é usado se um servidor raiz responder por ele |
| `dnsmonitor` | `"server": "host:porta"` no arquivo era aceito, mas o alvo ficava sempre em falha | A porta é reconhecida, como na linha de comando |
| `dnscompare`, `dnscompliance` | Parâmetros de SVCB e HTTPS apareciam em hexadecimal | Formato da RFC 9460, igual ao do `dig` |
| `dnsmock` | O registro HTTPS do laboratório era malformado | ALPN corrigido |

Arquivos gravados com `dnscompare -save` na 1.3.0 que tenham SVCB ou HTTPS vão acusar
diferença na 1.3.1; grave-os de novo.

## O que não foi coberto

- **`dnsdelegation` no Mac:** foi testado só com zonas da internet. O laboratório e o BIND
  usam endereços que o Mac não alcança, e esses casos rodaram no Docker.
- **IPv6 na internet:** a rede usada não tem. IPv6 foi testado em rede local, no Docker e
  em `::1` no Mac.
- **Linux amd64 em hardware real:** as imagens amd64 passaram nos mesmos 38 casos do
  Docker, mas sob emulação.
- **Linux fora do Docker Desktop** e uso contínuo por horas ou dias.
- **`dnsbench` em taxas altas:** o caso mais rápido usa 2.000 consultas por segundo.
- **Syslog por TCP:** só nos testes unitários.

## Resultados

| Ferramenta | Caso | Ambiente | Resultado | Evidência |
|---|---|---|---|---|
| `dnsbench` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnsbench` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnscompare` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnscompare` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnscompliance` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnscompliance` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnsdelegation` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnsdelegation` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnsmock` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnsmock` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnsmonitor` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnsmonitor` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnspropagation` | versão, ajuda e erros de uso | mac | PASS | versão 1.3.1 |
| `dnspropagation` | versão, ajuda e erros de uso | docker | PASS | versão 1.3.1 |
| `dnscompliance` | 1.1.1.1 com certificado válido | mac | PASS | compliant-core |
| `dnscompliance` | 1.1.1.1 com certificado válido | docker | PASS | compliant-core |
| `dnscompliance` | 8.8.8.8 com certificado válido | mac | PASS | compliant-core |
| `dnscompliance` | 8.8.8.8 com certificado válido | docker | PASS | compliant-core |
| `dnsdelegation` | example.com conferida com o dig | mac | PASS | os mesmos 2 NS |
| `dnsdelegation` | example.com conferida com o dig | docker | PASS | os mesmos 2 NS |
| `dnsdelegation` | iana.org conferida com o dig | mac | PASS | os mesmos 4 NS |
| `dnsdelegation` | iana.org conferida com o dig | docker | PASS | os mesmos 4 NS |
| `dnsdelegation` | nic.br conferida com o dig | mac | PASS | os mesmos 5 NS |
| `dnsdelegation` | nic.br conferida com o dig | docker | PASS | os mesmos 5 NS |
| `dnsdelegation` | com.br conferida com o dig | mac | PASS | os mesmos 6 NS |
| `dnsdelegation` | com.br conferida com o dig | docker | PASS | os mesmos 6 NS |
| `dnscompliance` | resolvedor BIND em todos os transportes | mac | PASS | 38 PASS, 1 WARN, 0 FAIL |
| `dnscompliance` | resolvedor BIND em todos os transportes | docker | PASS | 37 PASS, 2 WARN, 0 FAIL |
| `dnscompliance` | autoritativo e nome não servido | mac | PASS | zona servida: conforme; REFUSED: inconclusivo |
| `dnscompliance` | autoritativo e nome não servido | docker | PASS | zona servida: conforme; REFUSED: inconclusivo |
| `dnscompliance` | transferência de zona aberta e -strict | mac | PASS | AXFR aberto detectado |
| `dnscompliance` | transferência de zona aberta e -strict | docker | PASS | AXFR aberto detectado |
| `dnscompliance` | servidor sem TCP, sem UDP e desligado | mac | PASS | desligado: termina em 0 s |
| `dnscompliance` | servidor sem TCP, sem UDP e desligado | docker | PASS | desligado: termina em 15 s |
| `dnscompliance` | um pacote UDP perdido | mac | PASS | repetida e informada no relatório |
| `dnscompliance` | um pacote UDP perdido | docker | PASS | repetida e informada no relatório |
| `dnsmock` | respostas conferidas com o dig | mac | PASS | UDP, TCP, DoT e DoH |
| `dnsmock` | respostas conferidas com o dig | docker | PASS | UDP, TCP, DoT e DoH |
| `dnsmock` | encerramento e porta ocupada | mac | PASS |  |
| `dnsmock` | encerramento e porta ocupada | docker | PASS |  |
| `dnsmock` | aviso de -lab no macOS | mac | PASS |  |
| `dnsmock` | aviso de -lab no macOS | docker | N/A | no Linux o laboratório funciona |
| `dnsmock` | IPv6 (::1) com as outras ferramentas | mac | PASS | cinco ferramentas por ::1 |
| `dnsmock` | IPv6 (::1) com as outras ferramentas | docker | N/A | o IPv6 do Docker é testado no dnsdelegation |
| `dnsmonitor` | -once nos quatro transportes | mac | PASS | UDP, TCP, DoT e DoH; recursivo e autoritativo |
| `dnsmonitor` | -once nos quatro transportes | docker | PASS | UDP, TCP, DoT e DoH; recursivo e autoritativo |
| `dnsmonitor` | -once com falhas | mac | PASS | NXDOMAIN, SERVFAIL de DNSSEC, REFUSED, sem recursão, lento e desligado |
| `dnsmonitor` | -once com falhas | docker | PASS | NXDOMAIN, SERVFAIL de DNSSEC, REFUSED, sem recursão, lento e desligado |
| `dnsmonitor` | contínuo: queda, volta e todos os destinos | mac | PASS | 1 queda e 1 volta em stdout, JSONL, syslog e webhook |
| `dnsmonitor` | contínuo: queda, volta e todos os destinos | docker | PASS | 1 queda e 1 volta em stdout, JSONL, syslog e webhook |
| `dnsmonitor` | syslog local | mac | PASS | encontrado no log unificado |
| `dnsmonitor` | syslog local | docker | N/A | não há soquete de syslog no contêiner |
| `dnsdelegation` | zona correta e zona divergente no BIND, por IPv4 e IPv6 | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dnsdelegation` | zona correta e zona divergente no BIND, por IPv4 e IPv6 | docker | PASS | DS e assinaturas do dnssec-signzone aceitos; 4 endereços, 2 deles IPv6 |
| `dnsdelegation` | 14 zonas do laboratório | mac | N/A | o macOS só tem 127.0.0.1; o laboratório roda no Docker |
| `dnsdelegation` | 14 zonas do laboratório | docker | PASS | 14 zonas com o achado esperado |
| `dnsdelegation` | zona real com DNSSEC quebrado e zona inexistente | mac | PASS | DS de dnssec-failed.org reprovado |
| `dnsdelegation` | zona real com DNSSEC quebrado e zona inexistente | docker | PASS | DS de dnssec-failed.org reprovado |
| `dnscompare` | valores iguais aos do dig em 14 tipos | mac | PASS | 16 respostas idênticas às do dig, uma delas truncada em UDP |
| `dnscompare` | valores iguais aos do dig em 14 tipos | docker | PASS | 16 respostas idênticas às do dig, uma delas truncada em UDP |
| `dnscompare` | diferenças entre servidores | mac | PASS | UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada |
| `dnscompare` | diferenças entre servidores | docker | PASS | UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada |
| `dnscompare` | antes e depois de uma mudança real | mac | PASS | mudança feita com nsupdate detectada |
| `dnscompare` | antes e depois de uma mudança real | docker | PASS | mudança feita com nsupdate detectada |
| `dnspropagation` | estado de cada resolvedor | mac | PASS | current, outdated, failing e unavailable |
| `dnspropagation` | estado de cada resolvedor | docker | PASS | current, outdated, failing e unavailable |
| `dnspropagation` | -wait até a mudança chegar | mac | PASS | completou 5 s depois de iniciar; a mudança foi aos 3 s |
| `dnspropagation` | -wait até a mudança chegar | docker | PASS | completou 5 s depois de iniciar; a mudança foi aos 3 s |
| `dnspropagation` | resposta atual a partir da raiz | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dnspropagation` | resposta atual a partir da raiz | docker | PASS | A, CNAME e NXDOMAIN; zona divergente não completa |
| `dnspropagation` | resolvedores públicos | mac | PASS | 17 de 17 com a resposta atual, 0 sem resposta |
| `dnspropagation` | resolvedores públicos | docker | PASS | 17 de 17 com a resposta atual, 0 sem resposta |
| `dnsbench` | consultas contadas no servidor | mac | PASS | 6000 enviadas, 6000 contadas no servidor, 2000/s |
| `dnsbench` | consultas contadas no servidor | docker | PASS | 6000 enviadas, 6000 contadas no servidor, 2000/s |
| `dnsbench` | perda conhecida de 10% | mac | PASS | mediu 10.00% |
| `dnsbench` | perda conhecida de 10% | docker | PASS | mediu 10.00% |
| `dnsbench` | BIND nos quatro transportes | mac | PASS | 127.0.0.1 p50 0.9 ms; tcp p50 0.5 ms; dot p50 0.5 ms; https p50 0.6 ms |
| `dnsbench` | BIND nos quatro transportes | docker | PASS | r p50 0.3 ms; tcp p50 0.2 ms; dot p50 0.3 ms; https p50 0.5 ms |
| `dnsbench` | limites, -yes e Ctrl-C | mac | PASS | recusou 3 endereços externos sem -yes |
| `dnsbench` | limites, -yes e Ctrl-C | docker | PASS | recusou 3 endereços externos sem -yes |
| `bundle` | todos os programas na imagem | mac | N/A | só se aplica às imagens |
| `bundle` | todos os programas na imagem | docker | PASS | 7 programas; nenhuma imagem usa root |
