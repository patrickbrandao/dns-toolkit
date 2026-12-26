# Homologação

Versão 1.23.2, 26/12/2026: só documentação e exemplos mudaram, e a homologação não foi repetida. Os comandos do
README foram extraídos dele e executados contra domínios e resolvedores reais; os de carga, contra o laboratório.
Os dois exemplos do `dns-mcp` com Traefik 3 subiram com certificado emitido por uma autoridade ACME de teste
(Pebble, sem conferir o domínio) no lugar do Let's Encrypt: `401` sem chave, `200` com ela, `X-Forwarded-For` falso
ignorado. O Claude Code 2.1.352 e o opencode 2.5.1 se ligaram com os blocos do README e acharam o defeito de
`dnssec-failed.org`.

Execução de 26/12/2026, versão 1.23.1, com o BIND 9.20.32: só os casos do `dns-mcp`, o único programa que mudou.
**19 aprovados, nenhum reprovado**; 3 não se aplicam ao ambiente. Uma correção é de um pedido recusado quando o
cliente repetia o número do anterior no instante em que a resposta chegava. A outra é do caso que falhou às vezes
na 1.23.0: quando os servidores de `dnssec-failed.org` demoravam, o `dns_resolver_check` deixava de conferir a
chave da raiz, que não depende deles.

Execução de 26/12/2026, versão 1.23.0, com o BIND 9.20.32: **238 casos aprovados, nenhum reprovado**. Outros
24 não se aplicam ao ambiente. Os casos novos conferem, com registros servidos pelo BIND, o valor esperado no
`dns_probe` do `dns-mcp`, a mais e a menos, e ensaiam a troca da chave da raiz só com as ferramentas dele. Depois
dela foi corrigido o texto que o `dns-mcp` dá sobre essa troca, e os casos dele foram repetidos. Na primeira
repetição, o que pergunta a resolvedores públicos sobre a chave da raiz falhou no Mac e no Docker. Repetidos de
novo, passaram todos; a causa foi corrigida na 1.23.1. A tabela no fim deste
documento ainda é a da 1.15.2.

Execução de 26/12/2026, versão 1.22.0, com o BIND 9.20.32: **235 casos aprovados, nenhum reprovado**. Outros
23 não se aplicam ao ambiente. Os casos novos conferem as notas de cinco registros servidos pelo BIND, com o
`dns-query -check`, e se o `dns-mcp` aponta os defeituosos com a correção. O caso das 23 zonas passou a
conferir também a menor nota de cada uma. A tabela no fim deste documento ainda é a da 1.15.2.

Execução de 26/12/2026, versão 1.21.0, com o BIND 9.20.32: **231 casos aprovados, nenhum reprovado**. Outros
23 não se aplicam ao ambiente. Os casos novos comparam com o BIND o conteúdo dos registros: 23 zonas com o
achado esperado, das quais os dois recusam as mesmas nove, e 20 registros de tipos variados iguais, byte a
byte, aos do `named-rrchecker`. Depois dela o fuzzing achou uma falha com nomes que não existem na rede; foi
corrigida, e os casos do `dns-zonecheck` passaram de novo. A tabela no fim deste documento ainda é a da
1.15.2.

Execução de 26/12/2026, versão 1.20.0, com o BIND 9.20.32: **227 casos aprovados, nenhum reprovado**. Outros
23 não se aplicam ao ambiente. O caso novo pergunta ao `dns_caa`, com registros servidos pelo BIND, se seis
pedidos de certificado seriam aceitos, por conta, método e curinga. A tabela no fim deste documento ainda é a
da 1.15.2.

Execução de 26/12/2026, versão 1.19.0, com o BIND 9.20.32: **221 casos aprovados e quatro reprovados, no Mac
e no Docker, que passaram ao serem repetidos**. Outros 23 não se aplicam ao ambiente. Dois eram do caso novo
que pergunta a resolvedores públicos sobre a chave da raiz, que lia mal o JSON; foi corrigido o caso, não o
programa. Os outros dois são a delegação de `iana.org`, com timeouts: repetida, falhou mais uma vez nos dois
ambientes e depois passou nos dois, um de cada vez. Na mesma hora, o `dig` sozinho perdia 10% das consultas a
dois dos servidores dela, e nenhuma às da raiz e do `.com`. Os outros casos novos conferem com o BIND as zonas
que dependem uma da outra, com o `delv` a chave da raiz revogada, e o `expect_exact` do `dns-monitor`. A tabela
no fim deste documento ainda é a da 1.15.2.

Execução de 26/12/2026, versão 1.18.0, com o BIND 9.20.32: **219 casos aprovados e um reprovado, no Mac e
no Docker, que passou depois da correção**. Outros 21 não se aplicam ao ambiente. O caso é novo: o
`dns-mcp` achava o erro de uma zona, mas sem dizer como corrigi-lo. Faltava o conselho também de outras
verificações, e agora um teste exige um para cada uma que pode falhar. Depois da correção, só os 12 casos
do `dns-mcp` foram repetidos. Eles conferem os três transportes, a chave, as respostas com o `dig`, a causa
apontada em seis zonas defeituosas do laboratório e o que sobrevive a um reinício, com SQLite e Valkey.
A tabela no fim deste documento ainda é a da 1.15.2.

Execução de 25/12/2026, código da versão 1.17.0 (ainda com o número 1.16.0), com o BIND 9.20.32: **211
casos aprovados, nenhum reprovado**. Outros 19 não se aplicam ao ambiente. Os casos novos conferem o
`-max-time` do `dns-trace`, `dns-keys`, `dns-zonecheck -live` e `dns-propagation`, o Ctrl-C deste último, o
`dns-validate -dane` sem certificado para comparar e o `dns-delegation` com TCP que só devolve erro. A
tabela no fim deste documento ainda é a da 1.15.2.

Execução de 25/12/2026, código da versão 1.16.0 (ainda com o número 1.15.7), com o BIND 9.20.32: **200
casos aprovados, nenhum reprovado**. Outros 18 não se aplicam ao ambiente. Os casos novos conferem as
correções desta versão, entre elas a falha simulada `refuse-tcp`. A tabela no fim deste documento ainda
é a da 1.15.2.

Execução de 25/12/2026, versão 1.15.6, com o BIND 9.20.32: **193 casos aprovados, nenhum reprovado**.
Outros 17 não se aplicam ao ambiente. Os casos são os mesmos, com a falha simulada `clear-do` a mais.
A tabela no fim deste documento ainda é a da 1.15.2.

Execução de 25/12/2026, versão 1.15.5, com o BIND 9.20.32: **193 casos aprovados, nenhum reprovado**.
Outros 17 não se aplicam ao ambiente. Os casos são os mesmos, com a falha simulada `reject-edns` a mais.

Execução de 25/12/2026, versão 1.15.2, com o BIND 9.20.32: **193 casos aprovados, nenhum reprovado**.
Outros 17 não se aplicam ao ambiente. Criar uma medição no RIPE Atlas continua sem teste no serviço
real. **Aprovada pelo responsável do projeto em 25/12/2026.** A 1.15.3 só registra a aprovação desta
e das versões desde a 1.9.2; os programas são os mesmos.

Execução de 25/12/2026, versão 1.15.1, com o BIND 9.20.32: **193 casos aprovados, nenhum reprovado**.
Outros 17 não se aplicam ao ambiente. O caso da âncora e das chaves da raiz repete a consulta, até
três vezes, só quando falta resposta: chaves diferentes reprovam na primeira. Os casos que conferem
delegações e DNSSEC de zonas reais da internet têm agora 4 minutos, em vez de 90 s. **Aprovada pelo
responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.15.0, com o BIND 9.20.32: **193 casos aprovados, nenhum reprovado**.
Outros 17 não se aplicam ao ambiente. O caso novo lê, com `dns-propagation -atlas-id`, uma medição já
pública do RIPE Atlas, e confere que sem `-yes` nada é enviado. **Criar uma medição não foi
exercitado no serviço real**, porque precisa de uma chave e gasta créditos: só com um servidor local,
nos testes do código. **Aprovada pelo responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.14.0, com o BIND 9.20.32: **191 casos aprovados, nenhum reprovado**.
Outros 17 não se aplicam ao ambiente. Os casos novos rodam o DNSViz, o Zonemaster e o dnsperf de
verdade, em contêineres, chamados pelo `dns-delegation` e pelo `dns-bench` com `-external`. Uma
execução anterior reprovou cinco casos que dependem de servidores da internet, por passarem do limite
de 90 s; todos passaram ao ser repetidos, e também nesta. **Aprovada pelo responsável do projeto em
25/12/2026.**

Execução de 25/12/2026, versão 1.13.1, com o BIND 9.20.32: **188 casos aprovados, nenhum reprovado**.
Outros 14 não se aplicam ao ambiente. As respostas forjadas que esta versão passou a recusar são
conferidas nos testes do código, e não na homologação, porque exigem um servidor que minta.
**Aprovada pelo responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.13.0, com o BIND 9.20.32: **188 casos aprovados, nenhum reprovado**.
Outros 14 não se aplicam ao ambiente. O caso novo reenvia ao BIND, em 127.0.0.1, as consultas
gravadas pelo dnstap dele, com `dns-compare -replay`: no mesmo servidor as respostas são iguais, e em
outro só aparece o que a zona tem de diferente. **Aprovada pelo responsável do projeto em
25/12/2026.**

Execução de 25/12/2026, versão 1.12.0, com o BIND 9.20.32: **181 casos aprovados e cinco reprovados,
que passaram ao ser repetidos**. Outros 14 não se aplicam ao ambiente. Os cinco dependem de
servidores da internet (`dns-delegation` com `example.com`, `dns-validate` em zonas reais e
`dns-keys` com a raiz): quatro servidores do `.com` deixavam de responder a cerca de metade das
consultas UDP desta rede, o que também se mediu com um programa à parte. Os casos novos conferem os
perfis `zonemaster` e `icann-rst`. **Aprovada pelo responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.11.1, com o BIND 9.20.32: **182 casos aprovados e um reprovado, que
passou ao ser repetido**. Outros 13 não se aplicam ao ambiente. O caso é o `dns-delegation` com
`example.com` no Mac, que passou do limite de 90 s: a rede local perdia consultas UDP a alguns
servidores do `.com`, o que também se viu com um programa à parte (o `e.gtld-servers.net` não
respondeu a nenhuma de 5 consultas). Repetido, levou 36 s. **Aprovada pelo responsável do projeto em
25/12/2026.**

Execução de 25/12/2026, versão 1.11.0, com o BIND 9.20.32: **183 casos aprovados, nenhum reprovado**.
Outros 13 não se aplicam ao ambiente. O caso novo compara `dns-validate` e `delv` na zona
`badnsec.test`, cujas respostas negativas trazem uma prova bem assinada sobre outro nome. Ele mostrou
que o `dns-validate` também recusava a resposta positiva dessa zona, que o `delv` aceita; isso foi
corrigido nesta versão. **Aprovada pelo responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.10.0, com o BIND 9.20.32: **182 casos aprovados, nenhum reprovado**.
Outros 12 não se aplicam ao ambiente. Todo resultado de relatório passou a ser conferido: deve dizer
se a RFC exige (MUST), recomenda (SHOULD) ou permite (MAY). **Aprovada pelo responsável do projeto em
25/12/2026.**

Execução de 25/12/2026, versão 1.9.4, com o BIND 9.20.32: **181 casos aprovados e um reprovado, que
passou ao ser repetido**. Outros 12 não se aplicam ao ambiente. O caso é o que consulta os 13
servidores raiz da internet: o `a.root-servers.net` deixou de responder a algumas consultas, também
às do `dig`. O caso do `dns-update` passou a conferir uma `update-policy` por nome. **Aprovada pelo
responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.9.3, com o BIND 9.20.32: **182 casos aprovados, nenhum reprovado**.
Outros 12 não se aplicam ao ambiente. **Aprovada pelo responsável do projeto em 25/12/2026.**

Execução de 25/12/2026, versão 1.9.2, com o BIND 9.20.32: **182 casos aprovados, nenhum reprovado**.
Outros 12 não se aplicam ao ambiente. **Aprovada pelo responsável do projeto em 25/12/2026.**

Execução de 24/12/2026, versão 1.8.0: **174 casos aprovados, nenhum reprovado**. Outros 12
não se aplicam ao ambiente. **Aprovada pelo responsável do projeto em 24/12/2026.** A 1.8.1
só registra a aprovação; os programas são os mesmos.

O caso novo do `dns-amp-scan` no Mac falhou nas primeiras execuções: a resposta UDP de 1,8 kB do
`dns-mock` do Mac não chegava ao `dig` do contêiner. O `dns-amp-scan` recebia a mesma
resposta. A causa na rede do Docker não foi isolada; no Mac, o `dig` agora confere esse
caso com uma resposta pequena, e no Docker com a grande.

| Ambiente | Detalhes |
|---|---|
| Mac (terminal) | macOS 27.2.1, arm64, binários de `make build` |
| Linux (Docker) | Docker 29.10.2, linux/arm64, imagens de `make docker` |
| Linux (Docker), só na 1.3.1 | As imagens linux/amd64, sob emulação: 38 casos aprovados |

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
- **`dig` 9.20:** confere as respostas do `dns-mock`, os valores do `dns-compare`, os
  servidores listados pelo `dns-delegation` e os tamanhos medidos pelo `dns-amp-scan`.
- **Outras ferramentas do BIND 9.20:** `delv`, `nsupdate`, `named-checkzone`,
  `named-compilezone`, `dnssec-verify`, `dnssec-dsfromkey`, `nsec3hash`, `arpaname` e
  `dnstap-read` rodam sobre os mesmos dados que os nossos comandos.
- **Receptores próprios:** syslog, webhook e um servidor que conta as consultas do
  `dns-bench` e descarta uma quantidade conhecida.

Fora do `make homologation`, estas foram comparadas uma vez, à mão, em 24/12/2026, com os
pacotes do Alpine: `dnstop`, `dnstracer`, `dnsperf`, `kdig`, `knsec3hash`, `kzonecheck`,
`mdnsd` e Avahi. Os resultados coincidiram. O que cada comando substitui está em
[EQUIVALENCIAS.md](EQUIVALENCIAS.md).

## Defeito do próprio roteiro, corrigido na 1.9.2

O caso que compara o DS do `dns-keys` com o do `dnssec-dsfromkey` falhou com o BIND 9.20.32, que
passou a avisar que o SHA-1 é obsoleto. O roteiro juntava o aviso ao DS esperado. Os valores
eram iguais; agora só a linha do DS é lida.

## Defeito do próprio roteiro, corrigido na 1.6.0

O caso que compara o `dns-validate` com o `delv` em zonas reais falhava de vez em quando. Para
um nome que não existe, o `delv` escreve "resolution failed" e também "fully validated", e o
roteiro escolhia um dos dois ao acaso. O `dns-validate` estava certo. Agora vale o
"fully validated".

## Defeitos encontrados e corrigidos na 1.5.0, antes da publicação

| Ferramenta | Defeito | Correção |
|---|---|---|
| `dns-zonecheck` | TTL da assinatura diferente do TTL dos dados era só aviso; o `dnssec-verify` recusa a zona | Passou a falha (RFC 4034 §3) |
| `dns-compare -subnets` | Escopo `/0`, em que o servidor diz que a resposta vale para todos, não era destacado | O programa informa |

Arquivos gravados com `dns-compare -save` antes da 1.5.0 podem acusar diferença em tipos que
apareciam em hexadecimal e agora são interpretados; grave-os de novo.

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
- **`dns-mdns` em uma rede local real:** o multicast foi testado entre contêineres. No Mac, o
  terminal usado não tinha a permissão de rede local.
- **`dns-amp-scan` em redes públicas e com mDNS:** foi testado contra BIND e `dns-mock` em redes
  locais. A sonda de mDNS só tem testes unitários.
- **`dns-capture` com tráfego de produção**, de alto volume.
- **`resperf`, `mdig`, `dnssec-coverage`, `dnssec-cds` e as do `dnssec-tools`:** os nossos
  equivalentes têm testes próprios, mas não foram executados lado a lado com elas.
- **IPv6 na internet:** a rede usada não tem. IPv6 foi testado em rede local, no Docker e
  em `::1` no Mac.
- **Linux amd64 em hardware real:** as imagens amd64 da 1.3.1 passaram nos 38 casos do
  Docker, mas sob emulação. As da 1.5.0 em diante só foram executadas com `-version`.
- **Linux fora do Docker Desktop** e uso contínuo por horas ou dias.
- **`dns-bench` em taxas altas:** o caso mais rápido usa 2.000 consultas por segundo; a rampa foi até
  3.000.
- **Syslog por TCP:** só nos testes unitários.
- **Formatos e cores de `dns-capture` e `dns-mdns`:** só nos testes unitários, nos binários.

## Resultados

| Ferramenta | Caso | Ambiente | Resultado | Evidência |
|---|---|---|---|---|
| `dns-amp-scan` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-amp-scan` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-amp-scan` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-amp-scan` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-bench` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-bench` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-bench` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-bench` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-capture` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-capture` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-compare` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-compare` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-compare` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-compare` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-compliance` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-compliance` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-compliance` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-compliance` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-delegation` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-delegation` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-delegation` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-delegation` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-keys` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-keys` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-keys` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-keys` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-mdns` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-mdns` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-mock` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-mock` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-mock` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-mock` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-monitor` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-monitor` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-monitor` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-monitor` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-propagation` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-propagation` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-propagation` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-propagation` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-query` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-query` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-query` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-query` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-resolver-burn` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-resolver-burn` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-resolver-burn` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-resolver-burn` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-trace` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-trace` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-trace` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-trace` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-update` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-update` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-update` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-update` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-validate` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-validate` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-validate` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-validate` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-zonecheck` | versão, ajuda e erros de uso | mac | PASS | versão 1.15.2 |
| `dns-zonecheck` | versão, ajuda e erros de uso | docker | PASS | versão 1.15.2 |
| `dns-zonecheck` | texto, JSON e JSON Lines, com e sem cor | mac | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-zonecheck` | texto, JSON e JSON Lines, com e sem cor | docker | PASS | texto, JSON e JSON Lines, com e sem cor |
| `dns-compliance` | 1.1.1.1 com certificado válido | mac | PASS | compliant |
| `dns-compliance` | 1.1.1.1 com certificado válido | docker | PASS | compliant |
| `dns-compliance` | 8.8.8.8 com certificado válido | mac | PASS | compliant |
| `dns-compliance` | 8.8.8.8 com certificado válido | docker | PASS | compliant |
| `dns-delegation` | example.com conferida com o dig | mac | PASS | os mesmos 2 NS |
| `dns-delegation` | example.com conferida com o dig | docker | PASS | os mesmos 2 NS |
| `dns-delegation` | iana.org conferida com o dig | mac | PASS | os mesmos 4 NS |
| `dns-delegation` | iana.org conferida com o dig | docker | PASS | os mesmos 4 NS |
| `dns-delegation` | nic.br conferida com o dig | mac | PASS | os mesmos 5 NS |
| `dns-delegation` | nic.br conferida com o dig | docker | PASS | os mesmos 5 NS |
| `dns-delegation` | com.br conferida com o dig | mac | PASS | os mesmos 6 NS |
| `dns-delegation` | com.br conferida com o dig | docker | PASS | os mesmos 6 NS |
| `dns-query` | registros iguais aos do dig em 14 tipos e 4 transportes | mac | PASS | 16 perguntas com as três seções idênticas |
| `dns-query` | registros iguais aos do dig em 14 tipos e 4 transportes | docker | PASS | 16 perguntas com as três seções idênticas |
| `dns-query` | AXFR com TSIG igual ao do dig | mac | PASS | 11 registros; sem a chave, recusado |
| `dns-query` | AXFR com TSIG igual ao do dig | docker | PASS | 11 registros; sem a chave, recusado |
| `dns-query` | reverso igual ao do arpaname, e opções EDNS | mac | PASS | cookie, versão de EDNS e NOTIFY respondidos pelo BIND |
| `dns-query` | reverso igual ao do arpaname, e opções EDNS | docker | PASS | cookie, versão de EDNS e NOTIFY respondidos pelo BIND |
| `dns-query` | -subnet igual ao +subnet do dig | mac | PASS | 200.160.0.0/24/20 |
| `dns-query` | -subnet igual ao +subnet do dig | docker | PASS | 200.160.0.0/24/20 |
| `dns-trace` | caminho desde a raiz do laboratório | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dns-trace` | caminho desde a raiz do laboratório | docker | PASS | mesmos passos do dig +trace, e NXDOMAIN |
| `dns-trace` | resposta final igual à do dig +trace | mac | PASS | www.nic.br e www.iana.org |
| `dns-trace` | resposta final igual à do dig +trace | docker | PASS | www.nic.br e www.iana.org |
| `dns-update` | -test com e sem a chave | mac | PASS | sem a chave e com a chave errada, recusado; update-policy por nome percebida |
| `dns-update` | -test com e sem a chave | docker | PASS | sem a chave e com a chave errada, recusado; update-policy por nome percebida |
| `dns-update` | mesmo efeito que o nsupdate | mac | PASS | mesmo roteiro, mesmos registros |
| `dns-update` | mesmo efeito que o nsupdate | docker | PASS | mesmo roteiro, mesmos registros |
| `dns-validate` | veredito igual ao do delv no laboratório | mac | PASS | 5 respostas, 2 delas negativas |
| `dns-validate` | veredito igual ao do delv no laboratório | docker | PASS | 5 respostas, 2 delas negativas |
| `dns-validate` | a partir da raiz do laboratório | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dns-validate` | a partir da raiz do laboratório | docker | PASS | homolog.test segura, bogus.test falsa |
| `dns-validate` | zonas certas e falsas do dns-mock -lab | mac | N/A | o macOS só tem 127.0.0.1; o laboratório roda no Docker |
| `dns-validate` | zonas certas e falsas do dns-mock -lab | docker | PASS | 2 seguras e 3 falsas |
| `dns-validate` | prova NSEC de outro nome recusada, como faz o delv | mac | N/A | o macOS só tem 127.0.0.1; o laboratório roda no Docker |
| `dns-validate` | prova NSEC de outro nome recusada, como faz o delv | docker | PASS | 8 respostas, 3 recusadas pela prova; delv concorda |
| `dns-validate` | veredito igual ao do delv em zonas reais | mac | PASS | www.nic.br secure; cloudflare.com secure; google.com insecure; dnssec-failed.org bogus; missing-name-homologation.nic.br secure |
| `dns-validate` | veredito igual ao do delv em zonas reais | docker | PASS | www.nic.br secure; cloudflare.com secure; google.com insecure; dnssec-failed.org bogus; missing-name-homologation.nic.br secure |
| `dns-keys` | DS iguais aos do dnssec-dsfromkey | mac | PASS | 2 chaves, 3 resumos cada |
| `dns-keys` | DS iguais aos do dnssec-dsfromkey | docker | PASS | 2 chaves, 3 resumos cada |
| `dns-keys` | hashes iguais aos do nsec3hash | mac | PASS | 9 hashes |
| `dns-keys` | hashes iguais aos do nsec3hash | docker | PASS | 9 hashes |
| `dns-keys` | âncora e chaves da raiz | mac | PASS | 4 chaves publicadas |
| `dns-keys` | âncora e chaves da raiz | docker | PASS | 4 chaves publicadas |
| `dns-zonecheck` | aceita e recusa como named-checkzone | mac | PASS | 14 zonas, 4 aceitas pelos dois |
| `dns-zonecheck` | aceita e recusa como named-checkzone | docker | PASS | 14 zonas, 4 aceitas pelos dois |
| `dns-zonecheck` | aceita e recusa como dnssec-verify | mac | PASS | 11 zonas com NSEC e NSEC3, 2 aceitas pelos dois |
| `dns-zonecheck` | aceita e recusa como dnssec-verify | docker | PASS | 11 zonas com NSEC e NSEC3, 2 aceitas pelos dois |
| `dns-zonecheck` | forma canônica igual à do named-compilezone | mac | PASS | 103 registros iguais |
| `dns-zonecheck` | forma canônica igual à do named-compilezone | docker | PASS | 103 registros iguais |
| `dns-capture` | dnstap igual ao do dnstap-read | mac | PASS | 718 mensagens iguais às do dnstap-read |
| `dns-capture` | dnstap igual ao do dnstap-read | docker | PASS | 718 mensagens iguais às do dnstap-read |
| `dns-capture` | captura ao vivo de consultas do dig | mac | N/A | só funciona no Linux |
| `dns-capture` | captura ao vivo de consultas do dig | docker | PASS | 4 consultas por UDP e 4 por TCP, todas vistas uma vez |
| `dns-mdns` | respondedor direto e erro sem respostas | mac | PASS | sem multicast, que o Docker não repassa ao Mac |
| `dns-mdns` | respondedor direto e erro sem respostas | docker | PASS | sem multicast, que o Docker não repassa ao Mac |
| `dns-compare` | -subnets com servidor que usa, que responde a todos igual e que ignora | mac | PASS | exit 0 no servidor que usa a sub-rede |
| `dns-compare` | -subnets com servidor que usa, que responde a todos igual e que ignora | docker | PASS | exit 0 no servidor que usa a sub-rede |
| `dns-delegation` | dnsviz de verdade anexado | mac | N/A | as ferramentas de terceiros rodam em contêineres |
| `dns-delegation` | dnsviz de verdade anexado | docker | PASS | 3 error, 1 warning em dnssec-failed.org |
| `dns-delegation` | zonemaster-cli de verdade anexado | mac | N/A | as ferramentas de terceiros rodam em contêineres |
| `dns-delegation` | zonemaster-cli de verdade anexado | docker | PASS | 11 NOTICE em iana.org |
| `dns-bench` | dnsperf de verdade anexado | mac | N/A | as ferramentas de terceiros rodam em contêineres |
| `dns-bench` | dnsperf de verdade anexado | docker | PASS | dnsperf 2.14.0: 600 sent, 600 completed, 0 lost, 199.921231 answers per second, average latency 0.000319 s |
| `dns-bench` | -ramp até o limite pedido | mac | PASS | 4 degraus até 400/s |
| `dns-bench` | -ramp até o limite pedido | docker | PASS | 4 degraus até 400/s |
| `dns-bench` | -update-zone contado no BIND | mac | PASS | 60 atualizações; o serial subiu 64, com as 4 remoções |
| `dns-bench` | -update-zone contado no BIND | docker | PASS | 60 atualizações; o serial subiu 64, com as 4 remoções |
| `dns-compliance` | resolvedor BIND em todos os transportes | mac | PASS | 40 PASS, 2 WARN, 0 FAIL; nota 98 |
| `dns-compliance` | resolvedor BIND em todos os transportes | docker | PASS | 39 PASS, 3 WARN, 0 FAIL; nota 97 |
| `dns-compliance` | autoritativo e nome não servido | mac | PASS | zona servida: conforme; REFUSED: inconclusivo |
| `dns-compliance` | autoritativo e nome não servido | docker | PASS | zona servida: conforme; REFUSED: inconclusivo |
| `dns-compliance` | transferência de zona aberta e -strict | mac | PASS | AXFR aberto detectado, também por um nome dentro da zona |
| `dns-compliance` | transferência de zona aberta e -strict | docker | PASS | AXFR aberto detectado, também por um nome dentro da zona |
| `dns-compliance` | servidor sem TCP, sem UDP e desligado | mac | PASS | desligado: termina em 0 s |
| `dns-compliance` | servidor sem TCP, sem UDP e desligado | docker | PASS | desligado: termina em 18 s |
| `dns-compliance` | um pacote UDP perdido | mac | PASS | repetida e informada no relatório |
| `dns-compliance` | um pacote UDP perdido | docker | PASS | repetida e informada no relatório |
| `dns-compliance` | defeitos de EDNS, nota e achados | mac | PASS | 3 defeitos achados; falha obrigatória limita a nota |
| `dns-compliance` | defeitos de EDNS, nota e achados | docker | PASS | 3 defeitos achados; falha obrigatória limita a nota |
| `dns-compliance` | perfis zonemaster e icann-rst | mac | PASS | sem TCP: aviso em zonemaster, falha em icann-rst |
| `dns-compliance` | perfis zonemaster e icann-rst | docker | PASS | sem TCP: aviso em zonemaster, falha em icann-rst |
| `dns-delegation` | perfis zonemaster e icann-rst nas zonas do BIND | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dns-delegation` | perfis zonemaster e icann-rst nas zonas do BIND | docker | PASS | zona assinada, com IPv6 e dois servidores iguais: sem erro nos dois perfis |
| `dns-mock` | falhas simuladas conferidas com o dig | mac | PASS | 12 falhas vistas pelo dig |
| `dns-mock` | falhas simuladas conferidas com o dig | docker | PASS | 12 falhas vistas pelo dig |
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
| `dns-delegation` | 16 zonas do laboratório | mac | N/A | o macOS só tem 127.0.0.1; o laboratório roda no Docker |
| `dns-delegation` | 16 zonas do laboratório | docker | PASS | 16 zonas com o achado esperado |
| `dns-delegation` | zona real com DNSSEC quebrado e zona inexistente | mac | PASS | DS de dnssec-failed.org reprovado |
| `dns-delegation` | zona real com DNSSEC quebrado e zona inexistente | docker | PASS | DS de dnssec-failed.org reprovado |
| `dns-compare` | valores iguais aos do dig em 14 tipos | mac | PASS | 16 respostas idênticas às do dig, uma delas truncada em UDP |
| `dns-compare` | valores iguais aos do dig em 14 tipos | docker | PASS | 16 respostas idênticas às do dig, uma delas truncada em UDP |
| `dns-compare` | diferenças entre servidores | mac | PASS | UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada |
| `dns-compare` | diferenças entre servidores | docker | PASS | UDP, TCP, DoT e DoH iguais; a única diferença plantada foi achada |
| `dns-compare` | antes e depois de uma mudança real | mac | PASS | mudança feita com nsupdate detectada |
| `dns-compare` | antes e depois de uma mudança real | docker | PASS | mudança feita com nsupdate detectada |
| `dns-compare` | consultas do dnstap do BIND reenviadas | mac | PASS | 90 consultas diferentes iguais no mesmo servidor; no outro, só o que a zona tem de diferente |
| `dns-compare` | consultas do dnstap do BIND reenviadas | docker | PASS | 92 consultas diferentes iguais no mesmo servidor; no outro, só o que a zona tem de diferente |
| `dns-propagation` | estado de cada resolvedor | mac | PASS | current, outdated, failing e unavailable |
| `dns-propagation` | estado de cada resolvedor | docker | PASS | current, outdated, failing e unavailable |
| `dns-propagation` | -wait até a mudança chegar | mac | PASS | completou 5 s depois de iniciar; a mudança foi aos 3 s |
| `dns-propagation` | -wait até a mudança chegar | docker | PASS | completou 6 s depois de iniciar; a mudança foi aos 3 s |
| `dns-propagation` | resposta atual a partir da raiz | mac | N/A | endereços da rede do Docker, inalcançáveis a partir do Mac |
| `dns-propagation` | resposta atual a partir da raiz | docker | PASS | A, CNAME e NXDOMAIN; zona divergente não completa |
| `dns-propagation` | resolvedores públicos | mac | PASS | 17 de 17 com a resposta atual, 0 sem resposta |
| `dns-propagation` | resolvedores públicos | docker | PASS | 16 de 17 com a resposta atual, 1 sem resposta |
| `dns-propagation` | medição pública do RIPE Atlas e recusa sem -yes | mac | PASS | 9 sondas de uma medição já pública; criar uma, que gasta créditos, não foi exercitado |
| `dns-propagation` | medição pública do RIPE Atlas e recusa sem -yes | docker | PASS | 9 sondas de uma medição já pública; criar uma, que gasta créditos, não foi exercitado |
| `dns-bench` | consultas contadas no servidor | mac | PASS | 6000 enviadas, 6000 contadas no servidor, 2000/s |
| `dns-bench` | consultas contadas no servidor | docker | PASS | 6000 enviadas, 6000 contadas no servidor, 2000/s |
| `dns-bench` | perda conhecida de 10% | mac | PASS | mediu 10.00% |
| `dns-bench` | perda conhecida de 10% | docker | PASS | mediu 10.00% |
| `dns-bench` | BIND nos quatro transportes | mac | PASS | 127.0.0.1 p50 1.2 ms; tcp p50 0.4 ms; dot p50 0.5 ms; https p50 0.6 ms |
| `dns-bench` | BIND nos quatro transportes | docker | PASS | r p50 0.1 ms; tcp p50 0.1 ms; dot p50 0.1 ms; https p50 0.1 ms |
| `dns-bench` | limites, -yes e Ctrl-C | mac | PASS | recusou 3 endereços externos sem -yes |
| `dns-bench` | limites, -yes e Ctrl-C | docker | PASS | recusou 3 endereços externos sem -yes |
| `dns-resolver-burn` | contagem, water-torture e fire-and-forget com canário | mac | PASS | water-torture: 1000 enviadas, 1988/s, pico 0.5 MB |
| `dns-resolver-burn` | contagem, water-torture e fire-and-forget com canário | docker | PASS | water-torture: 1000 enviadas, 1986/s, pico 0.7 MB |
| `dns-resolver-burn` | BIND nos quatro transportes, -yes e Ctrl-C | mac | PASS | 4 transportes no BIND, recusou externos sem -yes e tratou Ctrl-C |
| `dns-resolver-burn` | BIND nos quatro transportes, -yes e Ctrl-C | docker | PASS | 4 transportes no BIND, recusou externos sem -yes e tratou Ctrl-C |
| `dns-amp-scan` | resolvedor e autoritativos BIND, tamanhos conferidos com o dig | mac | PASS | 4 tamanhos iguais aos do dig; zona assinada até 21.1x |
| `dns-amp-scan` | resolvedor e autoritativos BIND, tamanhos conferidos com o dig | docker | PASS | 4 tamanhos iguais aos do dig; zona assinada até 21.1x |
| `dns-amp-scan` | resolvedor aberto simulado, limites e -yes | mac | PASS | acima dos limites ou fora de rede privada sem -yes: recusado |
| `dns-amp-scan` | resolvedor aberto simulado, limites e -yes | docker | PASS | acima dos limites ou fora de rede privada sem -yes: recusado |
| `bundle` | todos os programas na imagem | mac | N/A | só se aplica às imagens |
| `bundle` | todos os programas na imagem | docker | PASS | 17 programas; nenhuma imagem usa root |
| `bundle` | shell em todas as imagens | mac | N/A | só se aplica às imagens |
| `bundle` | shell em todas as imagens | docker | PASS | 18 imagens com shell, sem root e com pasta gravável |
