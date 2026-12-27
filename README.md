<div align="center">

<img src="docs/images/swiss-knife.png" alt="Canivete suíço vermelho" width="160">

# dns-toolkit

**Descubra por que um site, um e-mail ou uma rede não funciona quando o problema está no DNS, e o que
fazer para consertar.**

![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Deps](https://img.shields.io/badge/depend%C3%AAncias-stdlib%20apenas-success)
[![Versão](https://img.shields.io/github/v/release/patrickbrandao/dns-toolkit?label=vers%C3%A3o)](https://github.com/patrickbrandao/dns-toolkit/releases/latest)
[![Docker](https://img.shields.io/badge/Docker%20Hub-tmsoftbrasil-2496ED?logo=docker&logoColor=white)](https://hub.docker.com/u/tmsoftbrasil)

</div>

São 18 programas gratuitos, de código aberto, para Linux e macOS. Você pode usá-los de dois jeitos:

- **no terminal**, um comando para cada pergunta;
- **conversando com uma IA**: ligue o [`dns-mcp`](#use-com-uma-ia-dns-mcp) ao seu assistente e pergunte, em
  português, *"por que o e-mail da minha empresa cai em spam?"*.

**Nesta página:** [O que é DNS](#o-que-é-dns-em-um-minuto) ·
[Comece em 2 minutos](#comece-em-2-minutos) ·
[Qual ferramenta usar](#qual-ferramenta-usar) ·
[Recursos novos](#recursos-novos) ·
[Use com uma IA](#use-com-uma-ia-dns-mcp) ·
[Servidor MCP com Traefik](#servidor-mcp-com-docker-traefik-e-chave) ·
[Mudança sem sair do ar](#receita-mudar-de-provedor-sem-sair-do-ar) ·
[Todos os programas](#todos-os-programas) ·
[Docker](#docker) ·
[Dúvidas e glossário](#dúvidas-comuns)

## O que é DNS, em um minuto

O DNS é a agenda de contatos da internet. Você digita um nome, `wikipedia.org`, e ele devolve o número que
os computadores usam, como `195.200.68.224`. Quem procura por você é o **resolvedor**, em geral o do seu
provedor ou um público, como o `1.1.1.1`. Ele vai perguntando até achar quem sabe:

```mermaid
sequenceDiagram
    participant V as Você
    participant R as Resolvedor
    participant Z as Raiz da internet
    participant T as Servidores do .org
    participant D as Servidores da wikipedia.org
    V->>R: Qual é o endereço de wikipedia.org?
    R->>Z: Quem cuida do .org?
    Z-->>R: Estes servidores
    R->>T: Quem cuida de wikipedia.org?
    T-->>R: Estes servidores (delegação)
    R->>D: Qual é o seu endereço?
    D-->>R: 195.200.68.224
    R-->>V: 195.200.68.224 (e guarda uma cópia por um tempo)
```

Qualquer uma dessas etapas pode falhar, e no navegador o erro parece sempre o mesmo. Estas ferramentas
verificam cada etapa e dizem **qual** falhou.

O DNS guarda mais do que endereços. Cada informação é um **registro**, e cada registro tem um tipo:

| Tipo | Para que serve |
|---|---|
| `A`, `AAAA` | O endereço do site |
| `MX` | Quem recebe o e-mail do domínio |
| `TXT` | Textos, entre eles as regras contra e-mail falso (SPF, DKIM e DMARC) |
| `CAA` | Quem pode emitir o certificado do cadeado |
| `NS` | Quais servidores cuidam do domínio |

## Comece em 2 minutos

O caminho mais curto é o [Docker](https://docs.docker.com/get-started/get-docker/): você não instala mais
nada. Os exemplos desta página usam domínios e servidores reais, então dá para copiar e ver o resultado na
hora. Depois, troque o domínio pelo seu.

**1. O domínio está ligado corretamente à internet?**

```bash
docker run --rm tmsoftbrasil/dns-toolkit dns-delegation registro.br
```

**2. Os registros dele dizem algo que faz sentido?**

```bash
docker run --rm tmsoftbrasil/dns-toolkit dns-query -check @1.1.1.1 registro.br A MX TXT CAA
```

**3. E um domínio com defeito, como aparece?** O `dnssec-failed.org` é mantido quebrado de propósito, para testes:

```bash
docker run --rm tmsoftbrasil/dns-toolkit dns-validate dnssec-failed.org
```

O resultado termina com `bogus`: a assinatura não confere, e quem usa um resolvedor que a verifica não abre o
site.

### Os servidores usados nos exemplos

O `@1.1.1.1` diz a quem perguntar. São resolvedores públicos e gratuitos; use qualquer um, ou o da sua rede:

| Endereço | De quem é |
|---|---|
| `1.1.1.1` | Cloudflare |
| `8.8.8.8` | Google |
| `9.9.9.9` | Quad9, que também bloqueia nomes perigosos |

**Sem Docker:** baixe o arquivo do seu sistema na
[última versão](https://github.com/patrickbrandao/dns-toolkit/releases/latest), extraia-o e use os programas
da pasta. Em Mac com chip Apple, é o `darwin_arm64`; nos demais Macs, o `darwin_amd64`; no Linux, quase sempre
o `linux_amd64`.

> No resto desta página, os comandos aparecem sem o Docker. Para usá-los com ele, ponha
> `docker run --rm tmsoftbrasil/dns-toolkit` na frente.

### Como ler o resultado

| Sinal | Quer dizer | O que fazer |
|---|---|---|
| `✓ PASS` | Está certo | Nada |
| `✗ FAIL` | Está errado | Corrija; a linha de baixo diz o motivo |
| `! WARN` | Funciona, mas pode dar problema | Leia e decida |
| `i INFO` | Só uma informação | Nada |
| `- SKIP` | Não foi possível verificar | Não conta como defeito |

Ao lado aparece a RFC, a norma da internet que define a regra. Você não precisa lê-la, mas ela serve de prova
numa conversa com o seu provedor. Os textos dos programas são em inglês; pela IA, a resposta vem no seu
idioma.

## Qual ferramenta usar

| O que está acontecendo | No terminal | Ou peça à IA |
|---|---|---|
| Não sei o que há de errado com o domínio | `dns-delegation registro.br` | "O que há de errado com registro.br?" |
| O site não abre só para algumas pessoas | `dns-propagation www.wikipedia.org` | "Por que www.wikipedia.org falha só às vezes?" |
| Mudei um registro e ainda vejo o antigo | `dns-propagation registro.br` | "Quando a mudança de registro.br vai aparecer para todos?" |
| Meu e-mail cai em spam | `dns-query -check @8.8.8.8 google.com MX TXT` | "Por que o e-mail de google.com cairia em spam?" |
| O certificado do site não renova | `dns-query -check @1.1.1.1 wikipedia.org CAA` | "O Let's Encrypt pode emitir para wikipedia.org?" |
| Vou publicar um registro e quero conferir antes | `dns-zonecheck -record '...'` | "Este registro está certo?" |
| Vou mudar de provedor de DNS | `dns-compare -servers ns0.wikimedia.org,ns1.wikimedia.org -norecurse wikipedia.org` | "Planeje a mudança do meu domínio para outro provedor" |
| O DNS que eu uso é bom? | `dns-compliance 9.9.9.9 registro.br` | "O resolvedor 9.9.9.9 está bom?" |
| Quero ser avisado quando algo cair ou mudar | `dns-monitor -expect 200.160.2.3 1.1.1.1 registro.br` | "Vigie registro.br e me diga se o endereço mudar" |
| O erro fala em DNSSEC ou `SERVFAIL` | `dns-validate dnssec-failed.org` | "Por que dnssec-failed.org dá SERVFAIL?" |

> Sites grandes podem dar um endereço diferente em cada região do mundo. Com eles, uma diferença no
> `dns-propagation` não é defeito: tente `wikipedia.org`, sem o `www`, para ver.

## Recursos novos

Tudo o que entrou nas últimas versões. Cada recurso funciona no terminal **e** pela IA, salvo os três
marcados com traço, que só existem no `dns-mcp`.

| Recurso | Pergunta que ele responde | No terminal | Pela IA (`dns-mcp`) | Desde |
|---|---|---|---|---|
| [Nota por registro](#nota-por-registro) | Quais registros estão ruins, e quanto? | `dns-zonecheck`, `dns-query -check` | `dns_health`, `dns_overview`, `dns_query`, `dns_zonecheck`, `dns_change_review` | 1.22 |
| [Conferir um registro antes de publicar](#conferir-antes-de-publicar) | O que vou publicar está certo? | `dns-zonecheck -record` | `dns_record_check` | 1.21 |
| [Conferir uma zona inteira](#conferir-antes-de-publicar) | Há algum erro no arquivo do domínio? | `dns-zonecheck` | `dns_zonecheck` | 1.21 |
| [Conferir o que está no ar](#conferir-o-que-está-no-ar) | O que está publicado funciona? | `dns-query -check` | `dns_query` | 1.22 |
| [Vigiar um valor exato](#ser-avisado-se-alguém-mudar-um-registro) | Alguém mudou ou acrescentou um registro? | `dns-monitor -expect -expect-exact` | `dns_monitor`, `dns_probe` | 1.19; flags e IA na 1.23 |
| [Permissão de certificado](#saber-se-o-certificado-vai-renovar) | O certificado vai renovar? | — | `dns_caa` | 1.20 |
| [Chave da raiz](#preparar-se-para-a-troca-da-chave-da-raiz) | Meu resolvedor confia na chave nova da internet? | — | `dns_resolver_check` | 1.19 |
| [Ensaio da troca dessa chave](#preparar-se-para-a-troca-da-chave-da-raiz) | O que acontece quando a antiga for revogada? | `dns-mock -lab -root-rollover` | `dns_mock`, com `dns_keys` e `dns_validate` | 1.19; IA na 1.23 |
| Dependência de outra zona | O domínio depende do endereço que está em outro domínio? | `dns-delegation` | `dns_delegation` | 1.19 |
| [Diagnóstico completo por IA](#use-com-uma-ia-dns-mcp) | Qual é a causa, e o que conserto primeiro? | — | `dns_health` e mais 54 ferramentas | 1.18 |

### Nota por registro

Cada registro recebe uma nota de 0 a 100. Ele começa com 100 e perde pontos por problema:

| O problema | Perde |
|---|---|
| O servidor nem carregaria a zona com ele | 100 |
| O registro não funciona | 60 |
| Contraria uma regra obrigatória | 30 |
| Contraria uma recomendação | 20 |
| Não é boa prática | 10 |

**Regra prática:** abaixo de 50, não funciona; de 50 a 99, funciona, mas pode melhorar. Os detalhes estão no
[manual do `dns-zonecheck`](docs/DNS-ZONECHECK.md#nota-dos-registros).

### Conferir antes de publicar

Confira um registro sem publicar nada e sem usar a internet. Aqui, alguém escreveu a regra do DMARC em
português:

```bash
dns-zonecheck -record '_dmarc.seudominio.com.br. TXT "v=DMARC1; p=rejeitar"'
```

```text
Score: 40/100
      FAIL -60 DMARC: p=rejeitar is not valid, and counts as none (RFC 9989 §4.10.1)
```

A nota 40 avisa: o registro seria publicado sem erro e **não protegeria nada**. O certo é `p=reject`.

Para o domínio inteiro, exporte o arquivo de zona do seu provedor e confira tudo de uma vez:

```bash
dns-zonecheck seudominio.com.br db.seudominio.com.br
```

Não tem um arquivo à mão? O `zonetransfer.me` é um domínio real que deixa copiar a zona inteira, para ensino:

```bash
dns-zonecheck -axfr nsztm1.digi.ninja zonetransfer.me
```

O resumo traz a média, a menor nota e os cinco piores registros. São conferidos 35 tipos,
entre eles MX, CAA, TLSA, HTTPS e DS, e as regras de e-mail que ficam nos `TXT`: SPF, DKIM e DMARC.

> **Pela IA:** *"Confira este registro antes de eu publicar: `_dmarc.seudominio.com.br. TXT "v=DMARC1; p=rejeitar"`"*

### Conferir o que está no ar

O mesmo exame, nos registros já publicados:

```bash
dns-query -check @8.8.8.8 wikipedia.org A MX TXT CAA
```

Só os registros com algo a dizer aparecem com nota; o resto é resumido em uma linha. Num script, acrescente
`-strict`: o comando sai com código 1 se houver falha ou aviso.

> **Pela IA:** *"Algum registro de wikipedia.org está com nota baixa? Como corrijo?"*

### Ser avisado se alguém mudar um registro

O monitor já avisava quando um servidor parava de responder. Agora ele também percebe quando a resposta
**não é a esperada**, inclusive com um valor a mais, posto por engano ou num ataque. O `dns.google` tem dois
endereços, sempre os mesmos:

```bash
dns-monitor -expect 8.8.8.8 -expect 8.8.4.4 -expect-exact 1.1.1.1 dns.google
```

Tire um dos `-expect` para ver o alarme:

```text
FAIL 1.1.1.1 1.1.1.1/udp dns.google A 9.46 ms  value "8.8.4.4" is in the answer and was not expected
```

Ele fica em execução até o Ctrl-C. Com `-once`, verifica uma vez e termina. Os avisos também podem ir para
syslog, arquivo ou webhook: veja o [manual](docs/DNS-MONITOR.md).

> **Pela IA:** *"Vigie dns.google: os endereços têm de ser só 8.8.8.8 e 8.8.4.4"*

### Saber se o certificado vai renovar

O registro CAA diz quais empresas podem emitir o certificado do seu site. Ele também pode limitar a conta e o
método, e um erro nele **impede a renovação**. A partir de 15/03/2027, todas as autoridades públicas são
obrigadas a obedecer a esses limites; o Let's Encrypt já obedece.

```bash
dns-mcp -call dns_caa -args '{"name":"www.wikipedia.org","authority":"letsencrypt.org","method":"http-01"}'
```

> **Pela IA:** *"O Let's Encrypt pode renovar www.wikipedia.org usando http-01?"*

### Preparar-se para a troca da chave da raiz

O DNSSEC é a assinatura que prova que uma resposta não foi falsificada. Toda a confiança parte de uma chave,
a da raiz da internet, que está sendo trocada: a nova já assina, e a antiga será revogada em **11/01/2027**.
Um resolvedor que confere assinaturas e não conhece a nova recusa tudo, e nenhum site abre para quem o usa.
Para saber se um resolvedor a conhece:

```bash
dns-mcp -call dns_resolver_check -args '{"server":"1.1.1.1"}'
```

Nem todo resolvedor informa isso; nesse caso, o resultado sai como `INFO` e é preciso olhar a configuração
dele. Dá também para [ensaiar a revogação num laboratório](docs/DNS-MOCK.md#raiz-com-a-chave-antiga-revogada),
sem tocar na internet. Isso exige Linux ou Docker.

> **Pela IA:** *"O resolvedor 1.1.1.1 confia na chave nova da raiz?"*

## Use com uma IA (dns-mcp)

MCP é o padrão que permite a um assistente de IA usar ferramentas. O `dns-mcp` entrega ao assistente **todos**
os programas desta página e diagnósticos que só ele tem. Você descreve o problema; a IA escolhe as
ferramentas, executa e explica o que achou.

```mermaid
flowchart LR
    V["Você<br/>'meu e-mail cai em spam'"] --> A["Assistente de IA<br/>Claude, Cursor e outros"]
    A <-->|MCP| M["dns-mcp<br/>55 ferramentas"]
    M <--> I["Servidores DNS<br/>da internet ou da sua rede"]
    A --> R["Causa, prova<br/>e como corrigir"]
```

### Ligar ao seu assistente

**Claude Code**, com um comando:

```bash
claude mcp add dns -- docker run --rm -i -e DNS_MCP_RESOLVER=1.1.1.1 tmsoftbrasil/dns-mcp -stdio
```

**Claude Desktop, Cursor e outros** que usam um arquivo `mcpServers`:

```json
{
  "mcpServers": {
    "dns": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "-e", "DNS_MCP_RESOLVER=1.1.1.1", "tmsoftbrasil/dns-mcp", "-stdio"]
    }
  }
}
```

Reinicie o assistente e pergunte. Com o programa instalado, troque o `docker ...` por `dns-mcp -stdio`.

`DNS_MCP_RESOLVER` diz qual resolvedor usar. Dentro do Docker ela importa: o resolvedor interno dele pode trocar
o erro real por "esse nome não existe" e atrapalhar o diagnóstico.

Para um servidor que atenda vários computadores, ou uma equipe, veja
[o próximo capítulo](#servidor-mcp-com-docker-traefik-e-chave).

### O que perguntar

- *"O que há de errado com dnssec-failed.org?"*
- *"Compare a resposta de registro.br em 1.1.1.1, 8.8.8.8 e 9.9.9.9."*
- *"O e-mail de google.com está bem protegido contra falsificação?"*
- *"Vou trocar o provedor de e-mail. Confira estes registros antes."* (e cole os registros)
- *"Compare esta zona nova com a que está no ar e diga o que pode dar errado."*
- *"Que nomes do meu domínio apontam para serviços que não existem mais?"*
- *"Há domínios parecidos com o meu registrados por outras pessoas?"*

### Usar sem assistente

Qualquer ferramenta pode ser chamada direto. A resposta é um JSON com o resumo, a causa e a correção:

```bash
dns-mcp -tools                                            # lista as ferramentas
dns-mcp -call dns_health -args '{"name":"registro.br"}'   # exame completo de um domínio
```

### É seguro?

- Por padrão, ele **não altera nada** no seu DNS e só atende o seu próprio computador.
- Testes de carga só funcionam em redes privadas, a não ser que você libere.
- Algumas ferramentas, como as que verificam registro de domínio e certificados, consultam serviços públicos,
  que ficam sabendo o nome pesquisado. Dá para desligá-las.

Tudo o que ele aceita está no [manual do `dns-mcp`](docs/DNS-MCP.md).

## Servidor MCP com Docker, Traefik e chave

Com um servidor, ninguém precisa instalar nada: cada assistente se liga pela internet, com HTTPS e uma chave.
O [Traefik](https://traefik.io/traefik/) recebe as conexões, cuida do certificado e entrega os pedidos ao
`dns-mcp`, que só responde a quem tem a chave.

```mermaid
flowchart LR
    A["Claude Code"] -->|HTTPS + chave| T["Traefik<br/>certificado"]
    B["opencode"] -->|HTTPS + chave| T
    T --> M["dns-mcp<br/>confere a chave"]
    M --> D["Servidores DNS"]
```

### 1. Crie a chave

No servidor, numa pasta nova:

```bash
mkdir -p dns-mcp/secrets && cd dns-mcp && chmod 700 secrets
docker run --rm tmsoftbrasil/dns-mcp -new-key | awk '/^key:/ {print $2}' > secrets/dns-mcp-key
cat secrets/dns-mcp-key
```

A chave começa com `dnsmcp_`. Trate-a como uma senha: quem a tem usa o servidor.

### 2. Suba o servidor

**Só para experimentar no seu computador**, sem Traefik:

```bash
docker run -d --name dns-mcp -p 127.0.0.1:8053:8053 \
  -v "$PWD/secrets/dns-mcp-key:/run/secrets/dns-mcp-key:ro" \
  -e DNS_MCP_TOKEN_FILE=/run/secrets/dns-mcp-key -e DNS_MCP_RESOLVER=1.1.1.1 \
  tmsoftbrasil/dns-mcp
```

O endereço é `http://127.0.0.1:8053/mcp`. Pule para o [passo 3](#3-confira).

**Na internet, com Traefik.** Aponte um nome do seu domínio para o servidor, com as portas 80 e 443 abertas, e
guarde esse nome no arquivo `.env`:

```bash
echo 'DNS_MCP_HOST=dns-mcp.seudominio.com.br' > .env
```

Se você **já tem um Traefik**, salve isto como `docker-compose.yml`. A rede aqui se chama `traefik`, a entrada
`websecure` e o emissor de certificados `letsencrypt`; use os nomes do seu:

```yaml
services:
  dns-mcp:
    image: tmsoftbrasil/dns-mcp:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp:mode=1777"]
    environment:
      DNS_MCP_TOKEN_FILE: /run/secrets/dns-mcp-key
      DNS_MCP_ALLOWED_HOSTS: ${DNS_MCP_HOST}
      DNS_MCP_RESOLVER: 1.1.1.1
      DNS_MCP_DATABASE: /data/dns-mcp.db
    secrets: [dns-mcp-key]
    volumes: ["dns-mcp-data:/data"]
    healthcheck:
      test: ["CMD", "dns-mcp", "-health"]
      interval: 30s
      start_period: 20s
      start_interval: 1s
    networks: [traefik]
    labels:
      - traefik.enable=true
      - traefik.docker.network=traefik
      - traefik.http.routers.dns-mcp.rule=Host(`${DNS_MCP_HOST}`)
      - traefik.http.routers.dns-mcp.entrypoints=websecure
      - traefik.http.routers.dns-mcp.tls.certresolver=letsencrypt
      - traefik.http.services.dns-mcp.loadbalancer.server.port=8053

secrets:
  dns-mcp-key:
    file: ./secrets/dns-mcp-key

volumes:
  dns-mcp-data:

networks:
  traefik:
    external: true
```

```bash
docker compose up -d
```

Se você **não tem um Traefik**, use o [exemplo completo](docs/examples/dns-mcp-traefik.yml), que já o traz, com
certificado do Let's Encrypt:

```bash
curl -fsSL -o docker-compose.yml \
  https://raw.githubusercontent.com/patrickbrandao/dns-toolkit/main/docs/examples/dns-mcp-traefik.yml
echo 'ACME_EMAIL=voce@seudominio.com.br' >> .env
docker compose up -d
```

Não publique a porta 8053: só o Traefik deve chegar ao `dns-mcp`.

### 3. Confira

Troque o endereço pelo seu. Sem a chave, a resposta tem de ser `401`; com ela, `200`:

```bash
URL=https://dns-mcp.seudominio.com.br/mcp
PEDIDO='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dns_query","arguments":{"name":"registro.br","server":"9.9.9.9"}}}'
curl -s -o /dev/null -w '%{http_code}\n' "$URL" -H 'Content-Type: application/json' -d "$PEDIDO"
curl -s -w '\n%{http_code}\n' "$URL" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H "Authorization: Bearer $(cat secrets/dns-mcp-key)" -d "$PEDIDO"
```

Um `404` do Traefik quer dizer que o nome não bate com o do `.env`, ou que o contêiner ainda não está saudável:
veja `docker compose ps`.

### 4. Use no Claude Code

No **seu** computador, guarde a chave num arquivo que só você lê (cole a sua no lugar de `dnsmcp_...`):

```bash
(umask 077; echo 'dnsmcp_...' > ~/.dns-mcp-key)
```

Ligue o servidor, para todos os seus projetos, e confira:

```bash
claude mcp add --scope user --transport http dns https://dns-mcp.seudominio.com.br/mcp \
  --header "Authorization: Bearer $(cat ~/.dns-mcp-key)"
claude mcp list
```

Deve aparecer `✔ Connected`. Abra o `claude` e pergunte; `/mcp` mostra as ferramentas. Também dá para perguntar
direto do terminal:

```bash
claude -p "O que há de errado com dnssec-failed.org?" --allowedTools "mcp__dns"
```

Para dividir com a equipe **sem dividir a chave**, ponha isto em `.mcp.json`, na pasta do projeto. Cada pessoa
define a variável `DNS_MCP_KEY` com a sua chave e aprova o servidor na primeira vez:

```json
{
  "mcpServers": {
    "dns": {
      "type": "http",
      "url": "https://dns-mcp.seudominio.com.br/mcp",
      "headers": { "Authorization": "Bearer ${DNS_MCP_KEY}" }
    }
  }
}
```

### 5. Use no opencode

Com a chave no mesmo arquivo `~/.dns-mcp-key`, ponha isto em `~/.config/opencode/opencode.json`, ou em
`opencode.json` na pasta do projeto. Se o arquivo já existir, acrescente só a parte `mcp`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "dns": {
        "type": "remote",
        "url": "https://dns-mcp.seudominio.com.br/mcp",
        "oauth": false,
        "headers": { "Authorization": "Bearer {file:~/.dns-mcp-key}" }
      }
    }
  }
}
```

```bash
opencode mcp list
opencode run "Use as ferramentas do servidor dns: o que há de errado com dnssec-failed.org?"
```

Deve aparecer `✓ dns connected`. Se a lista vier vazia, repita o comando: o opencode ainda estava iniciando. Este
formato é o do opencode 2; no 1, `dns` fica direto dentro de `mcp`, sem `servers`.

### Exemplos de perguntas

Servem para os dois. Você não precisa dizer qual ferramenta usar:

| Pergunte | O que o assistente faz |
|---|---|
| *"O que há de errado com dnssec-failed.org?"* | Acha a causa: a assinatura não bate com a do domínio pai |
| *"Compare registro.br em 1.1.1.1, 8.8.8.8 e 9.9.9.9"* | Mostra se todos dão a mesma resposta |
| *"O resolvedor 9.9.9.9 confere assinaturas DNSSEC?"* | Testa o resolvedor com nomes certos e errados |
| *"O Let's Encrypt pode emitir certificado para wikipedia.org?"* | Lê o CAA e responde sim ou não, com a prova |
| *"Confira este registro: `_dmarc.seudominio.com.br. TXT "v=DMARC1; p=rejeitar"`"* | Dá a nota e o texto corrigido |

Dar uma chave a cada pessoa, limitar ferramentas ou proibir endereços da rede interna:
[chaves](docs/DNS-MCP.md#chaves) e [segurança](docs/DNS-MCP.md#segurança).

## Receita: mudar de provedor sem sair do ar

Numa mudança, a resposta antiga continua guardada nos resolvedores por horas, e parte dos visitantes ainda
usa o servidor velho. Por isso a ordem importa:

```mermaid
flowchart TD
    A["1. Exporte a zona atual<br/>e importe no provedor novo"] --> B["2. Confira o arquivo novo<br/>dns-zonecheck"]
    B --> C{"Algum registro<br/>abaixo de 50?"}
    C -->|Sim| D["Corrija"] --> B
    C -->|Não| E["3. Compare os dois servidores<br/>dns-compare"]
    E --> F{"Respostas iguais?"}
    F -->|Não| D
    F -->|Sim| G["4. Troque os servidores<br/>no registro do domínio"]
    G --> H["5. Acompanhe<br/>dns-delegation e dns-propagation"]
    H --> I["6. Desligue o antigo<br/>só depois de 48 horas"]
```

```bash
# passo 2: o arquivo que você exportou
dns-zonecheck seudominio.com.br db.seudominio.com.br

# passo 3: dois servidores reais do mesmo domínio; no seu caso, o antigo e o novo
dns-compare -servers ns0.wikimedia.org,ns1.wikimedia.org -norecurse wikipedia.org www.wikipedia.org

# passo 5: depois da troca
dns-delegation registro.br
dns-propagation -wait 1h registro.br
```

> **Atenção:** se o domínio usa DNSSEC, a ordem é outra, e errar tira o domínio do ar. Peça o plano à IA
> (*"planeje a mudança de seudominio.com.br para outro provedor"*) ou fale antes com o provedor novo.

## Todos os programas

**Descobrir um problema**

| Programa | O que faz |
|---|---|
| [`dns-query`](docs/DNS-QUERY.md) | Faz qualquer pergunta a um servidor DNS e, com `-check`, dá nota às respostas |
| [`dns-delegation`](docs/DNS-DELEGATION.md) | Verifica se o domínio está bem ligado à internet |
| [`dns-trace`](docs/DNS-TRACE.md) | Mostra o caminho da raiz até a resposta, com o que cada servidor disse |
| [`dns-propagation`](docs/DNS-PROPAGATION.md) | Diz quais resolvedores do mundo já têm a resposta atual |
| [`dns-compliance`](docs/DNS-COMPLIANCE.md) | Testa se um servidor segue as normas, com nota |
| [`dns-mcp`](docs/DNS-MCP.md) | Leva tudo isto, e diagnósticos próprios, a uma IA |

**Mudar com segurança**

| Programa | O que faz |
|---|---|
| [`dns-zonecheck`](docs/DNS-ZONECHECK.md) | Confere um registro ou uma zona inteira, com nota por registro |
| [`dns-compare`](docs/DNS-COMPARE.md) | Mostra diferenças entre servidores, ou antes e depois de uma mudança |
| [`dns-update`](docs/DNS-UPDATE.md) | Testa e envia alterações a um servidor que as aceite |

**Assinaturas (DNSSEC)**

| Programa | O que faz |
|---|---|
| [`dns-validate`](docs/DNS-VALIDATE.md) | Valida as assinaturas da raiz até a resposta |
| [`dns-keys`](docs/DNS-KEYS.md) | Confere chaves, datas e o que está publicado no domínio pai |

**Acompanhar e observar a rede**

| Programa | O que faz |
|---|---|
| [`dns-monitor`](docs/DNS-MONITOR.md) | Vigia servidores e avisa quando falham, voltam ou não dão a resposta esperada |
| [`dns-capture`](docs/DNS-CAPTURE.md) | Resume o tráfego DNS de uma captura |
| [`dns-mdns`](docs/DNS-MDNS.md) | Encontra impressoras, TVs e serviços na rede local |

**Testar limites (só em servidores seus, ou com autorização)**

| Programa | O que faz |
|---|---|
| [`dns-bench`](docs/DNS-BENCH.md) | Mede quanto um servidor aguenta |
| [`dns-resolver-burn`](docs/DNS-RESOLVER-BURN.md) | Simula ataques para reforçar um resolvedor |
| [`dns-amp-scan`](docs/DNS-AMP-SCAN.md) | Acha servidores que poderiam ser usados em ataques contra outros |
| [`dns-mock`](docs/DNS-MOCK.md) | Cria um servidor de laboratório, que pode errar de propósito |

Já usa `dig`, `delv`, `nsupdate` ou `dnsperf`? Veja [o equivalente de cada um](docs/EQUIVALENCIAS.md). Todos os
programas escrevem em texto, JSON (`-json`) ou JSON Lines (`-jsonl`): [formatos de saída](docs/SAIDA.md).

## Docker

A imagem `tmsoftbrasil/dns-toolkit` tem os 18 programas. Há também uma imagem para cada um, com o nome dele,
como `tmsoftbrasil/dns-query`. Todas servem para `amd64` e `arm64` e executam sem root (usuário `65532:65532`).

- Para ler um arquivo seu (zona, captura ou configuração), acrescente `-v "$PWD:/data:ro"` e use `/data/arquivo`.
- Para gravar (como `-save` no `dns-compare`), use `-v "$PWD:/data" -u "$(id -u):$(id -g)"`.
- Em `dns-amp-scan`, `dns-bench` e `dns-resolver-burn`, alvos fora de redes privadas exigem `-yes`.

<details>
<summary><b>Um exemplo de cada programa</b></summary>

Os que geram carga, ou pedem uma alteração (6, 7, 8 e 14), testam um servidor de laboratório criado na hora.
**Não os aponte para servidores de terceiros**, nem para os resolvedores públicos: use os seus.

```bash
# 1. dns-compliance — testa conformidade com as RFCs (UDP, TCP, DoT, DoH, EDNS0, DNSSEC)
docker run --rm tmsoftbrasil/dns-compliance 9.9.9.9 registro.br

# 2. dns-compare — compara respostas entre servidores (o primeiro é a referência)
docker run --rm tmsoftbrasil/dns-compare -servers 1.1.1.1,8.8.8.8,9.9.9.9 registro.br

# 3. dns-delegation — verifica a delegação de uma zona desde os servidores raiz
docker run --rm tmsoftbrasil/dns-delegation registro.br

# 4. dns-monitor — faz uma verificação única de saúde do servidor
docker run --rm tmsoftbrasil/dns-monitor -once 9.9.9.9 registro.br

# 5. dns-propagation — verifica propagação nos resolvedores públicos
docker run --rm tmsoftbrasil/dns-propagation www.wikipedia.org

# 6. dns-amp-scan — detecta resolvedor aberto e amplificação
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -port 5533 >/dev/null & sleep 1; dns-amp-scan -port 5533 127.0.0.1'

# 7. dns-bench — mede taxa, perda e latência sob carga fixa
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -port 5533 >/dev/null & sleep 1; dns-bench -qps 200 -duration 10s 127.0.0.1:5533 example.test'

# 8. dns-resolver-burn — gera estresse de alto desempenho num resolvedor
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -port 5533 >/dev/null & sleep 1; dns-resolver-burn -profile water-torture -qps 1000 -duration 10s 127.0.0.1:5533 example.test'

# 9. dns-query — consulta DNS detalhada (suporta UDP, tcp://, dot:// e https://)
docker run --rm tmsoftbrasil/dns-query @8.8.8.8 wikipedia.org A AAAA MX

# 10. dns-trace — segue as delegações da raiz até os servidores autoritativos
docker run --rm tmsoftbrasil/dns-trace www.wikipedia.org

# 11. dns-validate — valida a cadeia DNSSEC da raiz até a resposta
docker run --rm tmsoftbrasil/dns-validate -strict registro.br

# 12. dns-keys — confere chaves DNSKEY, DS, CDS e assinaturas da zona
docker run --rm tmsoftbrasil/dns-keys registro.br

# 13. dns-zonecheck — confere uma zona inteira, aqui a de um domínio real feito para ensino
docker run --rm tmsoftbrasil/dns-zonecheck -axfr nsztm1.digi.ninja zonetransfer.me

# 14. dns-update — testa se o servidor aceita atualizações dinâmicas (RFC 2136) sem alterar a zona
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -port 5533 >/dev/null & sleep 1; dns-update 127.0.0.1:5533 example.test'

# 15. dns-capture — analisa um arquivo pcap/pcapng/dnstap (ao vivo no Linux: --network host --cap-add NET_RAW -u 0 -i any -duration 1m)
docker run --rm -v "$PWD:/data:ro" tmsoftbrasil/dns-capture /data/trafego.pcap

# 16. dns-mdns — descobre serviços mDNS na rede local (--network host necessário no Linux)
docker run --rm --network host tmsoftbrasil/dns-mdns

# 17. dns-mock — sobe servidor DNS de laboratório, só para este computador (UDP/TCP/DoT/DoH; encerre com Ctrl-C)
docker run --rm -p 127.0.0.1:5533:5533/udp -p 127.0.0.1:5533:5533/tcp -p 127.0.0.1:8853:8853 -p 127.0.0.1:8443:8443 tmsoftbrasil/dns-mock

# 18. dns-mcp — servidor MCP para agentes de IA; aqui por stdio, como um cliente o chama
docker run --rm -i -e DNS_MCP_RESOLVER=1.1.1.1 tmsoftbrasil/dns-mcp -stdio
```

</details>

<details>
<summary><b>Abrir um terminal com todas as ferramentas</b></summary>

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

</details>

## Instalar a partir do código

É preciso Go 1.22 ou mais novo. No Debian 13 e no Ubuntu 24.04 (no Debian 12, use o `golang-go` de
`bookworm-backports`):

```bash
sudo apt update && sudo apt install -y golang-go make git ca-certificates bind9-dnsutils openssl
git clone https://github.com/patrickbrandao/dns-toolkit.git && cd dns-toolkit
make build          # gera todos os programas em bin/
```

Para gerar um só, use `make dns-query`, por exemplo. O `dns-mcp` exige o Go 1.26, que o comando `go` baixa
sozinho. Em um Debian 13 limpo, `sudo bash scripts/dev-setup.sh` instala, compila e testa tudo.

## Dúvidas comuns

**Preciso saber programar?** Não. Basta copiar um comando para o terminal, ou perguntar a uma IA ligada ao
`dns-mcp`.

**Posso estragar meu domínio?** Só dois programas alteram registros, e só quando você pede: o `dns-update`, com
`-add`, `-delete` ou `-test`, e o `dns-bench`, com `-update-zone`. Ainda assim, o servidor precisa aceitar. No
`dns-mcp`, as alterações vêm desligadas. O `dns-bench` e o `dns-resolver-burn` também geram carga: use-os apenas
em servidores seus.

**Corrigi o registro e nada mudou.** Os resolvedores guardam a resposta antiga por um tempo, o TTL. O
`dns-propagation` mostra quem já tem a nova.

**Um FAIL é sempre grave?** Nem sempre. O final do relatório separa o que é obrigatório do que é opcional.
Comece pelo que é obrigatório; um erro costuma causar os outros.

### Glossário

| Palavra | Em português claro |
|---|---|
| **Zona** | O conjunto de registros de um domínio |
| **Delegação** | O aviso, no domínio pai, de quais servidores cuidam do seu |
| **Resolvedor** | O servidor que procura a resposta para você |
| **Autoritativo** | O servidor que tem a resposta original, e não uma cópia |
| **Cache e TTL** | A cópia guardada pelo resolvedor, e por quanto tempo ela vale |
| **Glue** | O endereço dos servidores do domínio, guardado no domínio pai |
| **SPF, DKIM, DMARC** | Registros que ajudam a provar que um e-mail é mesmo seu |
| **CAA** | Lista de quem pode emitir o certificado do seu site |
| **DNSSEC** | Assinatura que prova que a resposta não foi falsificada |
| **NXDOMAIN** | "Esse nome não existe" |
| **SERVFAIL** | "Tentei e não consegui"; muitas vezes, DNSSEC com defeito |

## Para quem desenvolve

```bash
make check          # formatação, análise e testes, sem internet
make demo           # sobe o servidor de laboratório e roda um relatório completo
make homologation   # compara tudo com o BIND, o dig e a internet
make docker         # gera as imagens; IMAGE_PREFIX=registro.exemplo/projeto muda o registro
```

Só a biblioteca padrão do Go é usada; a exceção é o SQLite do `dns-mcp`. Leia o [AGENTS.md](AGENTS.md) antes de
contribuir. Veja também o [roteiro](docs/ROADMAP.md), as [decisões do projeto](docs/DECISIONS.md), a
[relação entre verificações e RFCs](docs/RFC-CHECKLIST.md), a [homologação](docs/HOMOLOGACAO.md) e o
[esquema do JSON](docs/report.schema.json).

<details>
<summary><b>Estrutura do código</b></summary>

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
cmd/dns-mcp/          servidor MCP para agentes de IA (módulo à parte)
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
internal/programs/   corpo de cada programa
internal/dnsmcp/     ferramentas, instruções e tarefas do dns-mcp
internal/mcp/        protocolo MCP
internal/diagnose/   diagnósticos próprios do dns-mcp
internal/maildns/    SPF, DKIM, DMARC, MTA-STS e BIMI
internal/netinfo/    RDAP, WHOIS, RIPEstat e outros serviços
internal/lookup/     consultas com cache, para os diagnósticos
internal/store/      tarefas e histórico
internal/valkey/     cliente do cache Valkey
internal/realip/     endereço do cliente atrás de proxy
internal/cli/        flags e saída comuns
internal/sensor/     cadastro e validação de sensores
internal/monitor/    sondagem e mudança de estado
internal/notify/     stdout, JSON Lines, syslog e webhook
internal/ui/         renderização ANSI
internal/mockdns/    zona de teste + servidor mock
docker/               entrada e shell das imagens
scripts/homologation/  casos de homologação
scripts/fuzzcorpus/  grava pacotes do mock como entrada do fuzzing
docs/<PROGRAMA>.md     manual de cada programa
docs/SAIDA.md          formatos de saída
docs/RFC-CHECKLIST.md  mapa verificação → RFC
docs/PERFIS.md         perfis zonemaster e icann-rst, e o que não cobrem
docs/FUZZING.md        entradas ao acaso nos leitores, local e toda noite no GitHub
docs/DECISIONS.md     decisões que valem para o projeto, com o motivo
docs/report.schema.json  esquema do JSON dos relatórios
```

</details>

## Limitações

- Não substitui auditorias completas, como as do Zonemaster e do DNSViz. Se elas estiverem instaladas,
  `dns-delegation -external` as chama e junta o que dizem.
- DNS sobre QUIC (DoQ) não é testado: a biblioteca padrão do Go ainda não oferece QUIC.
- O laboratório `dns-mock -lab` só funciona no Linux ou no Docker.

## Licença

Copyright 2026 Patrick Brandão. Apache License 2.0 — veja [LICENSE](LICENSE) e
[NOTICE](NOTICE).

Ícone do canivete feito por [Smashicons](https://www.flaticon.com/authors/smashicons), de
[www.flaticon.com](https://www.flaticon.com/free-icon/swiss-army-knife_1973441), sob a licença do Flaticon.
