# dns-mcp

Servidor MCP ([Model Context Protocol](https://modelcontextprotocol.io)) com todas as ferramentas
deste projeto, mais diagnósticos que só existem aqui. Um agente de IA ligado a ele trabalha como
um engenheiro de DNS: descobre a causa de uma falha, mostra a prova e diz o que corrigir.

É um binário só. Chave de acesso, histórico em SQLite e cache em Valkey são opcionais.

## Uso rápido

```bash
dns-mcp -tools                                              # o que ele oferece
dns-mcp -call dns_health -args '{"name":"example.com"}'     # uma ferramenta, sem cliente
dns-mcp -stdio                                              # para um cliente deste computador
dns-mcp                                                     # HTTP em http://127.0.0.1:8053/mcp
```

### Ligar a um cliente

No Claude Code, por stdio, sem servidor em execução:

```bash
claude mcp add dns -- dns-mcp -stdio
```

Ou por HTTP, com chave:

```bash
claude mcp add --transport http dns https://dns-mcp.example.com/mcp --header "Authorization: Bearer <chave>"
```

Nos clientes que usam um arquivo `mcpServers`, como o Claude Desktop e o Cursor:

```json
{
  "mcpServers": {
    "dns": { "command": "/usr/local/bin/dns-mcp", "args": ["-stdio"] }
  }
}
```

Com Docker, o comando é `docker` e os argumentos são
`["run", "--rm", "-i", "-e", "DNS_MCP_RESOLVER=1.1.1.1", "tmsoftbrasil/dns-mcp", "-stdio"]`. Defina sempre
`DNS_MCP_RESOLVER` em contêineres: o resolvedor interno do Docker pode trocar `SERVFAIL` por `NXDOMAIN`, e a causa
do problema desaparece.

O [README](../README.md#5-use-no-opencode) mostra também o opencode.

### Servidor para a rede

```bash
dns-mcp -new-key        # mostra uma chave e o SHA-256 dela
DNS_MCP_LISTEN=:8053 DNS_MCP_TOKEN_FILE=/run/secrets/chave DNS_MCP_DATABASE=/var/lib/dns-mcp.db dns-mcp
```

Com Docker, use o [exemplo de compose](examples/dns-mcp-compose.yml), que sobe o servidor com
SQLite e Valkey, ou o [exemplo com Traefik](examples/dns-mcp-traefik.yml), que traz HTTPS com certificado
automático ([passo a passo](../README.md#servidor-mcp-com-docker-traefik-e-chave)). A imagem escuta em `:8053` e, por isso, **só começa com uma chave**.

## Como o agente trabalha

Comece por uma destas:

- **`dns_health`**: "o que há de errado com este domínio?". Verifica ao mesmo tempo delegação,
  DNSSEC, registros, certificados e e-mail, e aponta a causa principal, com a correção.
- **`dns_resolver_check`**: "o resolvedor está bom?". Diz também se ele confia na chave atual da raiz,
  quando ele tem a sentinela da RFC 8509 (BIND, Unbound e Knot têm; vários resolvedores públicos, não). Sem
  `server`, testa só o primeiro do sistema e lista os outros em `system_resolvers_not_tested`.
- **`dns_cache_check`**: "mudei o registro e ainda vejo o antigo".
- **`dns_caa`**: "por que o certificado não renova?". Com `authority`, `account` e `method`, diz se aquele
  pedido seria aceito. Veja [CAA por conta e por método](#caa-por-conta-e-por-método).
- **`mail_health`**: "meu e-mail cai em spam".
- **`dns_network_check`**: "o problema é a rede de onde eu pergunto?".

Cada resultado traz um resumo de uma linha, os problemas em ordem de gravidade, a causa, a correção,
a RFC e a próxima ferramenta a usar. O que não pôde ser verificado aparece como inconclusivo, não como
defeito. O servidor também entrega ao cliente:

- **instruções** de método, lidas ao conectar;
- **9 prompts**: `diagnose`, `dnssec-incident`, `intermittent`, `mail-deliverability`,
  `propagation`, `migration`, `key-rollover`, `resolver-audit` e `security-audit`;
- **14 recursos**: 9 roteiros de diagnóstico e 5 tabelas de referência;
- a habilidade **`dns-engineer`**, para clientes com a extensão de *skills*.

### CAA por conta e por método

Um registro CAA pode limitar também a conta (`accounturi`) e o modo de provar o controle do nome
(`validationmethods`), como na RFC 8657:

```
example.com. CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123; validationmethods=dns-01"
```

O Let's Encrypt já obedece a esses limites, e todas as autoridades públicas são obrigadas a partir de
15/03/2027 ([regras do CA/B Forum](https://github.com/cabforum/servercert/blob/main/docs/BR.md)). Um erro
neles impede a renovação. O `dns_caa` acusa:

| Verificação | O que acha |
|---|---|
| `caa.syntax` | valor malformado, que vale como "ninguém": ponto e vírgula no fim, espaço dentro da lista |
| `caa.parameters` | condição que ninguém consegue cumprir (conta repetida ou que não é URI, método desconhecido, `http-01` para curinga) e limite que não limita (nome escrito errado, outro registro sem condições para a mesma autoridade) |
| `caa.allowed` | se a autoridade, a conta e o método pedidos passam; para `*.nome`, vale o `issuewild` |

## Ferramentas

São 55 por padrão, em grupos, e mais 4 que é preciso ligar. `dns-mcp -tools` mostra a descrição
de cada uma.

| Grupo | Ferramentas |
|---|---|
| `query` | `dns_health`, `dns_overview`, `dns_query`, `dns_trace`, `dns_compare`, `dns_compare_subnets`, `dns_snapshot`, `dns_snapshot_compare`, `dns_propagation` |
| `zone` | `dns_delegation`, `dns_validate`, `dns_dane`, `dns_keys`, `dns_transfer`, `dns_zonecheck`, `dns_caa`, `dns_dangling`, `dns_nsec_walk`, `dns_lookalikes`, `dns_change_review`, `dns_update_check` |
| `server` | `dns_compliance`, `dns_resolver_check`, `dns_cache_check`, `dns_path_mtu`, `tls_check` |
| `mail` | `mail_health`, `mail_spf_test`, `mail_blocklist`, `mail_servers` |
| `network` | `dns_network_check` |
| `external` | `rdap_lookup`, `whois_lookup`, `ip_info`, `cert_transparency`, `dns_global_check` |
| `monitor` | `dns_probe`, `dns_monitor` |
| `load` | `dns_bench`, `dns_resolver_burn`, `dns_amp_scan`, `dns_replay` |
| `capture` | `dns_capture` |
| `lab` | `dns_mock` |
| `reference` | `dns_record_check`, `dns_decode`, `dns_calc`, `dns_explain` |
| `jobs` | `dns_job_get`, `dns_job_list`, `dns_job_cancel`, `dns_history_list`, `dns_history_get`, `dns_history_compare`, `server_status` |
| `write` (desligado) | `dns_update` |
| `local` (desligado) | `dns_capture_live`, `dns_mdns` |
| `external`, só com `atlas_key_file` | `dns_atlas` |

`dns_query`, `dns_overview`, `dns_health`, `dns_change_review`, `dns_zonecheck` e `dns_record_check` conferem o
conteúdo dos registros e dão a cada um uma
[nota de 0 a 100](DNS-ZONECHECK.md#nota-dos-registros). Em `dns_query`, `checks` traz só os registros com algo a
dizer, e `records_judged`, quantos foram conferidos; só uma falha, não um aviso, conta como problema. Nas
outras, `record_scores` traz a média e os piores registros, e o resumo cita o de menor nota.

### Vigiar um valor

`dns_probe` e `dns_monitor` aceitam `expect`, os valores que a resposta tem de ter, e `expect_exact`, que acusa
também um valor a mais. É o modo de perceber que alguém mudou um registro:

```bash
dns-mcp -call dns_probe -args '{"server":"1.1.1.1","names":["www.example.com"],"expect":["192.0.2.10"],"expect_exact":true}'
```

### Laboratório e troca da chave da raiz

`dns_mock` com `lab` sobe uma raiz, um TLD e 17 zonas, certas e quebradas (só no Linux ou no Docker). Com
`root_rollover`, a raiz fica como a da internet a partir de 11/01/2027. `dns_delegation`, `dns_trace`,
`dns_validate` e `dns_keys` usam o laboratório com `root_server` (`127.0.0.1:5533`), e as duas últimas aceitam
`trust_anchors`, as âncoras que o `dns_mock` mostra ao iniciar. Com as duas âncoras, ou só com a nova, tudo é seguro;
só com a antiga, tudo é falso.

### Programas

Os 17 programas do projeto estão dentro do binário: `dns-mcp run dns-query @1.1.1.1 example.com` é
o mesmo que o próprio `dns-query`. Um teste confere que cada opção deles está numa ferramenta ou numa lista, com o
motivo, das que ficaram de fora: arquivos e certificados do operador, por exemplo.

### Serviços de terceiros

O grupo `external` pergunta por HTTP ou WHOIS a serviços públicos: rdap.org, RIPEstat, crt.sh (e
Cert Spotter, quando ele falha), Globalping e, por DNS, Team Cymru. Eles ficam sabendo o nome ou o
endereço consultado. `mail_health` busca a política MTA-STS no próprio domínio, e
`mail_blocklist` pergunta às listas. Para não usar o grupo: `"tools": {"disable": ["external"]}`.

## Tarefas demoradas, histórico e cache

- **Tarefas:** o que passa de 45 segundos (`limits.wait`) segue em segundo plano. O agente recebe um
  `job_id` e lê o fim com `dns_job_get`. Monitores ficam até `dns_job_cancel`. O programa também aceita
  a extensão de *tasks* do MCP, nos clientes que a têm.
- **Histórico:** cada resultado fica guardado por 30 dias. `dns_history_compare` mostra o que mudou
  entre duas verificações.
- **SQLite** (`database`): tarefas e histórico sobrevivem a um reinício, e os monitores voltam
  sozinhos. Outra tarefa que estava em execução passa a "interrompida". Sem ele, fica tudo em memória.
- **Valkey** (`valkey`): guarda respostas de serviços externos e de consultas repetidas. Se ele cair, o
  programa usa a memória e volta a ele sozinho.

O SQLite guarda, junto de cada resultado, o nome da chave, `client_ip`, `client_ip_source` e
`peer_ip`. Trate o arquivo como um registro de auditoria.

## Configuração

Tudo é opcional. O arquivo é JSON (`-config`), e as variáveis de ambiente valem mais que ele. Um
exemplo completo está em [examples/dns-mcp.json](examples/dns-mcp.json); `dns-mcp -check` confere
sem subir o servidor.

| No arquivo | Variável | Padrão | O que faz |
|---|---|---|---|
| `http.listen` | `DNS_MCP_LISTEN` | `127.0.0.1:8053` | Endereço do servidor; também `-listen` |
| `http.path` | `DNS_MCP_PATH` | `/mcp` | Caminho do MCP |
| `http.respond` | `DNS_MCP_RESPOND` | `auto` | `auto`, `json` ou `sse` |
| `http.old_sse` | `DNS_MCP_SSE` | `false` | Também o transporte antigo, `/sse` e `/messages` |
| `http.allowed_hosts` | `DNS_MCP_ALLOWED_HOSTS` | | Nomes aceitos em `Host` |
| `http.allowed_origins` | `DNS_MCP_ALLOWED_ORIGINS` | este computador | Origens aceitas de navegadores |
| `http.tls_cert`, `http.tls_key` | `DNS_MCP_TLS_CERT`, `DNS_MCP_TLS_KEY` | | HTTPS no próprio programa |
| `keys` | `DNS_MCP_TOKEN` ou `DNS_MCP_TOKEN_FILE` | | Chaves de acesso ([abaixo](#chaves)) |
| `allow_open` | `DNS_MCP_ALLOW_OPEN` | `false` | Atende a rede **sem** chave |
| `database` | `DNS_MCP_DATABASE` | | Arquivo SQLite |
| `valkey` | `DNS_MCP_VALKEY` | | `valkey://[usuário:senha@]servidor:6379/0`; `valkeys://` com TLS |
| `history.days`, `history.max`, `history.max_bytes` | | 30, 10000, 1 GB | Quanto o histórico guarda; o que vier primeiro |
| `limits.requests_per_minute` | | 240 | Por chave ou, sem chaves, por cliente; 0 não limita |
| `limits.calls`, `limits.jobs` | | 16, 8 | Ferramentas ao mesmo tempo; tarefas por chave |
| `limits.wait`, `limits.result_bytes` | | `45s`, 60000 | Espera antes de virar tarefa; tamanho da resposta |
| `dns.resolver` | `DNS_MCP_RESOLVER` | o do sistema | Aceita `tcp://`, `dot://` e `https://` |
| `dns.timeout`, `dns.ipv4_only` | `DNS_MCP_IPV4_ONLY` (o segundo) | `3s`, `false` | Consultas |
| `dns.root`, `dns.port` | | internet, 53 | Raiz e porta de um laboratório |
| `tools.enable`, `tools.disable` | `DNS_MCP_ENABLE`, `DNS_MCP_DISABLE` | | Grupos ou ferramentas |
| `targets.deny` | `DNS_MCP_DENY` | | Endereços e redes proibidos às ferramentas |
| `allow_public_load` | `DNS_MCP_ALLOW_PUBLIC_LOAD` | `false` | Testes de carga fora de redes privadas |
| `tsig_files` | | | Nome dado ao agente e arquivo do `tsig-keygen` |
| `files` | `DNS_MCP_FILES` | | Pasta cujos arquivos (zonas e capturas) o agente pode ler |
| `atlas_key_file` | `DNS_MCP_ATLAS_KEY_FILE` | | Chave do RIPE Atlas; liga `dns_atlas`, que gasta créditos |
| `services` | | públicos | Endereços de `rdap`, `ripestat`, `certificate_transparency` e `globalping` |
| | `TRUSTED_PROXIES` | faixas privadas | Proxies reversos aceitos ([abaixo](#atrás-de-um-proxy-reverso)) |

Nas variáveis, listas são separadas por vírgula.

### Chaves

Cada chave tem `name` e um só entre `key`, `key_sha256`, `key_env` e `key_file`. Com `key_sha256`, a
configuração não guarda o segredo. Também podem ter:

- `tools`: grupos ou ferramentas permitidos; sem isso, todos;
- `admin`: vê tarefas e histórico de todas as chaves. As outras só veem os seus.

A chave das variáveis chama-se `default` e é `admin`. O mínimo são 24 caracteres.

## Segurança

O padrão é seguro para um computador só. Antes de abrir para a rede, saiba que:

- **Sem chave, o programa só escuta em loopback.** Em outro endereço, ele não começa, a não ser com
  `allow_open`. Use HTTPS, no próprio programa ou no proxy: a chave vai em cada pedido.
- **Quem tem a chave faz este servidor abrir conexões** a endereços e portas que escolher, também na rede
  interna dele (`tls_check`, por exemplo, aceita qualquer porta). É para isso que ele serve. Feche o que não deve ser alcançado em `targets.deny`, dê a cada
  agente só as ferramentas de que precisa (`keys[].tools`) e isole o servidor na rede.
- **Carga e exposição** (`dns_bench`, `dns_resolver_burn`, `dns_amp_scan`, `dns_replay`) só aceitam
  redes privadas, com os mesmos limites dos programas. `allow_public_load` libera o resto: use só
  contra servidores seus, ou com autorização.
- **Nada muda no DNS** por padrão. `dns_update` precisa de `tools.enable` e continua com a chave TSIG no
  servidor: o agente conhece só o nome dela.
- **Arquivos** só dentro de `files`, também através de links simbólicos.
- **Texto de fora não é ordem.** Registros TXT, WHOIS e faixas SMTP são escritos por estranhos. As
  instruções avisam o agente, e os caracteres de controle são retirados.
- O endereço de quem pergunta vai para o log, e as chaves e os argumentos, não.

### Atrás de um proxy reverso

`X-Forwarded-For` e `X-Real-IP` só valem quando a conexão vem de um proxy confiável. Sem
`TRUSTED_PROXIES`, são confiáveis as faixas privadas e reservadas, inclusive a `100.64.0.0/10`. Com ela,
**só** os endereços da lista; um valor inválido impede o início.

- **Se houver clientes em redes privadas, VPN, Tailscale ou CGNAT, defina `TRUSTED_PROXIES` com o endereço
  exato do proxy.** Senão, um deles pode dizer que é outro.
- O contêiner não deve publicar portas: só o proxy deve alcançá-lo.
- O proxy não deve aceitar `X-Forwarded-*` da internet. No Traefik, não use `forwardedHeaders.insecure`.
- Ponha o nome público em `allowed_hosts`, e não guarde em buffer as respostas SSE do proxy.

`GET /health` responde sem chave se o programa está bem; `dns-mcp -health` faz a pergunta, para o
`healthcheck` da imagem.

## Protocolo

- Revisão **2026-07-28**, sem sessão, e as anteriores desde 2024-11-05, escolhidas pelo cliente.
- HTTP com resposta em JSON ou SSE, `stdio`, e o transporte antigo HTTP+SSE com `http.old_sse`.
- Extensões de *tasks* e *skills*. Progresso e cancelamento.
- Assinatura de recursos e de tarefas com `subscriptions/listen`, só na revisão 2026-07-28. Serve para saber
  quando muda o resultado de uma tarefa (`dns://result/{id}`); os roteiros e as tabelas não mudam.
- Fora: *sampling*, *elicitation*, *roots*, OAuth e o `resources/subscribe` das revisões anteriores. A chave é
  fixa: para OAuth, use um proxy que o faça.

Verificado com o SDK oficial de Python, o MCP Inspector, o Claude Code e o
[conjunto de conformidade oficial](https://github.com/modelcontextprotocol/conformance). Neste
último, 80 verificações passam e 28 não: elas pedem ferramentas de teste próprias (`test_*`), que o
`dns-mcp` não tem, ou o que está fora da lista acima. Os avisos de progresso saem no máximo a cada 200 ms.

## Códigos de saída

| Código | Quando |
|---|---|
| 0 | Encerrado normalmente, ou `-call` sem problemas |
| 1 | `-call` encontrou problemas ou falhou; `-health` sem resposta; não foi possível servir |
| 2 | Uso ou configuração inválidos |

## Outros servidores MCP de DNS

A lista de ferramentas partiu também do que estes projetos oferecem:

| Projeto | O que tem |
|---|---|
| [intodns-mcp](https://github.com/RoscoNL/intodns-mcp-server) | Relatórios de DNS, DNSSEC e e-mail, através do serviço intodns.ai |
| [mclose/dns-mcp](https://github.com/mclose/dns-mcp) | Consultas, DNSSEC, e-mail e listas de bloqueio, em Python |
| [@nslookup-io/mcp-server](https://www.npmjs.com/package/@nslookup-io/mcp-server) | Consultas, propagação e e-mail, através do serviço nslookup.io |
| [@dnsdoctor/mcp](https://github.com/dnsdoctor/mcp) | Diagnóstico e monitoramento, através do serviço dnsdoctor.dev |
| [netdiag-mcp](https://pypi.org/project/netdiag-mcp) | Diagnóstico de rede em geral |
| [globalping-mcp-server](https://github.com/jsdelivr/globalping-mcp-server) | Medições a partir de sondas no mundo todo |

O que muda aqui: as consultas saem do seu servidor, sem conta nem serviço no meio; a cadeia DNSSEC é
validada desde a raiz; e há testes de servidor (conformidade, carga, captura, laboratório), não só de
domínio.

## Licença do SQLite

O `dns-mcp` é o único programa do projeto com código de terceiros: o SQLite, em Go, de
`modernc.org/sqlite`. As licenças estão em
[cmd/dns-mcp/THIRD_PARTY.md](../cmd/dns-mcp/THIRD_PARTY.md) ([DEC-010](DECISIONS.md)). Para compilar, é
preciso o Go 1.26, que o `make dns-mcp` baixa sozinho; os outros programas continuam com o 1.22.
