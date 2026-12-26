# Arquitetura e roteiro

## Objetivo

Um conjunto de programas para testar e monitorar servidores DNS, recursivos e
autoritativos:

- comandos separados por finalidade, cada um produzido individualmente;
- novos comandos a partir do relatório de pesquisa `tmp/DNS-TOOLS-RESEARCH.md`, que é local e não
  é publicado (as seções citadas abaixo, como §4.1, são dele);
- monitoramento em execução única ou contínua, com falhas em stdout, syslog,
  JSON Lines e webhook;
- uma imagem Docker por ferramenta e uma imagem bundle com todas, com shell para testes;
- saída em texto, JSON e JSON Lines, com e sem cores, em todos os comandos
  ([SAIDA.md](SAIDA.md));
- por último, software desktop e mobile ([condições abaixo](#desktop-e-mobile)).

## Estrutura

```
cmd/<programa>/      um programa por diretório; só flags, validação e saída
internal/            bibliotecas compartilhadas por todos os programas
Dockerfile           um alvo por programa de cmd/, mais o bundle
```

Regras:

1. **Um diretório em `cmd/` é um programa**, com nome no formato `dns-xxxx`. O Makefile os descobre sozinho:
   `make <programa>` gera o binário e `make docker-<programa>` gera a imagem.
2. **A lógica fica em `internal/`.** Um programa não importa outro. O corpo de cada um está em
   `internal/programs`, para que o `dns-mcp` os tenha dentro de si.
3. **Só a biblioteca padrão do Go.** A exceção é o SQLite do `dns-mcp`, que por isso é um módulo à parte,
   em `cmd/dns-mcp` ([DEC-010](DECISIONS.md)).

## Programas

| Programa | Finalidade | Origem | Estado |
|---|---|---|---|
| `dns-compliance` | Conformidade com RFCs | projeto original | pronto |
| `dns-mock` | Servidor DNS de laboratório, com falhas simuladas | projeto original; relatório §7.2.4 | pronto |
| `dns-monitor` | Monitoramento único ou contínuo | objetivo; relatório §6.1 | pronto |
| `dns-delegation` | Delegação e consistência entre os NS de uma zona | relatório §4.1 e §7.1.2 | pronto |
| `dns-compare` | Diferenças entre servidores, antes e depois de mudanças | relatório §7.2.3, e §7.3.3, só a partir deste computador | pronto |
| `dns-propagation` | Propagação de um registro em vários resolvedores, também nos das sondas do RIPE Atlas | relatório §4.6 e §7.3.3 | pronto |
| `dns-bench` | Carga medida, com limite de taxa e duração | relatório §7.2.1 | pronto |
| `dns-resolver-burn` | Estresse de alto desempenho e baixo consumo para endurecer resolvedores | antigo `dns-stress`, relatórios `tmp/DNS-STRESS*.md` | pronto |
| `dns-amp-scan` | Servidores que amplificam ataques | relatório `tmp/AMPSCAN-DNS.md`, também local | pronto |
| `dns-query` | Consulta com controle total | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-trace` | Caminho da raiz à resposta | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-validate` | Validação DNSSEC e DANE | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-keys` | Chaves, DS, CDS e âncoras | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-zonecheck` | Verificação de zona inteira | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-update` | Atualizações dinâmicas | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-capture` | Análise de tráfego capturado | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-mdns` | DNS multicast e descoberta de serviços | [equivalências](EQUIVALENCIAS.md) | pronto |
| `dns-mcp` | Servidor MCP: todas as ferramentas para um agente de IA | [pedido do responsável](DNS-MCP.md) | pronto |

"Pronto" quer dizer implementado e
testado; a homologação é feita pelo responsável do projeto.

## Monitoramento

O monitoramento é uma biblioteca, usada pelo [`dns-monitor`](DNS-MONITOR.md):

- `internal/sensor`: cadastro de sensores. Um sensor é um servidor recursivo com
  nomes de teste, ou um servidor autoritativo com seus domínios.
- `internal/monitor`: agenda, execução e mudança de estado (falha e recuperação).
- `internal/notify`: destinos stdout, syslog, JSON Lines e webhook.

A biblioteca padrão do Go não tem `log/syslog` no Windows, então o protocolo é
implementado em `internal/notify`.

## Desktop e mobile

**Não desenvolver agora.** Só depois que todas as ferramentas para Linux (Docker) e Mac
(terminal) estiverem prontas e homologadas. O responsável do projeto dirá quando começar
e quais são as especificações de cada aplicativo.

O que já está definido:

- **Desktop** (Windows, macOS, Linux): monitoramento de DNS recursivo e autoritativo,
  com cadastro de sensores (servidores autoritativos e seus domínios, servidores
  recursivos).
- **Mobile** (iOS, Android): monitoramento de servidores DNS.

## Pendências do relatório

Recomendações do relatório ainda não atendidas, ou só em parte:

- DNS sobre QUIC (§7.2.2): inviável só com a biblioteca padrão do Go. Conferido no Go 1.27: o
  `crypto/tls` faz só o aperto de mãos, e o transporte existe apenas como pacote interno.

## Fases

1. Estrutura de programas independentes e imagens Docker. **Concluída.**
2. Correção dos cinco problemas conhecidos do `dns-compliance`. **Concluída.**
3. `dns-monitor` e as bibliotecas de sensores, monitoramento e notificação.
   **Concluída.**
4. Demais comandos propostos: `dns-delegation`, `dns-compare`, `dns-propagation` e
   `dns-bench`. **Concluída.**
5. Homologação de todas as ferramentas no Linux (Docker) e no Mac (terminal).
   **Concluída:** versão 1.3.1 aprovada pelo responsável do projeto em 24/12/2026, com o
   resultado em [HOMOLOGACAO.md](HOMOLOGACAO.md).
6. Comandos próprios para os testes das ferramentas do guia do Alpine, em
   [EQUIVALENCIAS.md](EQUIVALENCIAS.md). **Concluída:** homologada com a versão 1.6.0,
   aprovada pelo responsável do projeto em 24/12/2026.
7. Pendências pequenas do relatório: os dois testes de EDNS que faltavam (§7.1.3), nota e
   achados principais (§7.1.4), falhas simuladas no `dns-mock` (§7.2.4) e esquema JSON
   versionado (§7.3.4). **Concluída:** versão 1.6.0 aprovada pelo responsável do projeto em
   24/12/2026.
8. Texto, JSON e JSON Lines, com e sem cores, em todos os programas, e shell em todas as
   imagens. **Concluída:** versão 1.7.0 aprovada pelo responsável do projeto em 24/12/2026.
9. Detecção de amplificação, a partir de `tmp/AMPSCAN-DNS.md`: `dns-amp-scan`, dois testes no
   `dns-compliance` e a falha `open-resolver` no `dns-mock`. **Concluída:** versão 1.8.0
   aprovada pelo responsável do projeto em 24/12/2026. O mDNS exposto ficou só no `dns-amp-scan`,
   porque não é conformidade de um servidor DNS.
10. Estresse de alto desempenho para endurecimento de resolvedores, a partir do `dns-stress` e
    dos relatórios `tmp/DNS-STRESS*.md`: `dns-resolver-burn` e `internal/burn`. **Concluída.**
11. Pendências restantes do relatório: nível da RFC em cada resultado (§7.1.1), prova de
    inexistência defeituosa no laboratório (§7.2.4), fuzzing toda noite (§7.2.5), perfis
    `zonemaster` e `icann-rst` (§7.3.1), reenvio de uma captura (§7.2.3), ferramentas externas
    (§7.3.2) e sondas do RIPE Atlas (§7.3.3). **Concluída:** versões 1.10.0 a 1.15.2 aprovadas pelo
    responsável do projeto em 25/12/2026. Criar uma medição no RIPE Atlas, que precisa de chave e
    gasta créditos, só foi testado com um servidor local.
12. Desktop e mobile, só quando o responsável do projeto pedir.
