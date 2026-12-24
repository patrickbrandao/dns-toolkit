# Arquitetura e roteiro

## Objetivo

Um conjunto de programas para testar e monitorar servidores DNS, recursivos e
autoritativos:

- comandos separados por finalidade, cada um produzido individualmente;
- novos comandos a partir do relatório [DNS-TOOLS-RESEARCH.md](../DNS-TOOLS-RESEARCH.md);
- monitoramento em execução única ou contínua, com falhas em stdout, syslog,
  JSON Lines e webhook;
- aplicativo desktop (Windows, macOS, Linux) com cadastro de sensores;
- aplicativo mobile (iOS, Android);
- uma imagem Docker por ferramenta e uma imagem bundle com todas.

## Estrutura

```
cmd/<programa>/      um programa por diretório; só flags, validação e saída
internal/            bibliotecas compartilhadas por todos os programas
apps/<aplicativo>/   aplicativos gráficos, cada um com seu go.mod (ainda não existe)
Dockerfile           um alvo por programa de cmd/, mais o bundle
```

Regras:

1. **Um diretório em `cmd/` é um programa.** O Makefile os descobre sozinho:
   `make <programa>` gera o binário e `make docker-<programa>` gera a imagem.
2. **A lógica fica em `internal/`.** Um programa não importa outro.
3. **Aplicativos gráficos ficam em módulos separados.** Eles precisam de
   dependências externas e de CGO; com um `go.mod` próprio, os comandos
   continuam só com a biblioteca padrão. Com o caminho `dnstoolkit/apps/<nome>`,
   o módulo ainda pode importar `dnstoolkit/internal/...`.
4. **Desktop e mobile não entram no bundle Docker**, que é só de linha de comando.

## Programas

| Programa | Finalidade | Origem | Estado |
|---|---|---|---|
| `dnscompliance` | Conformidade com RFCs | projeto original | pronto |
| `dnsmock` | Servidor DNS de laboratório | projeto original | pronto |
| `dnsmonitor` | Monitoramento único ou contínuo | objetivo; relatório §6.1 | próximo |
| `dnscompare` | Diferenças entre servidores, antes e depois de mudanças | relatório §7.2.3 e §7.3.3 | proposto |
| `dnsdelegation` | Delegação e consistência entre os NS de uma zona | relatório §4.1 e §7.1.2 | proposto |
| `dnspropagation` | Propagação de um registro em vários resolvedores | relatório §4.6 | proposto |
| `dnsbench` | Carga medida, com limite de taxa e duração | relatório §7.2.1 | proposto, a confirmar |

Os nomes dos programas propostos são provisórios.

## Monitoramento

O monitoramento será uma biblioteca, usada pelo `dnsmonitor` e pelos aplicativos:

- `internal/sensor`: cadastro de sensores. Um sensor é um servidor recursivo com
  nomes de teste, ou um servidor autoritativo com seus domínios.
- `internal/monitor`: agenda, execução e mudança de estado (falha e recuperação).
- `internal/notify`: destinos stdout, syslog, JSON Lines e webhook.

A biblioteca padrão do Go não tem `log/syslog` no Windows, então ali o destino
syslog terá de ser enviado pela rede.

## Desktop e mobile

A escolha da biblioteca gráfica está em aberto. Consulta à documentação em
24/dez/2026:

| Opção | Desktop | Mobile | Observação |
|---|---|---|---|
| Fyne | Windows, macOS, Linux | Android, iOS | Interface em Go, um código para tudo; exige CGO |
| Wails v3 | estável em Windows, macOS, Linux | experimental | Interface em HTML/JS; exige Go 1.26 ou mais novo |

Recomendação: **Fyne**, por cobrir os cinco sistemas com o mesmo código em Go. Nas
duas opções, gerar para iOS exige um Mac com Xcode.

iOS e Android limitam a execução em segundo plano. Para alertas contínuos no
celular, o aplicativo deve consultar um `dnsmonitor` rodando em um servidor, em
vez de sondar sozinho.

## Fases

1. Estrutura de programas independentes e imagens Docker. **Concluída.**
2. Correção dos cinco problemas conhecidos do `dnscompliance` (abaixo).
3. `dnsmonitor` e as bibliotecas de sensores, monitoramento e notificação.
4. Aplicativo desktop com cadastro de sensores.
5. Aplicativo mobile.
6. Demais comandos propostos, um de cada vez.

## Problemas conhecidos

- O relatório diz "all checks passed" mesmo quando o servidor recusa a zona.
- A consulta DNSKEY não é refeita por TCP quando a resposta vem truncada.
- O `jitter_ms` do JSON é calculado sobre amostras já ordenadas.
- O texto de RRSIG inclui os bytes do nome do assinante na assinatura.
- Uma violação de truncamento reprova o servidor, embora o `AGENTS.md` limite os
  itens obrigatórios a UDP, TCP e cabeçalho.
