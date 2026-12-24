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
3. **Aplicativos gráficos ficam em `apps/`, um módulo separado.** Eles precisam de
   dependências externas e de CGO; com um `go.mod` próprio, os comandos
   continuam só com a biblioteca padrão. Com o caminho `dnstoolkit/apps`, o
   módulo ainda pode importar `dnstoolkit/internal/...`. Cada aplicativo é
   compilado sozinho.
4. **Desktop e mobile não entram no bundle Docker**, que é só de linha de comando.

## Programas

| Programa | Finalidade | Origem | Estado |
|---|---|---|---|
| `dnscompliance` | Conformidade com RFCs | projeto original | pronto |
| `dnsmock` | Servidor DNS de laboratório | projeto original | pronto |
| `dnsmonitor` | Monitoramento único ou contínuo | objetivo; relatório §6.1 | pronto |
| `dnsmonitor-desktop` | Monitor com janela e cadastro de sensores | objetivo | pronto |
| `dnsmonitor-mobile` | Acompanhar um `dnsmonitor` pelo celular | objetivo | pronto, falta gerar e testar em aparelhos |
| `dnscompare` | Diferenças entre servidores, antes e depois de mudanças | relatório §7.2.3 e §7.3.3 | proposto |
| `dnsdelegation` | Delegação e consistência entre os NS de uma zona | relatório §4.1 e §7.1.2 | proposto |
| `dnspropagation` | Propagação de um registro em vários resolvedores | relatório §4.6 | proposto |
| `dnsbench` | Carga medida, com limite de taxa e duração | relatório §7.2.1 | proposto, a confirmar |

Os nomes dos programas propostos são provisórios.

## Monitoramento

O monitoramento é uma biblioteca, usada pelo [`dnsmonitor`](DNSMONITOR.md) e pelos
aplicativos:

- `internal/sensor`: cadastro de sensores. Um sensor é um servidor recursivo com
  nomes de teste, ou um servidor autoritativo com seus domínios.
- `internal/monitor`: agenda, execução e mudança de estado (falha e recuperação).
- `internal/notify`: destinos stdout, syslog, JSON Lines e webhook.
- `internal/monitorapi`: API de consulta do `dnsmonitor`, usada pelo celular.
- `internal/monitorconf`: arquivo de configuração, o mesmo para todos.

A biblioteca padrão do Go não tem `log/syslog` no Windows, então o protocolo é
implementado em `internal/notify`.

## Desktop e mobile

O [aplicativo desktop](DESKTOP.md) e o [mobile](MOBILE.md) usam o **Fyne**. Comparação feita em 24/dez/2026:

| Opção | Desktop | Mobile | Observação |
|---|---|---|---|
| Fyne | Windows, macOS, Linux | Android, iOS | Interface em Go, um código para tudo; exige CGO |
| Wails v3 | estável em Windows, macOS, Linux | experimental | Interface em HTML/JS; exige Go 1.26 ou mais novo |

O Fyne cobre os cinco sistemas com o mesmo código em Go. Nas duas opções, gerar para iOS exige um Mac com Xcode.

iOS e Android limitam a execução em segundo plano, então o aplicativo não sonda
sozinho: ele consulta um `dnsmonitor` rodando em um servidor. Avisar com o
aplicativo fechado exigiria notificações push (FCM e APNs), que não existem ainda.

## Fases

1. Estrutura de programas independentes e imagens Docker. **Concluída.**
2. Correção dos cinco problemas conhecidos do `dnscompliance`. **Concluída.**
3. `dnsmonitor` e as bibliotecas de sensores, monitoramento e notificação.
   **Concluída.**
4. Aplicativo desktop com cadastro de sensores. **Concluída.**
5. Aplicativo mobile e API de consulta do `dnsmonitor`. **Código concluído;** falta
   gerar e testar em aparelhos.
6. Demais comandos propostos, um de cada vez.
