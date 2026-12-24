# dnsmonitor-desktop

Monitor de servidores DNS com janela, para Windows, macOS e Linux. Faz as mesmas
verificações do [`dnsmonitor`](DNSMONITOR.md) e usa o mesmo arquivo de configuração.

![Janela com quatro sensores](images/dnsmonitor-desktop.png)

## Uso

1. **Novo sensor:** escolha o tipo. Um servidor recursivo pede nomes de teste; um
   autoritativo pede os domínios que ele deve servir.
2. **Testar:** consulta uma vez com o que está preenchido, sem salvar.
3. **Salvar:** grava e começa a monitorar na hora. Editar um sensor não reinicia
   os outros.
4. **Avisos:** liga a notificação do sistema e define arquivo JSON Lines, syslog e
   webhook.

A aba **Eventos** mostra as últimas 500 quedas e recuperações desde que o programa
foi aberto. Para guardar o histórico, configure o arquivo JSON Lines.

| Estado | Significado |
|---|---|
| Aguardando | Ainda não houve resposta à primeira consulta |
| OK | A última consulta passou |
| Instável | Está falhando, mas ainda não atingiu o número de falhas para avisar |
| Falha | Falha confirmada e avisada |

No Windows e no macOS, fechar a janela mantém o monitoramento na bandeja; saia pelo
menu do ícone. No Linux, fechar pergunta se deseja sair, porque muitos ambientes não
têm bandeja.

## Arquivo de configuração

| Sistema | Local |
|---|---|
| Windows | `%AppData%\dns-toolkit\monitor.json` |
| macOS | `~/Library/Application Support/dns-toolkit/monitor.json` |
| Linux | `~/.config/dns-toolkit/monitor.json` |

`-config arquivo` usa outro local. O mesmo arquivo pode ser levado para um servidor e
usado com `dnsmonitor -config`. Se o arquivo tiver erro, o programa explica o problema
e não o altera.

O arquivo é lido só na abertura: não o edite por fora com o programa aberto. Ele pode
conter segredos nos cabeçalhos do webhook, por isso é criado com leitura só para o
dono (no Windows, valem as permissões da pasta).

## Compilar

O programa fica em `apps/dnsmonitor-desktop`, em um módulo Go separado do principal, e
precisa de um compilador C:

| Sistema | Requisitos |
|---|---|
| Windows | gcc, por exemplo do MSYS2 (MinGW-w64) |
| macOS | `xcode-select --install` |
| Debian/Ubuntu | `gcc libgl1-mesa-dev xorg-dev libxkbcommon-dev libwayland-dev` |

```bash
make desktop
```

```bash
make desktop-package
```

O primeiro gera `bin/dnsmonitor-desktop`; o segundo cria em `dist/` o pacote do
sistema em que é executado (`.app`, `.exe` ou `.tar.xz`). Os pacotes não são
assinados: ao baixá-los de outro computador, macOS e Windows mostram um alerta.

## Limites

- Só monitora enquanto está aberto e com o computador ligado. Para vigilância
  contínua, use o `dnsmonitor` em um servidor.
- Duas cópias abertas com o mesmo arquivo monitoram e avisam em dobro, e a última a
  salvar prevalece.
- No macOS, sem assinatura de desenvolvedor, o sistema recusa a permissão de
  notificações e o aviso sai pelo `osascript`, com o ícone do Editor de Scripts.
- As mensagens de erro das consultas aparecem em inglês, como no `dnsmonitor`.
