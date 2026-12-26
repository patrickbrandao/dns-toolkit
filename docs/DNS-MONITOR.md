# dns-monitor

Monitora servidores DNS recursivos e autoritativos, uma vez ou continuamente, e
avisa quando um alvo falha e quando volta.

## Uso rápido

```bash
# uma verificação; sai com 1 se algo falhar
dns-monitor -once 1.1.1.1 example.com

# contínuo, a cada 10 segundos
dns-monitor -interval 10s 1.1.1.1 example.com

# falha também se a resposta não for exatamente esta
dns-monitor -expect 192.0.2.10 -expect-exact 1.1.1.1 www.example.com

# servidor autoritativo e seus domínios
dns-monitor -kind authoritative ns1.example.com example.com example.org

# vários sensores e destinos em um arquivo
dns-monitor -config monitor.json
```

O arquivo de exemplo está em [examples/dns-monitor.json](examples/dns-monitor.json).

Sem `-config`, as flags descrevem os servidores da linha de comando com as mesmas opções do arquivo:
`-kind`, `-transport`, `-record`, `-expect` (repita para vários valores), `-expect-exact`, `-max-latency`,
`-failures`, `-tls-server-name`, `-doh-url` e `-insecure` ([Configuração](#configuração)). `-verbose` escreve
também cada verificação, não só as mudanças de estado.

## O que conta como falha

| Tipo | Consulta | Falha quando |
|---|---|---|
| `recursive` | cada nome, tipo `record` (padrão A), RD=1 | não responde; resposta inválida; RCODE diferente de NOERROR; RA=0; nenhum registro do tipo; falta um valor de `expect`; com `expect_exact`, há um valor a mais |
| `authoritative` | SOA de cada domínio, RD=0 | não responde; resposta inválida; RCODE diferente de NOERROR; AA=0; sem SOA do domínio |

Nos dois tipos, uma resposta mais lenta que `max_latency` também é falha. Por UDP,
uma resposta truncada é refeita por TCP.

As consultas levam EDNS, que é opcional. Se o servidor o recusa (FORMERR ou NOTIMP sem OPT, RFC 6891
§7), a consulta é repetida sem ele, vale a segunda resposta, com a latência dela, e o resultado diz
`without EDNS` (`no_edns` no JSON). Quem **descarta** consultas com EDNS, em vez de recusar, conta
como falha: o silêncio não prova o motivo, e repetir esconderia perda de pacotes.

No modo contínuo, um alvo só é reportado depois de `failures` falhas seguidas
(padrão 2). Sai um aviso na queda e outro na recuperação, sem repetição no meio.
O estado fica em memória: ao reiniciar, um alvo que continua fora é reportado de
novo.

## Configuração

Valores no topo (`interval`, `timeout`, `failures`) valem para todos os sensores
que não os definirem. O timeout padrão é 2s, ou o intervalo, se for menor.

| Campo do sensor | Descrição |
|---|---|
| `name` | Nome único, usado nos avisos |
| `kind` | `recursive` ou `authoritative` |
| `server`, `port` | IP ou nome do servidor; a porta também pode vir em `server`, como `192.0.2.53:5353`. O padrão é a porta do transporte |
| `names`, `record`, `expect` | Só recursivos: nomes, tipo e valores que devem estar na resposta |
| `expect_exact` | `true` para que a resposta tenha só os valores de `expect` |
| `domains` | Só autoritativos: domínios que o servidor deve servir |
| `transport` | `udp` (padrão), `tcp`, `dot` ou `doh` |
| `tls_server_name`, `doh_url`, `insecure` | Opções de DoT e DoH |
| `max_latency` | Limite de latência, como `"300ms"` |
| `interval`, `timeout`, `failures` | Substituem os valores do topo |

Campos desconhecidos e texto depois do fim da configuração são recusados, para que um erro
de digitação não passe despercebido. Alvos repetidos em um sensor contam uma vez.

Com `doh_url`, a conexão vai para `server`, na porta da URL, que precisa começar com `https://`. O
nome da URL vale para o certificado, salvo se houver `tls_server_name`, e para o cabeçalho `Host`.
Assim, dois sensores com a mesma URL vigiam dois nós. Se `port` for dada, deve ser a mesma da URL.

Os valores de `expect` são comparados como dados, não como texto: `2001:DB8:0::1` vale por
`2001:db8::1`, maiúsculas em nomes não importam e as aspas de um TXT podem ser omitidas. Um valor
que não serve para o tipo é erro de configuração.

Por padrão, um valor a mais na resposta não é falha. Para perceber um endereço que alguém acrescentou, por
engano ou num ataque, use `"expect_exact": true`, ou `-expect-exact`.

## Destinos

| Destino | Arquivo (`notify`) | Flag |
|---|---|---|
| stdout, em texto, JSON Lines ou JSON | — | padrão; `-json` ou `-format jsonl`; `-format json`; `-quiet` |
| Arquivo JSON Lines | `jsonl` | `-jsonl caminho` |
| Syslog | `syslog` (`address`, `facility`, `tag`) | `-syslog endereço` |
| Webhook | `webhook` (`url`, `headers`) | `-webhook url` |

- **Syslog:** o endereço é `local` (soquete do sistema), `udp://host:514` ou
  `tcp://host:514`. Remoto usa o formato da RFC 5424, sem TLS. No Windows, use um
  endereço remoto.
  Uma entrega que falha é tentada até 3 vezes, com esperas de 1 s e 2 s. Depois disso o
  evento é descartado, com erro em stderr. Por UDP não há como saber se a mensagem chegou.
  Prefira um endereço IP: um nome pode não resolver justamente quando o DNS cai.
- **Webhook:** cada evento é um POST em JSON. Erros de rede, HTTP 429 e 5xx são
  tentados até 3 vezes; depois disso o evento é descartado, com erro em stderr.
  Redirecionamentos 307 e 308 são seguidos; 301, 302 e 303 são erro, porque não
  repetem o POST: configure a URL final.
  Uma porta impossível ou um cabeçalho com quebra de linha são erro ao iniciar. `Host` em
  `headers` escolhe o servidor virtual.
- **JSON Lines:** o arquivo é reaberto a cada evento, então pode ser rotacionado
  sem sinal.

Aqui `-json` quer dizer JSON Lines, e `-jsonl` é um arquivo. Com `-once -format json` sai um
documento só. As cores seguem `-color` e `-no-color`; veja [Formatos de saída](SAIDA.md).

Cada destino tem fila própria, também a saída padrão: um webhook lento, ou um terminal parado com
Ctrl-S, não atrasa as verificações. A fila guarda 1024 itens; os que não couberem são descartados, e
stderr diz quantos foram. O
arquivo de configuração pode conter segredos em `headers`; restrinja a leitura.

Exemplo de evento:

```json
{"event":"failure","time":"2026-12-24T18:00:00Z","sensor":"ns1","kind":"authoritative","server":"ns1.example.com","transport":"udp","target":"example.com","record":"SOA","ok":false,"reason":"server answered REFUSED","rcode":"REFUSED","latency_ms":12.3,"consecutive_failures":2,"down_since":"2026-12-24T17:59:30Z","down_seconds":30}
```

## Códigos de saída

`0` = sucesso, ou encerrado por sinal no modo contínuo; `1` = `-once` encontrou
falhas, foi interrompido antes de verificar tudo ou não conseguiu gravar a saída; `2` = erro de uso ou de configuração.

## Docker

A imagem lê `/etc/dns-monitor.json` por padrão e roda com o usuário 65532, que
precisa poder ler esse arquivo:

```bash
docker run -d --name dns-monitor --restart unless-stopped --stop-timeout 15 \
  -v "$PWD/monitor.json:/etc/dns-monitor.json:ro" \
  -v dns-monitor:/home/dns -w /home/dns tmsoftbrasil/dns-monitor

docker run --rm tmsoftbrasil/dns-monitor -once 1.1.1.1 example.com
```

O volume em `/home/dns` guarda o arquivo de `jsonl`: é o único diretório da imagem em que esse
usuário pode gravar, e com `-w` os caminhos relativos, como o do exemplo, ficam nele. Se em vez
do volume usar um diretório seu, ele precisa aceitar gravação do usuário 65532.

Ao encerrar, o programa espera até 8 segundos pelos avisos ainda não entregues e informa em stderr
os que ficaram para trás. Um segundo Ctrl-C encerra na hora. `--stop-timeout` impede que o Docker o mate antes disso.

Dentro de um contêiner não há soquete de syslog local; use um endereço remoto.
