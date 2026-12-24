# dnsmonitor

Monitora servidores DNS recursivos e autoritativos, uma vez ou continuamente, e
avisa quando um alvo falha e quando volta.

## Uso rápido

```bash
# uma verificação; sai com 1 se algo falhar
dnsmonitor -once 1.1.1.1 example.com

# contínuo, a cada 10 segundos
dnsmonitor -interval 10s 1.1.1.1 example.com

# servidor autoritativo e seus domínios
dnsmonitor -kind authoritative ns1.example.com example.com example.org

# vários sensores e destinos em um arquivo
dnsmonitor -config monitor.json
```

O arquivo de exemplo está em [examples/dnsmonitor.json](examples/dnsmonitor.json).
O [aplicativo desktop](DESKTOP.md) lê e grava o mesmo formato.

## O que conta como falha

| Tipo | Consulta | Falha quando |
|---|---|---|
| `recursive` | cada nome, tipo `record` (padrão A), RD=1 | não responde; resposta inválida; RCODE diferente de NOERROR; RA=0; nenhum registro do tipo; falta um valor de `expect` |
| `authoritative` | SOA de cada domínio, RD=0 | não responde; resposta inválida; RCODE diferente de NOERROR; AA=0; sem SOA do domínio |

Nos dois tipos, uma resposta mais lenta que `max_latency` também é falha. Por UDP,
uma resposta truncada é refeita por TCP.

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
| `server`, `port` | IP ou nome do servidor; a porta padrão é a do transporte |
| `names`, `record`, `expect` | Só recursivos: nomes, tipo e valores que devem estar na resposta |
| `domains` | Só autoritativos: domínios que o servidor deve servir |
| `transport` | `udp` (padrão), `tcp`, `dot` ou `doh` |
| `tls_server_name`, `doh_url`, `insecure` | Opções de DoT e DoH |
| `max_latency` | Limite de latência, como `"300ms"` |
| `interval`, `timeout`, `failures` | Substituem os valores do topo |

Campos desconhecidos são recusados, para que um erro de digitação não passe
despercebido.

## Destinos

| Destino | Arquivo (`notify`) | Flag |
|---|---|---|
| stdout, em texto ou JSON Lines | — | padrão; `-json`, `-quiet` |
| Arquivo JSON Lines | `jsonl` | `-jsonl caminho` |
| Syslog | `syslog` (`address`, `facility`, `tag`) | `-syslog endereço` |
| Webhook | `webhook` (`url`, `headers`) | `-webhook url` |

- **Syslog:** o endereço é `local` (soquete do sistema), `udp://host:514` ou
  `tcp://host:514`. Remoto usa o formato da RFC 5424, sem TLS. No Windows, use um
  endereço remoto.
- **Webhook:** cada evento é um POST em JSON. Erros de rede, HTTP 429 e 5xx são
  tentados até 3 vezes; depois disso o evento é descartado, com erro em stderr.
- **JSON Lines:** o arquivo é reaberto a cada evento, então pode ser rotacionado
  sem sinal.

Cada destino tem fila própria: um webhook lento não atrasa as verificações. O
arquivo de configuração pode conter segredos em `headers`; restrinja a leitura.

Exemplo de evento:

```json
{"event":"failure","time":"2026-12-24T18:00:00Z","sensor":"ns1","kind":"authoritative","server":"ns1.example.com","transport":"udp","target":"example.com","record":"SOA","ok":false,"reason":"server answered REFUSED","rcode":"REFUSED","latency_ms":12.3,"consecutive_failures":2,"down_since":"2026-12-24T17:59:30Z","down_seconds":30}
```

## API de consulta

Com `-api`, o `dnsmonitor` em modo contínuo publica a situação atual, só para leitura.
É o que o [aplicativo mobile](MOBILE.md) usa. O token é obrigatório, com pelo menos 16
caracteres; gere um com `openssl rand -hex 24`.

```bash
DNSMONITOR_API_TOKEN=... dnsmonitor -config monitor.json -api :8053
```

Ou no arquivo de configuração:

```json
"api": {
  "listen": ":8053",
  "token": "...",
  "tls_cert": "/etc/dnsmonitor/cert.pem",
  "tls_key": "/etc/dnsmonitor/key.pem"
}
```

`GET /v1/status`, com o cabeçalho `Authorization: Bearer <token>`, devolve os sensores
com o último resultado de cada alvo e os 100 eventos mais recentes. Quem tem o token vê
a configuração dos sensores, mas não a dos avisos.

Sem `tls_cert` e `tls_key` a API é HTTP simples e o token pode ser lido na rede: use os
certificados, ou um proxy HTTPS na frente. O certificado é relido a cada conexão, então
renová-lo não exige reiniciar. `-once` ignora a API.

## Códigos de saída

`0` = sucesso, ou encerrado por sinal no modo contínuo; `1` = `-once` encontrou
falhas; `2` = erro de uso ou de configuração.

## Docker

A imagem lê `/etc/dnsmonitor.json` por padrão e roda com o usuário 65532, que
precisa poder ler esse arquivo:

```bash
docker run -d --name dnsmonitor --restart unless-stopped \
  -v "$PWD/monitor.json:/etc/dnsmonitor.json:ro" dns-toolkit/dnsmonitor

docker run --rm dns-toolkit/dnsmonitor -once 1.1.1.1 example.com
```

Com a API:

```bash
docker run -d --name dnsmonitor --restart unless-stopped -p 8053:8053 \
  -e DNSMONITOR_API_TOKEN -v "$PWD/monitor.json:/etc/dnsmonitor.json:ro" \
  dns-toolkit/dnsmonitor -config /etc/dnsmonitor.json -api :8053
```

Dentro de um contêiner não há soquete de syslog local; use um endereço remoto.
