# Formatos de saída

Todos os programas escrevem o resultado em stdout em três formatos, com ou sem cores:

| Flag | Saída |
|---|---|
| nenhuma, ou `-format text` | Texto para ler no terminal |
| `-json`, ou `-format json` | Um documento JSON, indentado |
| `-jsonl`, ou `-format jsonl` | JSON Lines: um objeto por linha, sem indentação |

Erros e andamento saem em stderr, então stdout pode ir direto para outro programa. Se houver
mais de uma dessas flags, vale a última. Se o JSON não puder ser gravado, por exemplo com o
disco cheio, o programa avisa em stderr e sai com 1.

## Cores

As cores valem para os três formatos. Em JSON, elas separam nomes, textos, números e
literais, e um `status` tem a mesma cor do relatório.

- **Sem flag:** há cores se stdout for um terminal, e nenhuma em arquivo ou pipe.
- **`-color`:** sempre, por exemplo para `less -R`. JSON com cores não é JSON válido para
  outros programas.
- **`-no-color`:** nunca. As variáveis `NO_COLOR` e `TERM=dumb` têm o mesmo efeito e, como
  `-no-color`, vencem `-color`.

```bash
dns-query -json @1.1.1.1 example.com                   # com cores no terminal
dns-query -json -color @1.1.1.1 example.com | less -R
dns-query -jsonl @1.1.1.1 example.com A MX | jq -r 'select(.line=="results") | .answer[]?'
```

## Nível da exigência

Nos programas que produzem um relatório (`dns-compliance`, `dns-delegation`, `dns-keys`,
`dns-update`, `dns-validate` e `dns-zonecheck`), cada resultado tem, ao lado de `rfc`, o campo
`level`: `MUST`, `SHOULD`, `MAY` ou `NONE`. Ele vem do texto da seção citada, nos termos da
RFC 2119. `NONE` quer dizer que a seção não usa esses termos para o que foi verificado. Em
texto, o nível aparece depois da RFC, e nada aparece quando é `NONE`:

```
        § RFC 7766 §6.2.1 · SHOULD
```

O nível não é a gravidade do resultado e não muda o código de saída. Quem decide isso é
`required`, como antes. O nível de cada verificação e o trecho em que ele se baseia estão em
[RFC-CHECKLIST.md](RFC-CHECKLIST.md#level-of-each-requirement).

```bash
dns-compliance -json 192.0.2.53 example.com | jq '.results[] | select(.level=="MUST" and .status!="PASS")'
```

## JSON Lines

Cada item das listas do documento JSON vira uma linha. O campo `line` diz de qual lista ela
veio. A última linha tem `"line":"summary"` e os outros campos do documento:

```json
{"line":"results","name":"example.com.","type":"A","rcode":"NOERROR","answer":["example.com. 300 IN A 192.0.2.10"]}
{"line":"summary","tool_version":"1.8.0","failed":0}
```

Um item que não é objeto, como um registro de AXFR, vem em `value`.

| Programa | Valores de `line`, além de `summary` |
|---|---|
| `dns-amp-scan` | `results` |
| `dns-bench` | `steps`, com `-ramp`, à medida que cada degrau termina; `external`, com `-external` |
| `dns-capture` | `latency`, `server_performance` e `tables`, com o nome da tabela em `table` |
| `dns-compare`, `dns-compliance` | `results` |
| `dns-delegation` | `results`; `external`, com `-external` |
| `dns-keys` | `results`, `keys`, `parent_ds` e `files`; `hashes` com `-nsec3hash` |
| `dns-mdns` | `answers`, `services`, `conflicts` e `malformed` |
| `dns-mock` | só `summary`, com os endereços; `servers` e `zones` com `-lab` |
| `dns-propagation` | `resolvers` |
| `dns-query` | `results`; `records` em AXFR e IXFR |
| `dns-resolver-burn` | `interval`, com `-interval`, à medida que cada janela termina |
| `dns-trace` | `steps` |
| `dns-update` | `results`, à medida que cada mensagem é respondida |
| `dns-validate` | `results` e `answers` |
| `dns-zonecheck` | `results` |

Dois casos são fluxos sem fim definido e não têm `line` nem resumo:

- **`dns-monitor`:** cada linha é um evento ou, com `-once` e `-verbose`, uma verificação. Nele,
  `-json` já queria dizer JSON Lines e continua assim, e `-jsonl` recebe o caminho de um arquivo.
  O documento JSON de `-once` sai com `-format json`.
- **`dns-capture -list`:** cada linha é uma mensagem, também com `-json`.
