# dns-propagation

Mostra quais resolvedores públicos já têm a resposta atual de um nome e, se pedido, espera
até todos terem.

## Uso

```bash
dns-propagation www.example.com                      # tipo A
dns-propagation example.com MX
dns-propagation -expect 192.0.2.10 www.example.com   # valor esperado
dns-propagation -wait 30m example.com NS             # espera; sai com 0 ao completar
docker run --rm tmsoftbrasil/dns-propagation www.example.com
```

## Como a resposta atual é definida

- **Por padrão**, perguntando a todos os servidores autoritativos da zona, encontrados a
  partir da raiz. Funciona também para nomes removidos: a resposta atual passa a ser
  NXDOMAIN. Se o nome é um CNAME, é o CNAME que se compara, não o endereço final.
- **Com `-expect`**, a resposta precisa conter todos os valores informados (repita a flag
  para mais de um). Endereços IPv6 valem em qualquer forma; um valor que não serve para o tipo é
  recusado.

O tipo precisa ser de um registro: `ANY`, `AXFR` e outros tipos que só existem em consultas são
recusados, porque a resposta deles não pode ser comparada.

## Estados

| Estado | Significado |
|---|---|
| `current` | Tem a resposta atual |
| `outdated` | Tem outra resposta; o tempo mostrado é o que resta, no cache dele, para o registro que está diferente |
| `failing` | Respondeu SERVFAIL ou outro erro: não consegue resolver o nome |
| `unavailable` | Não respondeu ou recusou a consulta; não conta contra nem a favor |

A propagação está completa quando todos os que responderam estão em `current` e os
servidores da zona concordam entre si.

Códigos de saída: `0` = completa; `1` = incompleta, ou não foi possível saber; `2` = erro
de uso.

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-expect` | servidores da zona | Valor esperado; pode repetir |
| `-resolvers` | lista embutida | Resolvedores separados por vírgula |
| `-resolvers-file` | — | Arquivo com um `servidor [nome]` por linha |
| `-list` | — | Mostra a lista embutida |
| `-wait` | `0` | Repete até completar, no máximo por este tempo |
| `-interval` | `30s` | Intervalo com `-wait`; mínimo de 5 s. A última verificação é no fim do prazo |
| `-timeout` | `3s` | Limite por consulta; por UDP há uma segunda tentativa |
| `-insecure` | `false` | Não valida certificados de DoT e DoH |
| `-root`, `-port` | Internet | Outra raiz e porta dos servidores da zona (laboratório) |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Um resolvedor é `host[:porta]`, `tcp://host`, `dot://host` ou `https://host/dns-query`.

## Limites

- Quase todos os resolvedores da lista são anycast: quem responde é o ponto mais próximo
  de você. O resultado mostra operadores diferentes, não lugares diferentes do mundo.
- Nomes servidos por CDN ou com balanceamento podem dar respostas diferentes a cada
  consulta e aparecer como `outdated`. Nesses casos, use `-expect`.
- Uma resposta negativa (NXDOMAIN) em cache aparece como `outdated` sem o tempo restante.
- Sua rede pode interceptar a porta 53 e responder no lugar dos resolvedores. Se
  desconfiar, compare com `-resolvers https://dns.google/dns-query`.
