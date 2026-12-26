# dns-propagation

Mostra quais resolvedores públicos já têm a resposta atual de um nome e, se pedido, espera
até todos terem.

## Uso

```bash
dns-propagation www.example.com                      # tipo A
dns-propagation example.com MX
dns-propagation -expect 192.0.2.10 www.example.com   # valor esperado
dns-propagation -wait 30m example.com NS             # espera; sai com 0 ao completar
dns-propagation -atlas 20 -atlas-from BR,US,europe -yes www.example.com   # sondas do RIPE Atlas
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
| `-wait` | `0` | Repete até completar, no máximo por este tempo; a última verificação pode terminar depois |
| `-interval` | `30s` | Intervalo com `-wait`; mínimo de 5 s. A última verificação é no fim do prazo |
| `-timeout` | `3s` | Limite por consulta; por UDP há uma segunda tentativa |
| `-max-time` | `10m` | Limite, em cada verificação, para achar a resposta atual nos servidores da zona |
| `-insecure` | `false` | Não valida certificados de DoT e DoH |
| `-root`, `-port` | Internet | Outra raiz e porta dos servidores da zona (laboratório) |
| `-atlas` | — | Pergunta a esta quantidade de sondas do RIPE Atlas, no máximo 50, em vez dos resolvedores |
| `-atlas-from` | todos os continentes | Países (`BR`) ou regiões (`europe`, `south_america`) das sondas |
| `-atlas-id` | — | Lê uma medição do RIPE Atlas em vez de criar; se for pública, não precisa de chave |
| `-atlas-private` | `false` | A medição não fica pública; a chave precisa também poder ler resultados privados |
| `-atlas-key-file` | variável `RIPE_ATLAS_API_KEY` | Arquivo com a chave da API |
| `-atlas-wait` | `3m` | Quanto esperar pelas sondas, no máximo 15 min |
| `-yes` | `false` | Com `-atlas`, confirma o custo e o envio do nome a terceiros |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Um resolvedor é `host[:porta]`, `tcp://host`, `dot://host` ou `https://host/dns-query`.

Resolvedores e servidores da zona que recusam EDNS (FORMERR ou NOTIMP sem OPT) são consultados de
novo sem ele.

É a zona quem escolhe quantos servidores existem, e com muitos deles mudos a busca da resposta atual
levaria horas. Depois de `-max-time` nada mais é perguntado a eles, e a verificação termina sem julgar
nenhum resolvedor, porque a resposta atual não é conhecida: use `-expect` para informá-la. Ctrl-C e
SIGTERM encerram o programa na hora, também durante a busca, com `interrupted` e saída 1.

## De outros lugares do mundo: RIPE Atlas

O [RIPE Atlas](https://atlas.ripe.net/) tem milhares de sondas em redes de todo o mundo. Com `-atlas`,
cada sonda pergunta aos resolvedores que ela mesma usa, e o resultado mostra a sonda, o país e a
rede:

```text
✓ current     192.168.70.12    probe 1003054 ZW AS30844     192.0.43.8
- unavailable 192.168.99.4     probe 60812 BJ AS14593       the resolver did not answer the probe in time
```

É opcional e nunca acontece sem ser pedido. Antes de usar, saiba que:

- **O nome consultado vai a terceiros:** ao RIPE NCC, às sondas e aos resolvedores delas.
- **A medição é pública**, com o nome e as respostas, e não pode voltar a ser privada. Com
  `-atlas-private` ela não é publicada, mas o RIPE NCC e as sondas ainda a veem.
- **Gasta créditos da sua conta:** cerca de 20 por sonda, 10 por resultado de DNS por UDP e o dobro
  por ser uma medição única. São 100 créditos para 5 sondas e 1000 para 50, o máximo. É uma
  estimativa; quem cobra é o RIPE Atlas.
- **Respostas grandes não são julgadas:** as sondas perguntam por UDP e aceitam até 1232 bytes. Uma
  resposta maior, comum em TXT e DNSKEY, chega truncada, conta como erro e gasta os mesmos créditos.

O programa mostra tudo isso e só cria a medição com `-yes`. Cada execução cria no máximo uma medição,
única, e não a repete se der erro. `-wait` não vale com `-atlas`: para acompanhar, rode de novo.

A chave é criada em [atlas.ripe.net/keys](https://atlas.ripe.net/keys/), com permissão para criar
medições. Ela é lida da variável `RIPE_ATLAS_API_KEY` ou de `-atlas-key-file`, nunca de um argumento, e
não aparece na saída nem nos erros:

```bash
docker run --rm -e RIPE_ATLAS_API_KEY tmsoftbrasil/dns-propagation -atlas 10 -yes www.example.com
```

Se as sondas demorarem mais que `-atlas-wait`, ou a conexão com o serviço cair, o programa mostra o que
já chegou e diz quantas sondas faltam (no JSON, `probes_replied`, `probes_scheduled` e `ended`). O
código de saída julga só as que responderam. O resto pode ser lido depois, sem custo, com o número da
medição:

```bash
dns-propagation -atlas-id 247889935 -expect 192.0.43.8 iana.org
```

`-atlas-id` só aceita uma medição única, do mesmo nome e tipo, que perguntou aos resolvedores das
sondas. As respostas são as do momento da medição, mostrado na saída, e a resposta atual é a de agora:
numa medição antiga, `outdated` pode ser só uma mudança posterior.

**DNS-LG não é usado.** A [documentação dele](http://www.dns-lg.com/documentation/) pede que não se
façam consultas automáticas repetidas, o serviço só atende por HTTP sem criptografia e boa parte dos
seus pontos são os mesmos resolvedores públicos da lista embutida, consultados dos Estados Unidos.

## Limites

- Quase todos os resolvedores da lista são anycast: quem responde é o ponto mais próximo
  de você. O resultado mostra operadores diferentes, não lugares diferentes do mundo;
  para isso há `-atlas`.
- Nomes servidos por CDN ou com balanceamento podem dar respostas diferentes a cada
  consulta e aparecer como `outdated`. Nesses casos, use `-expect`.
- Uma resposta negativa (NXDOMAIN) em cache aparece como `outdated` sem o tempo restante.
- Sua rede pode interceptar a porta 53 e responder no lugar dos resolvedores. Se
  desconfiar, compare com `-resolvers https://dns.google/dns-query`.
