# dns-amp-scan

Encontra servidores DNS que podem ser usados em ataques DDoS de amplificação: os que resolvem
nomes para qualquer um (RFC 5358) e os que dão respostas UDP muito maiores que as perguntas. O
fator é **medido** em cada servidor, não estimado.

```bash
dns-amp-scan 192.168.0.53                        # um servidor da rede local
dns-amp-scan -yes 203.0.113.0/24                 # uma rede pública sua
dns-amp-scan -yes -zone exemplo.com.br 203.0.113.53   # autoritativo: mede a zona que ele serve
dns-amp-scan -mdns 192.168.0.0/24                # procura também mDNS exposto
dns-amp-scan -yes -jsonl -file redes.txt | jq -r 'select(.status=="FAIL") | .address'
```

Use só em redes suas ou com autorização. Fora de redes privadas, `-yes` é obrigatório.

**Execute de fora da rede testada.** Um resolvedor responde aos próprios clientes, e isso é
correto. Só é um resolvedor aberto se responder também a quem não é cliente.

## O que é perguntado

Cada endereço recebe poucas consultas comuns, com o endereço de origem verdadeiro deste
computador:

1. `A` de `-name`, com RD=1 e sem EDNS: diz se o servidor resolve nomes de terceiros.
2. Se respondeu, `NS` da raiz: alguns servidores mandam a lista da raiz a qualquer um.
3. Se resolve, ou pode resolver, `DNSKEY` da raiz, `ANY` e `TXT` de `-name`.
4. Para cada `-zone`, `ANY`, `DNSKEY` e `TXT`.

As consultas 2 a 4 aceitam 4096 bytes e pedem DNSSEC (EDNS, DO=1). Se o servidor recusa EDNS (FORMERR
ou NOTIMP sem OPT), cada uma é repetida sem ele, porque a recusa não diz o tamanho da resposta de
verdade; a repetição também conta em `-rate`. O fator é o tamanho da
resposta dividido pelo da pergunta, em bytes de dados UDP, sem os cabeçalhos de IP e UDP.

## Resultados

| Estado | Status | Significado |
|---|---|---|
| `open-resolver` | FAIL | Resolveu para este computador um nome que não é dele |
| `amplifier` | FAIL | Não resolve, mas deu resposta de pelo menos `-min-factor` vezes a pergunta |
| `mdns-exposed` | FAIL | O mDNS responde a perguntas de fora do enlace; em rede privada é WARN |
| `inconclusive` | WARN | Resposta inválida, ou que não prova nem descarta recursão; ou pergunta sobre `-zone` sem resposta |
| `protected` | PASS | Responde, sem recursão e sem respostas grandes |
| `closed`, `no-answer` | SKIP | Porta fechada, ou nada respondeu; só aparecem com `-all` |

Os resultados FAIL e os inconclusivos trazem o comando `dig` que os repete.

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-name` | `example.com` | Nome que os servidores **não** hospedam, para testar a recursão |
| `-zone` | — | Zona que eles hospedam, para medir as respostas; pode repetir, até 10 |
| `-min-factor` | `10` | Fator a partir do qual o servidor é um amplificador |
| `-mdns`, `-mdns-port` | `false`, `5353` | Pergunta também por mDNS, direto a cada endereço |
| `-port` | `53` | Porta UDP do DNS |
| `-file` | — | Arquivo com endereços e redes; `-` é stdin e `#` inicia comentário |
| `-rate` | `50` | Consultas por segundo, somando todos os endereços; no máximo 200 |
| `-parallel` | `32` | Endereços ao mesmo tempo; no máximo 64 |
| `-timeout`, `-retries` | `2s`, `1` | Espera por resposta; repetições, no máximo 5 |
| `-all` | `false` | Mostra também endereços sem resposta e, em texto, cada pergunta |
| `-strict` | `false` | Sai com 1 também em avisos |
| `-yes` | `false` | Confirma que você pode testar endereços fora de redes privadas |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

O limite é de 1024 endereços por execução (um `/22` em IPv4, um `/118` em IPv6). Os alvos são
só endereços e redes, nunca nomes. Não precisa de root.

Códigos de saída: `0` = nenhum servidor vulnerável; `1` = algum vulnerável, ou execução
interrompida; `2` = erro de uso ou falta de `-yes`.

## O que ele não diz

- **Limite de taxa (RRL).** Um servidor que limita as respostas é bem menos útil a um ataque,
  mas isso não é testado.
- **Autoritativo sem `-zone`.** O programa não adivinha as zonas. Sem `-zone`, um autoritativo
  com respostas grandes pode sair como `protected`.
- **Respostas perdidas no caminho.** Algumas redes descartam respostas UDP fragmentadas. Se uma
  pergunta sobre `-zone` fica sem resposta, o tamanho não foi medido e o resultado é
  `inconclusive`. Teste de outra rede.
- **Zonas assinadas.** Quase todo autoritativo com DNSSEC passa de 10 vezes. A correção usual é
  RRL e limitar a resposta UDP a 1232 bytes, não desligar o DNSSEC.
- **Encaminhadores transparentes.** Se a resposta vem de outro endereço que não o perguntado,
  ela é descartada, e o servidor aparece sem resposta.
- **O maior fator possível.** O valor é o maior entre as perguntas feitas; outros nomes podem
  dar respostas maiores.

## Como corrigir

- Recursivo: aceite recursão só da sua rede (`allow-recursion` no BIND, `access-control` no
  Unbound) e filtre a porta 53 de quem não precisa dela.
- Autoritativo: desligue a recursão, ligue RRL, responda `ANY` de forma mínima (RFC 8482) e
  limite a resposta UDP (`max-udp-size 1232` no BIND).
- mDNS: bloqueie a porta 5353/udp na borda da rede.
- Em qualquer rede, filtre endereços de origem falsos (BCP 38, RFC 2827).

## Teste sem internet

```bash
dns-mock -port 5533 -fault open-resolver     # terminal 1
dns-amp-scan -port 5533 127.0.0.1            # terminal 2: open-resolver
```

## Relação com o ampscan

O [ampscan](https://github.com/gondimcodes/ampscan) procura 27 serviços que amplificam; aqui
entram só os dois de DNS, reescritos a partir das RFCs, sem código dele. Diferenças: o fator é
medido, a resposta é interpretada por inteiro e não só o cabeçalho, e não há varredura em
massa.
