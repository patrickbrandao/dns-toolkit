# dns-mock

Servidor DNS de laboratório, por UDP, TCP, DoT e DoH, para testar outras ferramentas sem
internet. Responde pela zona `example.test`, ou pela de `-zone`.

```bash
dns-mock -port 5533 -tls-port 8853 -doh-port 8443
dns-mock -port 5533 -fault drop=20,delay=50ms   # perde 20% das consultas e atrasa as outras
dns-mock -lab                                   # raiz, TLD e zonas certas e quebradas
dns-mock -lab -root-rollover                    # o mesmo, com a chave antiga da raiz revogada
```

O laboratório de `-lab` está descrito em [DNS-DELEGATION.md](DNS-DELEGATION.md#laboratório-sem-internet).

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-host` | `127.0.0.1` | Endereço em que escuta |
| `-port`, `-tcp-port` | uma porta livre | Portas UDP e TCP; o TCP usa a de `-port` se `-tcp-port` não for dada |
| `-tls-port`, `-doh-port` | uma porta livre | Portas DoT e DoH |
| `-no-udp`, `-no-tcp`, `-no-dot`, `-no-doh` | `false` | Desliga o transporte |
| `-zone` | `example.test` | Zona servida |
| `-fault` | — | Falhas simuladas, abaixo |
| `-lab` | `false` | Serve o laboratório de delegação no lugar da zona |
| `-root-rollover` | `false` | Com `-lab`, a raiz tem uma chave nova e a antiga revogada |
| `-cert-out`, `-key-out` | — | Grava o certificado de teste e a chave dele, em PEM |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

## Falhas simuladas

`-fault` recebe uma lista separada por vírgulas. As falhas valem para todos os transportes,
menos onde indicado, e podem ser combinadas.

| Falha | O que o servidor faz |
|---|---|
| `drop`, `drop=<porcentagem>` | Não responde, ou deixa essa parte das consultas sem resposta |
| `delay=<duração>` | Espera antes de cada resposta, no máximo 10 s |
| `servfail`, `refused` | Responde tudo com esse RCODE |
| `truncate` | Por UDP, só manda respostas vazias com TC=1 |
| `oversize` | Por UDP, ignora o tamanho aceito pelo cliente e nunca usa TC |
| `wrong-id` | Responde com outro ID |
| `no-edns` | Ignora o EDNS, como servidores muito antigos |
| `reject-edns` | Responde FORMERR, só com o cabeçalho, a consultas com EDNS |
| `badvers` | Responde BADVERS a qualquer versão de EDNS |
| `unknown-option`, `unknown-flag` | Responde FORMERR a opções ou flags EDNS desconhecidas |
| `echo-flags` | Copia flags EDNS desconhecidas para a resposta |
| `always-opt` | Manda OPT também a quem não usa EDNS |
| `clear-do` | Não copia o bit DO da consulta para a resposta |
| `open-resolver` | Resolve qualquer nome para qualquer um, com dados inventados e respostas grandes |
| `refuse-tcp` | Responde REFUSED em todos os transportes, menos UDP |

**Não exponha o `dns-mock` à internet.** Mesmo sem falhas simuladas, ele responde a qualquer
um com mensagens até 38 vezes maiores que a pergunta (`signed.example.test`, DNSKEY). Com
`open-resolver`, faz isso para qualquer nome. Por padrão o programa só escuta em 127.0.0.1,
mas a imagem Docker escuta em todos os endereços: publique as portas com
`-p 127.0.0.1:5533:5533/udp`.

As consultas perdidas são distribuídas por igual: com `drop=20`, exatamente uma em cada cinco.
`-fault` não se combina com `-lab`, que tem seus próprios defeitos, entre eles assinaturas
vencidas (`expired.test`) e dados alterados depois de assinados (`forged.test`).

## Prova de inexistência defeituosa

Em `badnsec.test`, do `-lab`, as chaves, o DS e todas as assinaturas estão certos, e `www`
valida. O defeito está só nas respostas negativas: o servidor manda um NSEC verdadeiro e bem
assinado da zona, mas de outro nome, que nada diz sobre o nome ou o tipo perguntado. Um
validador deve recusar a resposta (RFC 4035 §5.4). Aceitá-la permitiria negar qualquer nome da
zona com um registro copiado de outra resposta.

```bash
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -lab >/tmp/lab & sleep 1; sed -n "s/^anchor: //p" /tmp/lab >/tmp/a
   dns-validate -anchor /tmp/a -root 127.0.0.1 -port 5533 none.badnsec.test none.good.test'
```

`none.badnsec.test` sai como `bogus`, com o motivo, e `none.good.test` como `secure`. O
defeito fica no laboratório e não em `-fault` porque as assinaturas de `example.test` são só
de aparência: nela a resposta seria recusada pela chave, e não pela prova.

## Raiz com a chave antiga revogada

`-root-rollover` deixa a raiz do laboratório como a da internet a partir de 11/01/2027: uma KSK nova
assina as chaves, a antiga aparece revogada (RFC 5011) e assina também, e uma ZSK assina o resto. As duas
âncoras saem ao iniciar, primeiro a antiga:

```bash
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -lab -root-rollover >/tmp/lab & sleep 1; sed -n "s/^anchor: //p" /tmp/lab >/tmp/a
   dns-keys -anchor /tmp/a -root 127.0.0.1 -port 5533 .
   head -1 /tmp/a >/tmp/old; dns-validate -anchor /tmp/old -root 127.0.0.1 -port 5533 good.test'
```

Com as duas âncoras, ou só com a nova, tudo é seguro. Quem ficou só com a antiga recusa tudo, como no
segundo comando: é o que acontecerá com um resolvedor que não tenha atualizado a sua.

Os endereços saem em texto, ou em JSON com `-json` ou `-jsonl`, para uso em scripts
([Formatos de saída](SAIDA.md)).

Códigos de saída: `0` = encerrado por sinal; `1` = não conseguiu abrir as portas; `2` = erro de
uso.
