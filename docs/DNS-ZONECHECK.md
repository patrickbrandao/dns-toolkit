# dns-zonecheck

Confere uma zona inteira, de um arquivo ou por transferência (AXFR). Faz o papel de
`named-checkzone`, `named-compilezone`, `named-rrchecker`, `dnssec-verify`, `kzonecheck`,
`donuts` e `expchk`.

```bash
dns-zonecheck example.com db.example.com
dns-zonecheck -strict -expires 7d example.com db.example.com.signed
dns-zonecheck -axfr 192.0.2.53 -tsig-file chave.conf example.com
dns-zonecheck -print example.com db.example.com > canonica.zone   # relatório vai para stderr
dns-zonecheck -live example.com db.example.com                    # contra os servidores e o pai
dns-zonecheck -record "www.example.com CAA 0 issue ca.example"    # um registro só
```

O arquivo aceita `$ORIGIN`, `$TTL`, `$INCLUDE` e `$GENERATE`. Para arquivos em que você não
confia, use `-no-include`.

| ID | Verificação | Obrigatória |
|---|---|---|
| `zone.syntax`, `zone.soa`, `zone.ns` | Registros legíveis e da mesma classe, um SOA e NS no topo | sim |
| `data.cname` | Apelido sem outros dados | sim |
| `data.ns-target`, `data.glue` | Servidores da zona com endereço e delegações com glue | sim |
| `zone.ns-count`, `zone.outside`, `zone.timers` | Dois servidores, nomes dentro da zona, tempos do SOA | não |
| `zone.digest` | ZONEMD confere (RFC 8976) | não |
| `data.targets`, `data.occluded`, `data.duplicates` | Destinos de MX, SRV, SVCB, HTTPS, AFSDB, KX, RT, RP e LP, dados escondidos, repetidos | não |
| `data.aliases` | Apelidos em círculo ou que levam a um nome que não existe | não |
| `data.final-dot` | Nome com a zona repetida, sinal de ponto final esquecido | não |
| `data.place` | CDS, CDNSKEY, CSYNC, ZONEMD, NSEC3PARAM, DNSKEY e DS fora do lugar em que valem | não |
| `data.types` | Tipos abandonados ou que só existem em mensagens; diz também de quais só o formato foi conferido | não |
| `record.<tipo>`, como `record.caa` | O conteúdo de cada registro (veja abaixo) | só quando o BIND recusaria a zona |
| `data.ttl-equal`, `data.ttl-range` | TTL igual no conjunto e razoável | não |
| `data.hostnames`, `data.wildcards`, `data.mail` | Nomes, curingas e SPF | não |
| `dnssec.signed`, `dnssec.keys`, `dnssec.algorithms` | Assinatura e chaves | não |
| `dnssec.entry` | Uma chave com o flag SEP (KSK) assina o conjunto de chaves | não |
| `dnssec.signatures`, `dnssec.signature-ttl`, `dnssec.expires`, `dnssec.stray` | Todas as assinaturas, com prazo | não |
| `dnssec.chain`, `dnssec.denial-ttl`, `dnssec.nsec3` | Cadeia NSEC ou NSEC3 completa | não |
| `dnssec.delegations` | Delegações com DS | não |
| `live.serial`, `live.records`, `live.parent`, `live.children`, `live.targets` | Só com `-live`: servidores, pai, filhas e destinos externos | não |

Uma delegação sem glue é falha obrigatória aqui. O `named-checkzone` mostra o erro, mas
aceita a zona.

## Conteúdo dos registros

Há um resultado `record.<tipo>` para cada tipo presente na zona, com a RFC da regra mais grave violada.
Um registro pode ser lido sem erro e mesmo assim não servir; é isso que se procura aqui.

| Tipos | O que se confere |
|---|---|
| A, AAAA | Endereços que não são de host algum, do próprio host, do enlace, privados ou reservados |
| NS, CNAME, DNAME, PTR, MX, AFSDB, KX, SRV | Endereço escrito como nome, destino em si mesmo, MX e SRV nulos junto de outros, `_serviço._protocolo` |
| SOA | `@` escrito no e-mail do responsável |
| TXT | SPF (mecanismos, ordem, consultas, `+all`), DMARC, DKIM, MTA-STS, TLS-RPT e BIMI |
| CAA | Tags, valores, flags e os parâmetros da RFC 8657 |
| SVCB, HTTPS | Ordem e valores dos parâmetros, `mandatory`, apelidos, ECH, `dohpath` e endereços diferentes dos do destino |
| TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DHCID | Códigos, tamanho do resumo, certificado ou chave legível, nome do registro |
| IPSECKEY, HIP | Algoritmo e chave coerentes, tamanho da identidade |
| DS, DLV, CDS, CDNSKEY, CSYNC, DSYNC, ZONEMD, NSEC3PARAM | Códigos, tamanhos, pedidos de remoção e se os CDS são das chaves da zona |
| NAPTR, URI, LOC, RESINFO | Flags, expressão regular e grupos, URI absoluta, limites, chaves conhecidas |

- `FAIL`: o registro não funciona, ou viola uma regra que alguém aplica. Só é obrigatório, e só muda o código
  de saída, quando o BIND recusaria carregar a zona.
- `WARN`: funciona menos do que parece, ou é má prática.
- `INFO`: pode ser de propósito, como um endereço privado numa zona interna.

Dos demais tipos conhecidos só o formato é conferido, e `data.types` diz quais são. As mesmas regras valem
com `-record`, sem o que depende do resto da zona. Com `-json`, a nota sai em `score`, e os
problemas, em `problems`.

## Nota dos registros

Cada registro dos tipos da tabela acima recebe uma nota: 100 pontos menos o peso de cada problema.

| Problema | Pontos |
|---|---|
| O BIND recusaria a zona | 100 |
| `FAIL`: o registro não funciona | 60 |
| `WARN` contra um MUST de uma RFC | 30 |
| `WARN` contra um SHOULD | 20 |
| `WARN` de prática, que nenhuma RFC exige | 10 |
| `INFO` | 0 |

A nota não fica abaixo de 0. Com um `FAIL` ela é sempre menor que 50; só com avisos, nunca é. Um problema do
conjunto, como dois SPF no mesmo nome, vale para todos os registros dele. Aqui contam também os achados das
outras verificações que são de um registro: destino que não existe, ponto final esquecido, CNAME junto de
outros dados, NS sem glue, TTL e tipo obsoleto.

O resumo mostra a média, a menor nota e os cinco piores registros. A média sozinha engana: um registro
quebrado some no meio de mil bons. No JSON, `record_scores` tem `judged`, `average`, `lowest`, `below` e, em
`records`, até 1000 registros abaixo de 100, do pior para o melhor, com o peso de cada problema. A nota não
muda o código de saída, nem a nota da zona (`score`), que é a parte das verificações que passaram.

## Delegações e chaves

Quando os servidores do pai também servem a zona, a delegação não pode ser vista separadamente:
`live.parent` compara só o DS, e os NS saem como `SKIP`.

Quem valida entra na zona pela chave que está no DS do pai, e é ela que precisa assinar o conjunto
DNSKEY; a assinatura de outra chave não basta. Só pelo arquivo não se sabe qual é o DS: quando nenhuma
KSK assina as chaves, `dnssec.entry` é um aviso (o `dnssec-verify` recusa a zona). Com `-live` a conclusão é possível: `live.parent` avisa,
e `live.children` falha, quando nenhum DS leva a uma chave que assina o conjunto. Isso acontece, por
exemplo, numa troca de KSK em que a antiga parou de assinar antes de o pai trocar o DS. Das filhas se
confere só se essa assinatura existe, não a sua validade; para isso há o [`dns-validate`](DNS-VALIDATE.md).
Zonas com uma chave só, ou sem nenhuma com SEP, são aceitas.

## Uso

Flags próprias: `-axfr`, `-tsig`, `-tsig-file`, `-live`, `-root`, `-port`, `-print`, `-record`,
`-expires`, `-no-include`, `-max-time` e `-strict`. As de conexão são as do [`dns-query`](DNS-QUERY.md).

Com `-live`, `-max-time` (padrão `10m`) limita todas as perguntas aos servidores, contadas a partir da
primeira: a transferência e as conferências locais não gastam o prazo. O que faltou sai `SKIP`, com
esse motivo, nunca como falha da zona, e não muda o código de saída, nem com
`-strict`. O que já tinha sido achado continua valendo. Cada consulta de `-live` espera 3 s;
`-timeout` vale para a transferência.

Saída em texto, JSON ou JSON Lines, com ou sem cores: [Formatos de saída](SAIDA.md).

Códigos de saída: `0` = zona ou registro utilizável; `1` = falha obrigatória, registro ilegível, transferência recusada, ou
qualquer falha ou aviso com `-strict`; `2` = erro de uso.
