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
| `data.targets`, `data.occluded`, `data.duplicates` | Destinos de MX e SRV, dados escondidos, repetidos | não |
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

Quando os servidores do pai também servem a zona, a delegação não pode ser vista separadamente:
`live.parent` compara só o DS, e os NS saem como `SKIP`.

Quem valida entra na zona pela chave que está no DS do pai, e é ela que precisa assinar o conjunto
DNSKEY; a assinatura de outra chave não basta. Só pelo arquivo não se sabe qual é o DS: quando nenhuma
KSK assina as chaves, `dnssec.entry` é um aviso (o `dnssec-verify` recusa a zona). Com `-live` a conclusão é possível: `live.parent` avisa,
e `live.children` falha, quando nenhum DS leva a uma chave que assina o conjunto. Isso acontece, por
exemplo, numa troca de KSK em que a antiga parou de assinar antes de o pai trocar o DS. Das filhas se
confere só se essa assinatura existe, não a sua validade; para isso há o [`dns-validate`](DNS-VALIDATE.md).
Zonas com uma chave só, ou sem nenhuma com SEP, são aceitas.

Flags próprias: `-axfr`, `-tsig`, `-tsig-file`, `-live`, `-root`, `-port`, `-print`, `-record`,
`-expires`, `-no-include`, `-max-time` e `-strict`. As de conexão são as do [`dns-query`](DNS-QUERY.md).

Com `-live`, `-max-time` (padrão `10m`) limita todas as perguntas aos servidores, contadas a partir da
primeira: a transferência e as conferências locais não gastam o prazo. O que faltou sai `SKIP`, com o
nome `time limit` e a quantidade, nunca como falha da zona, e não muda o código de saída, nem com
`-strict`. O que já tinha sido achado continua valendo. Cada consulta de `-live` espera 3 s;
`-timeout` vale para a transferência.

Saída em texto, JSON ou JSON Lines, com ou sem cores: [Formatos de saída](SAIDA.md).

Códigos de saída: `0` = zona utilizável; `1` = falha obrigatória, transferência recusada, ou
qualquer falha ou aviso com `-strict`; `2` = erro de uso.
