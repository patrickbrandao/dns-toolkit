# dns-delegation

Verifica se uma zona está bem delegada: o que o pai publica, se cada servidor responde
pela zona e se todos concordam. Parte dos servidores raiz e segue as delegações, sem usar
nenhum resolvedor.

## Uso

```bash
dns-delegation example.com
dns-delegation -strict example.com            # avisos também saem com 1
dns-delegation -json example.com > delegacao.json
docker run --rm tmsoftbrasil/dns-delegation example.com
```

| Flag | Padrão | Descrição |
|---|---|---|
| `-4` | `false` | Não consulta servidores por IPv6 |
| `-timeout` | `5s` | Limite por consulta; por UDP há uma segunda tentativa |
| `-root` | raiz da Internet | Endereços de outra raiz, separados por vírgula |
| `-port` | `53` | Porta de todos os servidores (laboratório) |
| `-profile` | — | Verificações e severidades inspiradas em outra suíte: `zonemaster` ou `icann-rst` ([PERFIS.md](PERFIS.md)) |
| `-strict` | `false` | Sai com 1 também para avisos e falhas opcionais |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Códigos de saída: `0` = nenhuma falha obrigatória; `1` = alguma falha obrigatória, ou não
foi possível consultar o pai, ou nenhum servidor da zona pôde ser testado (todos só têm IPv6
e não há IPv6 aqui); `2` = erro de uso.

## Verificações

| ID | Verifica | RFC | Obrigatória |
|---|---|---|---|
| `delegation.parent` | O pai delega a zona (basta um servidor dele; a divergência aparece na linha seguinte) | RFC 1034 §4.2.1 | sim |
| `delegation.parent-consistent` | Todos os servidores do pai dão a mesma delegação | RFC 1034 §4.2.2 | não |
| `delegation.ns-count` | Pelo menos dois servidores | RFC 1034 §4.1 | não |
| `delegation.glue` | O pai envia o endereço dos servidores com nome dentro da zona | RFC 9471 §3.1 | sim |
| `delegation.glue-match` | Glue igual ao endereço publicado na zona | RFC 1034 §4.2.2 | não |
| `delegation.diversity` | Servidores em redes diferentes (/24, ou /48 em IPv6) | RFC 2182 §3.1 | não |
| `ns.address` | O nome de cada servidor tem endereço | RFC 1034 §4.2.1 | sim |
| `ns.cname` | O nome do servidor é um CNAME (só aparece quando é) | RFC 2181 §10.3 | não |
| `ns.ipv6` | Servidores com IPv6 | RFC 3596 | não |
| `ns.udp`, `ns.tcp` | Cada endereço responde por UDP e por TCP | RFC 1035 §4.2.1, RFC 7766 §5 | sim |
| `ns.authoritative` | Cada servidor responde com autoridade (não é *lame*) | RFC 1912 §2.8 | sim |
| `ns.recursion` | O servidor não anuncia recursão | RFC 5358 | não |
| `consistency.parent-child` | Pai e zona listam os mesmos servidores | RFC 1034 §4.2.2 | não |
| `consistency.ns-set`, `consistency.serial`, `consistency.soa` | Os servidores concordam entre si | RFC 1034 §4.2.2 e §4.3.5 | não |
| `soa.timers`, `soa.negative-ttl` | Valores coerentes no SOA | RFC 1912 §2.2, RFC 2308 §5 | não |
| `dnssec.ds` | O DS do pai corresponde a uma chave da zona | RFC 4035 §5.2 | não |
| `dnssec.signatures` | Cada servidor envia a assinatura do SOA dentro da validade | RFC 4035 §5.3.1 | não |

## Limites

- Uma falha de `dnssec.ds` ou `dnssec.signatures` tira a zona do ar para quem valida
  DNSSEC, mas não muda o código de saída, como em todo o projeto. Use `-strict` se a zona
  for assinada.
- As assinaturas não são validadas criptograficamente.
- Sem IPv6 funcionando no computador (ou no Docker, por padrão), os endereços IPv6 aparecem
  como não testados. Ter um endereço IPv6 não basta: um servidor raiz precisa responder.
- Listas com mais de 64 servidores não são seguidas, só 32 endereços por servidor são usados, e
  a busca do endereço de um servidor para depois de 100 buscas encadeadas ou 1 minuto. Isso
  impede que uma zona hostil prenda o programa.
- `ns.recursion` olha só o bit RA; não tenta resolver nomes de terceiros.
- Quando o servidor do pai também serve a zona, a delegação não pode ser vista
  separadamente, e as comparações entre pai e zona são puladas.

## Laboratório sem internet

`dns-mock -lab` sobe uma raiz, um TLD `.test` e zonas certas e quebradas. Ele usa vários
endereços 127.x, que só o Linux tem prontos; no Mac, use o bundle:

```bash
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -lab >/dev/null & sleep 1; dns-delegation -root 127.0.0.1 -port 5533 lame.test'
```

Zonas: `good`, `plain`, `lame`, `dead`, `stale`, `mismatch`, `single`, `noglue`, `badds`,
`expired`, `forged`, `badnsec`, `open`, `outside`, `loop` e `alias`, todas em `.test`. O defeito de cada uma
está descrito em [lab.go](../internal/mockdns/lab.go).
