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
| `-external` | — | Roda também `zonemaster-cli` ou `dnsviz`, se instalados ([abaixo](#ferramentas-de-terceiros)) |
| `-external-timeout` | `5m` | Limite de tempo de cada uma dessas ferramentas |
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
| `delegation.sibling-glue` | A zona funciona sem o glue de zonas irmãs, explicado abaixo | RFC 9471 §3.2 | não |
| `delegation.diversity` | Servidores em redes diferentes (/24, ou /48 em IPv6) | RFC 2182 §3.1 | não |
| `ns.address` | O nome de cada servidor tem endereço | RFC 1034 §4.2.1 | sim |
| `ns.cname` | O nome do servidor é um CNAME (só aparece quando é) | RFC 2181 §10.3 | não |
| `ns.ipv6` | Servidores com IPv6 | RFC 3596 | não |
| `ns.udp`, `ns.tcp` | Cada endereço responde por UDP e por TCP; é aviso quando o servidor tem autoridade por UDP e, por TCP, só dá erro ou resposta sem autoridade | RFC 1035 §4.2.1, RFC 7766 §5 | sim |
| `ns.authoritative` | Cada servidor responde com autoridade (não é *lame*) | RFC 1912 §2.8 | sim |
| `ns.recursion` | O servidor não anuncia recursão | RFC 5358 | não |
| `consistency.parent-child` | Pai e zona listam os mesmos servidores | RFC 1034 §4.2.2 | não |
| `consistency.ns-set`, `consistency.serial`, `consistency.soa` | Os servidores concordam entre si | RFC 1034 §4.2.2 e §4.3.5 | não |
| `soa.timers`, `soa.negative-ttl` | Valores coerentes no SOA | RFC 1912 §2.2, RFC 2308 §5 | não |
| `dnssec.ds` | O DS do pai corresponde a uma chave da zona | RFC 4035 §5.2 | não |
| `dnssec.signatures` | Cada servidor envia a assinatura do SOA dentro da validade | RFC 4035 §5.3.1 | não |

## Ferramentas de terceiros

`-external zonemaster-cli,dnsviz` roda também essas ferramentas, uma depois da outra, e anexa o que
elas dizem ao relatório. Elas só rodam com essa opção, e só se já estiverem no PATH; as nossas
imagens Docker não as incluem.

```bash
dns-delegation -external zonemaster-cli,dnsviz example.com
dns-delegation -json -external dnsviz example.com | jq '.external[] | {tool, status, detail}'
```

- O resultado aparece à parte, identificado como de terceiros, com a severidade e as palavras da
  própria ferramenta. Em JSON ele vem em `external`, com os comandos executados e a saída original
  (até 1 MiB). São listadas até 50 mensagens.
- **Não muda o código de saída**, nem com `-strict`.
- Ferramenta ausente, interrompida, com erro ou que passou do tempo aparece como `SKIP`, com o motivo.
- Nada passa por um shell. Só vão nomes com letras, números, hífens e sublinhados que não comecem
  com hífen, depois de `--`. Variáveis de ambiente com cara de segredo (`KEY`, `TOKEN`, `SECRET`,
  `PASSW` ou `CREDENTIAL` no nome) não são repassadas.
- As duas partem da raiz da Internet, então a opção não combina com `-root` nem com `-port`. `-4`
  vale também para elas.
- O `zonemaster-cli` lê a configuração do usuário (`~/.zonemaster/cli.args`), se houver.
- O `dnsviz` roda em duas etapas, `probe` e `grok`. Sem erros nem avisos ele não escreve nada, e o
  relatório diz `no problem reported`.

Comandos usados: `zonemaster-cli --json --no-raw --level=NOTICE -- <zona>` e
`dnsviz probe -d 1 -A -a . -- <zona>`, seguido de `dnsviz grok -l warning -c`.

## Limites

- Uma falha de `dnssec.ds` ou `dnssec.signatures` tira a zona do ar para quem valida
  DNSSEC, mas não muda o código de saída, como em todo o projeto. Use `-strict` se a zona
  for assinada.
- As assinaturas não são validadas criptograficamente.
- Sem IPv6 funcionando no computador (ou no Docker, por padrão), os endereços IPv6 aparecem
  como não testados. Ter um endereço IPv6 não basta: um servidor raiz precisa responder.
- Listas com mais de 64 servidores, do pai ou da própria zona, não são seguidas, só 32 endereços
  por servidor são usados, e a busca do endereço de um servidor para depois de 100 buscas
  encadeadas ou cerca de 1 minuto. Não há um limite para a execução inteira: numa zona feita para
  isso, com muitos servidores mudos, a verificação pode levar horas. Ctrl-C a encerra na hora; em
  scripts, limite o tempo por fora, por exemplo com `timeout 10m`.
- `ns.recursion` olha só o bit RA; não tenta resolver nomes de terceiros.
- Quando o servidor do pai também serve a zona, a delegação não pode ser vista
  separadamente, e as comparações entre pai e zona são puladas.

## Zonas que dependem uma da outra

O pai pode enviar também o endereço de servidores com nome em outra zona dele, o *sibling glue*.
Se `a.com` usa `ns.b.com` e `b.com` usa `ns.a.com`, só esse glue dá um começo à busca. Desde outubro de
2025, o BIND 9.18 e o 9.20 só confiam no glue de nomes que ficam dentro da própria zona delegada
([ISC](https://kb.isc.org/docs/strict-glue)): neles, essas duas zonas deixaram de resolver.

`delegation.sibling-glue` procura os mesmos servidores sem aceitar esse glue. Falha quando nenhum pode
ser achado assim, e avisa quando só alguns podem. Não muda o código de saída, porque outros resolvedores
ainda aceitam. A correção é dar a uma das zonas um servidor com nome dentro dela, com glue.

## Laboratório sem internet

`dns-mock -lab` sobe uma raiz, um TLD `.test` e zonas certas e quebradas. Ele usa vários
endereços 127.x, que só o Linux tem prontos; no Mac, use o bundle:

```bash
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -lab >/dev/null & sleep 1; dns-delegation -root 127.0.0.1 -port 5533 lame.test'
```

Zonas: `good`, `plain`, `lame`, `dead`, `stale`, `mismatch`, `single`, `noglue`, `badds`,
`expired`, `forged`, `badnsec`, `open`, `outside`, `loop`, `alias` e `sibling`, todas em `.test`. O defeito
de cada uma está descrito em [lab.go](../internal/mockdns/lab.go).
