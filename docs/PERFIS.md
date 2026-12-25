# Perfis de verificação

Um perfil escolhe quais verificações rodam e quanto vale cada problema, seguindo a lista de casos e
os níveis que outra suíte de testes publica. Existe no `dns-compliance` e no `dns-delegation`:

```bash
dns-compliance -profile zonemaster ns1.example.net example.net   # um servidor da zona
dns-delegation -profile zonemaster example.net                   # a zona inteira
```

Sem `-profile`, nada muda: nem as verificações, nem a saída, nem o código de saída.

> **Um perfil não é a suíte que o inspirou.** Ele não prevê o resultado dela e não certifica nada.
> Cada verificação cobre só uma parte do caso com que é comparada, e vários casos não têm
> verificação nenhuma. O relatório repete este aviso e lista os casos não cobertos. Para o
> resultado de verdade, use o [Zonemaster](https://zonemaster.net) ou o
> [RST da ICANN](https://icann.org/rst).

| Perfil | Inspirado em | Para quê |
|---|---|---|
| `zonemaster` | Casos de teste e perfil padrão do Zonemaster v2026.1.2 | Zonas em geral |
| `icann-rst` | Testes de DNS e DNSSEC do RST v2.0 da ICANN, como publicados em dezembro de 2026 | Zonas de TLD: exige IPv6, DNSSEC e servidores idênticos |

## O que muda

- **Severidade:** `ERROR` e `CRITICAL` viram `FAIL`; `WARNING` vira `WARN`; `NOTICE` vira `INFO`.
- **Código de saída:** é `1` quando há algum `FAIL`, porque nas duas suítes só esses níveis reprovam. Por isso o
  resultado pode ser mais brando ou mais rígido que o normal: sem TCP, o `dns-compliance` sai com `1`; com
  `-profile zonemaster`, só avisa; com `-profile icann-rst`, volta a sair com `1`.
- **O que não foi visto não piora:** se uma verificação não pôde ser feita, ela não vira `FAIL`. O
  silêncio só diante da consulta fora do comum, de um servidor que responde à comum, é um problema visto.
- **Relatório:** cada resultado diz com que caso se compara (`case` no JSON), e o objeto `profile` traz
  o aviso e a lista `not_covered`.
- **Verificações:** só as da tabela abaixo. No `dns-compliance`, DoT, DoH, cookies, NSID e outras ficam de fora, e
  `-types` não pode ser usado junto.

Use no `dns-compliance` um servidor da própria zona. Um resolvedor recebe `FAIL` em `security.open-resolver`
quando resolve nomes de terceiros, como no caso Nameserver01; para testar isso, informe um nome de fora com
`-open-resolver-name`.

## Tabela

Depois da barra está um tipo de problema da mesma verificação que recebe outra severidade. "—" quer dizer
que o perfil não usa a verificação ou não separa aquele tipo.

| Verificação | `zonemaster` | `icann-rst` |
|---|---|---|
| `consistency.ns-set` | INFO; Consistency04 | FAIL; Consistency04 |
| `consistency.parent-child` | FAIL; Delegation07 | FAIL; Delegation07 |
| `consistency.parent-child/extra` | INFO; Delegation07 | INFO; Delegation07 |
| `consistency.serial` | WARN; Consistency01 | — |
| `consistency.soa` | INFO; Consistency02, Consistency03, Consistency06 | FAIL; Consistency02, Consistency03, Consistency06 |
| `delegation.diversity` | WARN; Connectivity04 | — |
| `delegation.glue` | WARN; Consistency05 | FAIL; Consistency05 |
| `delegation.glue-match` | FAIL; Consistency05 | FAIL; Consistency05 |
| `delegation.glue-match/extra` | INFO; Consistency05 | FAIL; Consistency05 |
| `delegation.ns-count` | FAIL; Delegation01 | FAIL; Delegation01 |
| `delegation.parent` | FAIL; Basic01 | FAIL; sem caso |
| `delegation.parent-consistent` | WARN; Consistency05 | FAIL; Consistency05 |
| `delegation.parent-consistent/missing` | FAIL; Basic01 | FAIL; Consistency05 |
| `dnssec.ds` | FAIL; DNSSEC02, DNSSEC11 | FAIL; DNSSEC02 |
| `dnssec.ds/no-ds` | WARN; DNSSEC07 | — |
| `dnssec.ds/unsigned` | — | FAIL; DNSSEC03 |
| `dnssec.signatures` | FAIL; DNSSEC09 | FAIL; DNSSEC09 |
| `edns.badvers` | WARN; Nameserver10 | FAIL; Nameserver10 |
| `edns.support` | WARN; Nameserver02 | FAIL; Nameserver02 |
| `edns.unknown-flag` | WARN; Nameserver12 | FAIL; Nameserver12 |
| `edns.unknown-option` | WARN; Nameserver11 | FAIL; Nameserver11 |
| `ns.address` | FAIL; Nameserver06, Basic02 | FAIL; Nameserver06 |
| `ns.address/glue-only` | INFO; Consistency05 | FAIL; Consistency05 |
| `ns.authoritative` | FAIL; Basic02, Delegation04, Delegation06 | FAIL; Connectivity01, Delegation04 |
| `ns.cname` | FAIL; Delegation05 | FAIL; Delegation05 |
| `ns.ipv6` | INFO; Delegation01 | INFO; Delegation01 |
| `ns.ipv6/none` | — | FAIL; Delegation01 |
| `ns.recursion` | WARN; Nameserver01 | WARN; Nameserver01 |
| `ns.tcp` | WARN; Connectivity02 | FAIL; Connectivity02 |
| `ns.udp` | WARN; FAIL se nenhum passa; Connectivity01, Basic02 | FAIL; Connectivity01 |
| `protocol.case-echo` | WARN; Nameserver08 | WARN; Nameserver08 |
| `protocol.case-echo/changed` | WARN; Nameserver08 | WARN; Nameserver08 |
| `security.axfr` | INFO; Nameserver03 | — |
| `security.open-resolver` | WARN; Nameserver01 | WARN; Nameserver01 |
| `security.open-resolver/open` | FAIL; Nameserver01 | FAIL; Nameserver01 |
| `security.version-bind` | INFO; Nameserver15 | — |
| `soa.negative-ttl` | INFO; Zone06 | — |
| `soa.timers` | WARN; Zone05 | — |
| `soa.timers/retry` | INFO; Zone03 | — |
| `transport.header` | FAIL; Basic02 | FAIL; Connectivity01 |
| `transport.rcode` | FAIL; Basic02 | FAIL; Connectivity01 |
| `transport.tcp` | WARN; Connectivity02 | FAIL; Connectivity02 |
| `transport.udp` | WARN; FAIL se nenhum passa; Connectivity01, Basic02 | FAIL; Connectivity01 |
| `types.aaaa` | FAIL; Nameserver05 | FAIL; Nameserver05 |
| `types.aaaa/nxdomain` | WARN; Nameserver05 | FAIL; Nameserver05 |

Tipos de problema: `extra`, só há servidores ou endereços a mais na zona; `missing`, um servidor do
pai não conhece a delegação; `glue-only`, o endereço só existe no pai; `none`, nenhum servidor tem IPv6; `unsigned`,
zona sem assinatura; `no-ds`, zona assinada sem DS no pai; `retry`, só o *retry* está fora do lugar;
`nxdomain`, o nome testado não existe; `open`, resolveu um nome de terceiros; `changed`, a caixa das letras mudou.

## Diferenças conhecidas

| Verificação | O que a suíte faz de diferente |
|---|---|
| `delegation.diversity` | O caso Connectivity04 usa o prefixo anunciado na Internet; aqui é o /24 ou o /48 |
| `ns.recursion` | O caso Nameserver01 pergunta por nomes de terceiros; aqui só se vê o bit RA, por isso nunca passa de `WARN` |
| `delegation.ns-count` | O caso Delegation01 conta também servidores por IPv4 e por IPv6 em separado |
| `dnssec.*` | As suítes validam as assinaturas; use [`dns-validate`](DNS-VALIDATE.md) e [`dns-keys`](DNS-KEYS.md) |
| `soa.*` | Os casos Zone02 a Zone06 têm valores mínimos próprios para cada tempo |
| `delegation.parent`, em `icann-rst` | Não é um caso do RST, que recebe os servidores do registro; sem ela não há o que testar |

## Fontes

- Zonemaster: [especificação dos casos](https://github.com/zonemaster/zonemaster/tree/master/docs/public/specifications/tests)
  e níveis do perfil padrão do `zonemaster-engine`.
- RST: [icann/rst-test-specs](https://github.com/icann/rst-test-specs), em especial
  `zonemaster-test-policies.yaml`, que diz quais casos do Zonemaster são pulados e quais níveis mudam.

Só os nomes dos casos e os níveis foram usados. Nenhum código ou texto foi copiado. As especificações do
Zonemaster têm licença CC BY 4.0, e as do RST, BSD de 3 cláusulas.
