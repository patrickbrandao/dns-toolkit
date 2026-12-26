# dns-keys

Confere as chaves DNSSEC de uma zona, o DS no pai, os registros CDS, a âncora da raiz e as
datas dos arquivos de chave. Faz o papel de `dnssec-dsfromkey`, `dnssec-checkds`,
`dnssec-cds` (a parte que confere), `dnssec-coverage`, `getds`, `getdnskeys`, `lsdnssec`,
`nsec3hash`, `knsec3hash`, `trustman` e `unbound-anchor`.

```bash
dns-keys example.com                                   # DNSKEY, DS, CDS e assinaturas
dns-keys .                                             # a raiz contra a âncora da IANA
dns-keys -anchor ancoras.conf example.com              # contra as suas âncoras
dns-keys -dir /var/lib/bind -period 180d example.com   # também as datas dos K*.key
dns-keys -file Kexample.com.+013+12345.key             # DS, sem usar a rede
dns-keys -nsec3hash "- 0" www.example.com
```

Chaves privadas nunca são lidas; de `-dir` só interessam os `K*.key`.

| Grupo | IDs |
|---|---|
| Chaves | `keys.present`, `keys.consistent`, `keys.flags`, `keys.algorithms`, `keys.signed`, `keys.revoked` |
| Pai | `ds.present`, `ds.consistent`, `ds.match`, `ds.digest` |
| Sincronismo com o pai (RFC 7344, RFC 9975) | `cds.valid`, `cds.consistent`, `cds.signed`, `cds.state` |
| Âncora | `anchor.match`, `anchor.new`, `anchor.stale` |
| Datas dos arquivos | `coverage.signing`, `coverage.prepublish`, `coverage.published` |

`cds.state` diz o que o pai deveria fazer: nada, trocar o DS ou apagá-lo. `cds.consistent` pergunta a
cada endereço dos servidores da zona, como a RFC 9975 exige do pai: um que responda diferente, ou que não
tenha o registro, impede a troca do DS.

`anchor.stale` separa a chave que a zona **revogou** (RFC 5011) da que só deixou de ser publicada.

## Troca de chave da raiz

A KSK-2024 (38696) assina a raiz desde 11/10/2026. A anterior, 20326, será publicada como revogada em
11/01/2027 e retirada em 22/03/2027 ([IANA](https://www.iana.org/dnssec/files)). Os programas já
confiam nas duas. O [`dns-mock -lab -root-rollover`](DNS-MOCK.md#raiz-com-a-chave-antiga-revogada) ensaia
esse dia, e o `dns_resolver_check` do [`dns-mcp`](DNS-MCP.md) pergunta a um resolvedor se ele confia na
chave atual.

Flags próprias: `-server` (um resolvedor em vez dos autoritativos), `-anchor`, `-file` (pode
repetir), `-digests` (padrão `2,4`), `-dir`, `-period` (padrão `90d`), `-offline`,
`-nsec3hash`, `-root`, `-port`, `-max-time` e `-strict`. As de conexão são as do
[`dns-query`](DNS-QUERY.md).

Saída em texto, JSON ou JSON Lines, com ou sem cores: [Formatos de saída](SAIDA.md).

Chaves sem suporte, como as de Ed448 ou de RSA com expoente de mais de 31 bits, aparecem, mas suas
assinaturas não são conferidas: o resultado é `SKIP`, não falha. O mesmo vale para um DS com
digest que não seja SHA-1, SHA-256 ou SHA-384. Um DS com SHA-1 não vale quando há outro com SHA-256
(RFC 4509 §3) ou, pelo mesmo motivo, SHA-384. `-digests` escolhe também o DS mostrado para as chaves de uma zona.

`-timeout` vale por consulta; `-max-time` (padrão `10m`) vale para todas as consultas da execução, porque é
a zona quem escolhe quantas são necessárias. Depois do prazo nada mais é perguntado. Sem as chaves, o
resultado é inconclusivo; com elas, o que faltava do DS, do CDS e do CDNSKEY sai `SKIP`, nunca como falha.

Códigos de saída: `0` = conferido, mesmo com achados; `1` = nada pôde ser conferido, ou há
falha ou aviso com `-strict`; `2` = erro de uso.
