# dns-update

Testa e envia atualizações dinâmicas (RFC 2136), com ou sem TSIG. Faz o papel de `nsupdate` e
`knsupdate`.

```bash
dns-update 192.0.2.53 example.com                              # aceita daqui? não muda nada
dns-update -test -tsig-file chave.conf 192.0.2.53 example.com  # ciclo completo
dns-update -add "www.example.com 300 A 192.0.2.80" -require "!www.example.com A" 192.0.2.53 example.com
dns-update -file mudancas.txt 192.0.2.53 example.com           # prereq, update e send do nsupdate
```

- **Sem opções**, envia uma atualização que não altera nada, a remoção de um TXT que não existe, e
  informa se seria aceita. Se só uma atualização vazia for aceita, o resultado é aviso: a chave deve
  ter uma política por nome ou tipo, como a `update-policy` do BIND. Para testar um nome específico,
  use `-delete` com um registro que não existe.
- **`-test`** grava um TXT com nome aleatório, confere se ele é servido, confere se um
  pré-requisito não atendido impede a mudança, apaga o registro e confere que sumiu. Com
  chave, confere também se a mesma atualização **sem** a chave é recusada.
- **`-add`, `-delete`, `-require`, `-file`** alteram a zona de verdade. Os nomes são
  escritos inteiros.
- Texto com `;` ou espaços vai entre aspas dentro do registro:
  `-add '_dmarc.example.com 300 TXT "v=DMARC1; p=reject"'`. Um `;` fora das aspas é erro, e nada é
  enviado. Em `-file`, comentário só em linha própria, começada por `;` ou `#`, e não no fim de um
  comando.
- Em `-file`, uma linha em branco envia a mensagem, como `send` e como no `nsupdate`. Se uma
  mensagem for recusada, as seguintes não são enviadas.

Uma atualização não é repetida por UDP: o servidor pode ter aplicado a que ficou sem
resposta.

| ID | Verificação | Obrigatória |
|---|---|---|
| `update.accepted` | O servidor aceita atualizações daqui | sim |
| `update.add`, `update.visible` | O registro é gravado e servido | sim |
| `update.prerequisite` | Pré-requisito não atendido impede a mudança | não |
| `update.delete`, `update.gone` | O registro é apagado e deixa de ser servido | sim |
| `update.unsigned` | Sem a chave, é recusado | não |

Flags próprias: `-test`, `-add`, `-delete`, `-require`, `-file`, `-ttl` (padrão 300), `-tsig`,
`-tsig-file` e `-strict`. As de conexão são as do [`dns-query`](DNS-QUERY.md).

Saída em texto, JSON ou JSON Lines, com ou sem cores: [Formatos de saída](SAIDA.md).

Códigos de saída: `0` = aceito; `1` = recusado, sem resposta ou alguma verificação obrigatória
falhou; `2` = erro de uso. GSS-TSIG (Active Directory) e SIG(0) não são suportados.
