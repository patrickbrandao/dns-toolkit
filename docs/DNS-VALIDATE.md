# dns-validate

Valida DNSSEC no próprio programa: monta a cadeia de confiança da raiz até a resposta,
confere cada assinatura e as provas de inexistência (NSEC e NSEC3). Faz o papel de `delv`,
`unbound-host -D`, `dt-validate`, `dt-danechk` e `dnssec-check`.

```bash
dns-validate www.example.com                           # direto dos servidores autoritativos
dns-validate -strict -expires 7d example.com SOA MX
dns-validate -server 9.9.9.9 www.example.com           # este resolvedor valida?
dns-validate -dane mail.example.com:25                 # certificado contra o TLSA
```

| Resultado | Significado |
|---|---|
| `secure` | Provado, da âncora até a resposta, também quando a resposta é "não existe" |
| `insecure` | A cadeia prova que a zona não é assinada, ou só que ali pode haver nomes sem assinatura (NSEC3 com opt-out) |
| `bogus` | A prova falha: assinatura errada ou vencida, DS sem chave, negação sem prova |
| `indeterminate` | Nada pôde ser provado, por falta de resposta ou por um algoritmo sem suporte |

Com `-server`, os dados vêm do resolvedor com CD=1 e são validados aqui; depois a mesma
pergunta sem CD mostra se ele também valida (bit AD, ou SERVFAIL no que é falso).

| ID | Verificação |
|---|---|
| `chain.zone` | Chaves de cada zona provadas pela âncora ou pelo DS |
| `chain.algorithms` | Algoritmos e tamanhos de chave atuais (RFC 9904, que substituiu a RFC 8624) |
| `answer.secure` | Resposta provada |
| `answer.nsec3` | NSEC3 sem iterações nem salt (RFC 9276) |
| `answer.expires` | Validade das assinaturas, com `-expires` |
| `resolver.verdict` | O resolvedor de `-server` valida e concorda |
| `dane.tlsa`, `dane.certificate` | TLSA seguro e igual ao certificado apresentado; servidor SMTP sem STARTTLS, com TLSA seguro, é falha (RFC 7672 §2.2) |

Flags próprias: `-server`, `-anchor` (DS, DNSKEY, `trust-anchors` do BIND ou XML da IANA),
`-root`, `-port`, `-expires`, `-dane` (pode repetir), `-starttls` (`smtp`, `none` ou `auto`),
`-max-time` e `-strict`. As de conexão são as do [`dns-query`](DNS-QUERY.md).

Saída em texto, JSON ou JSON Lines, com ou sem cores: [Formatos de saída](SAIDA.md).

Códigos de saída: como no resto do projeto, DNSSEC é informativo. `0` = houve conclusão,
**mesmo que seja `bogus`**; `1` = nenhuma conclusão, ou algum `bogus` ou aviso com `-strict`;
`2` = erro de uso. Em scripts, use `-strict`.

Com `-dane`, um TLSA seguro é só metade da conferência: se nenhum certificado foi comparado (porta
bloqueada, servidor fora do ar, erro no TLS, host sem endereço ou prazo vencido), a linha sai `SKIP` e o
veredito é `inconclusive`, com o nome do serviço. O mesmo vale para um TLSA `indeterminate`. A saída é `1` quando nada do que foi pedido teve
conclusão. Quando outro serviço ou outra pergunta teve, é `0`, ou `1` com `-strict`. Basta um endereço
do serviço comparado para haver conclusão, e uma falha em qualquer verificação prevalece sobre o
`inconclusive`. Muitas redes bloqueiam a saída para a porta 25.

Algoritmos conferidos: RSA (SHA-1, SHA-256, SHA-512), ECDSA P-256 e P-384 e Ed25519. DSA,
GOST e Ed448 não existem na biblioteca padrão do Go e contam como sem suporte:
o resultado é `indeterminate`, porque outro validador pode aceitar a resposta. Um DS com SHA-1 é
ignorado quando há outro com SHA-256 (RFC 4509 §3) ou, pelo mesmo motivo, SHA-384.
Uma âncora só com DS de digest sem suporte e chaves RSA com expoente de mais de 31 bits também dão
`indeterminate`.

Para que uma zona hostil não prenda o programa, uma resposta com mais de 64 registros NSEC ou NSEC3,
ou com mais de duas combinações de salt e iterações, é recusada, e o resultado é `bogus`
(CVE-2023-50868). Um NSEC3 com mais de 2500 iterações, ou com algoritmo de hash desconhecido, não é
calculado: o resultado é `indeterminate`, porque o limite é deste programa. Validadores comuns param
bem antes, e a RFC 9276 §3.1 manda usar zero iterações.

`-timeout` vale por consulta; `-max-time` (padrão `10m`) vale para a execução inteira, porque é a zona
quem escolhe quantas consultas são necessárias. Depois do prazo nada mais é perguntado: termina só a
consulta em andamento, e o que faltava sai `indeterminate` ou SKIP, nunca `bogus`.

As âncoras da raiz são as da IANA e fazem parte do programa; `dns-keys .` avisa quando elas
ficarem velhas. O que muda em 11/01/2027 está em [`dns-keys`](DNS-KEYS.md#troca-de-chave-da-raiz).

## Laboratório sem internet

O `dns-mock -lab` mostra ao iniciar a âncora da sua raiz. `good.test` é segura, `plain.test`
não é assinada, `expired.test` e `badds.test` são falsas, em `forged.test` só `www` foi
alterado depois da assinatura, e em `badnsec.test` só as
[respostas negativas](DNS-MOCK.md#prova-de-inexistência-defeituosa) são falsas:

```bash
docker run --rm tmsoftbrasil/dns-toolkit sh -c \
  'dns-mock -lab >/tmp/lab & sleep 1; sed -n "s/^anchor: //p" /tmp/lab >/tmp/a
   dns-validate -anchor /tmp/a -root 127.0.0.1 -port 5533 good.test www.forged.test'
```
