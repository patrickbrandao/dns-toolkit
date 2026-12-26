# dns-query

Consulta DNS com controle de cada parte da mensagem. Faz o papel de `dig`, `host`,
`nslookup`, `kdig`, `khost`, `mdig` e `arpaname`.

## Uso

```bash
dns-query example.com                          # A, pelo servidor do sistema
dns-query @1.1.1.1 example.com MX TXT
dns-query @dot://1.1.1.1 example.com           # também tcp:// e https://host/dns-query
dns-query @1.1.1.1 200.160.4.6                 # nome de um endereço
dns-query -dnssec -nsid -norecurse @192.0.2.53 example.com SOA
dns-query -subnet 200.160.0.0/20 @8.8.8.8 www.example.com
dns-query -tsig-file chave.conf @192.0.2.53 example.com AXFR
dns-query @192.0.2.53 example.com IXFR=2026010101
dns-query -opcode notify @192.0.2.54 example.com SOA
dns-query -pipeline -file nomes.txt @tcp://192.0.2.53   # tudo em uma conexão
```

Sem `@servidor`, só o primeiro `nameserver` do `/etc/resolv.conf` é usado. Se houver outros, uma nota em
stderr diz quais não foram consultados; com `-short` ela não aparece.

O arquivo de nomes tem o formato do [`dns-compare`](DNS-COMPARE.md).

Com DoH, redirecionamentos entre endereços `https://` são seguidos. Um redirecionamento para
`http://` é erro: a consulta sairia sem TLS.

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-short` | `false` | Só os dados das respostas |
| `-hex` | `false` | Os bytes da resposta |
| `-class`, `-opcode` | `IN`, `QUERY` | Classe e operação |
| `-norecurse`, `-aa`, `-ad`, `-cd`, `-z` | `false` | Bits do cabeçalho |
| `-0x20` | `false` | Nome com maiúsculas alternadas, exigidas de volta |
| `-noedns`, `-edns`, `-bufsize`, `-dnssec` | — | EDNS: sem ele, versão, tamanho anunciado e DO |
| `-nsid`, `-cookie`, `-subnet`, `-expire`, `-keepalive`, `-padding`, `-opt` | — | Opções EDNS |
| `-tsig`, `-tsig-file` | — | Assina com TSIG e confere a assinatura da resposta |
| `-tries`, `-ignore-tc` | `2`, `false` | Tentativas por UDP; não repetir por TCP |
| `-doh-get` | `false` | GET em vez de POST |
| `-file`, `-parallel`, `-pipeline` | — | Várias perguntas |
| `-expect-rcode` | — | Sai com 1 se alguma resposta tiver outro RCODE |
| `-timeout` | `3s` | Limite por consulta |
| `-tls-server-name`, `-ca`, `-pin`, `-insecure` | — | Nome, CA, chave pública (SHA-256 em base64) ou nenhuma validação do certificado |
| `-source`, `-4`, `-6` | — | Endereço de origem e família |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

A chave em `-tsig` aparece na lista de processos do computador; prefira `-tsig-file`, com o
arquivo que o `tsig-keygen` gera.

Códigos de saída: `0` = todas as perguntas tiveram resposta, mesmo NXDOMAIN; `1` = alguma
ficou sem resposta, a transferência falhou, a TSIG não confere ou o RCODE não é o esperado;
`2` = erro de uso.

Uma transferência de zona para com erro depois de 1 GiB ou de 1 hora. Por TLS (`dot://`), só é feita
com TLS 1.3 (RFC 9103 §7.2).
