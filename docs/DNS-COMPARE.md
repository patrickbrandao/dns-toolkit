# dns-compare

Mostra as diferenças entre as respostas de servidores DNS, ou entre um servidor agora e o
que ele respondia antes de uma mudança.

## Uso

```bash
# o primeiro servidor é a referência
dns-compare -servers 1.1.1.1,8.8.8.8 example.com

# migração: servidor antigo contra o novo, com uma lista de nomes
dns-compare -norecurse -servers ns-antigo.example.com,ns-novo.example.com -file nomes.txt

# antes e depois de uma mudança no mesmo servidor
dns-compare -norecurse -servers 192.0.2.53 -save antes.json -file nomes.txt
dns-compare -norecurse -servers 192.0.2.53 -baseline antes.json

# GeoDNS: o que um servidor responde a cada sub-rede de cliente (EDNS Client Subnet)
dns-compare -all -norecurse -types A -servers ns1.example.com \
  -subnets 200.160.0.0/24,133.0.0.0/24 www.example.com
```

Um servidor é `host[:porta]` (UDP, com repetição por TCP se a resposta vier truncada),
`tcp://host`, `dot://host` ou `https://host/dns-query`.

O arquivo de nomes tem um nome por linha, opcionalmente com os tipos; `#` inicia um
comentário:

```
example.com A,AAAA,MX,NS,SOA
www.example.com
_sip._tcp.example.com SRV
```

## O que conta como diferença

- RCODE diferente.
- Registro faltando ou sobrando na seção de resposta, incluindo os CNAME do caminho. A
  ordem dos registros e as maiúsculas nos nomes não importam.
- Servidor que não respondeu: nada foi comparado, então nunca conta como igual.
- Com `-ttl`, TTLs diferentes. Entre resolvedores eles sempre variam por causa do cache.
- Com `-flags`, os bits AA, RA e AD.

Nomes servidos por CDN ou com balanceamento podem responder valores diferentes a cada
consulta; nesses casos uma diferença não é defeito.

## Sub-redes de clientes

Com `-subnets`, a primeira sub-rede é a referência. Em GeoDNS a diferença é o esperado, e o
código `1` só diz que as respostas variam. Cada resposta traz o escopo (`answer good for a
/24`): o tamanho de rede para o qual o servidor diz que ela vale. O programa avisa quando o
escopo é `/0` (igual para todos) e quando o servidor ignora a sub-rede.

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-servers` | — | Servidores separados por vírgula; o primeiro é a referência |
| `-types` | `A,AAAA,CNAME,MX,NS,TXT` | Tipos para os nomes sem tipo próprio |
| `-file` | — | Arquivo de nomes; `-` lê da entrada padrão |
| `-subnets` | — | Sub-redes de cliente a comparar em um só servidor |
| `-save` / `-baseline` | — | Grava as respostas / compara com as gravadas |
| `-norecurse` | `false` | RD=0, para servidores autoritativos |
| `-ttl`, `-flags` | `false` | Comparações adicionais |
| `-parallel` | `8` | Consultas simultâneas |
| `-timeout` | `3s` | Limite por consulta; por UDP há uma segunda tentativa |
| `-insecure` | `false` | Não valida certificados de DoT e DoH |
| `-all` | `false` | Lista também as respostas iguais |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

`-save` não grava nada se alguma consulta ficar sem resposta.

Códigos de saída: `0` = tudo igual; `1` = alguma diferença ou servidor sem resposta; `2` =
erro de uso ou de arquivo.

## Docker

Para gravar ou ler arquivos, monte uma pasta. A imagem roda com o usuário 65532; use o seu
para poder gravar:

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/data" tmsoftbrasil/dns-compare \
  -servers 192.0.2.53 -save /data/antes.json example.com
```
