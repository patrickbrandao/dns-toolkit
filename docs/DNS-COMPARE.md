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

# reenviar as consultas de uma captura e comparar com as respostas gravadas nela
dns-compare -replay trafego.pcap -servers 192.0.2.53

# as mesmas consultas em dois servidores; o primeiro é a referência
dns-compare -replay trafego.dnstap -servers ns-antigo.example.com,ns-novo.example.com -yes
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
- Numa delegação, que não tem seção de resposta, NS ou DS faltando ou sobrando entre os que o
  servidor manda. Os endereços (glue) não são comparados. Um servidor só manda o DS a quem pede
  DNSSEC, então pergunte também pelo tipo DS.
- Servidor que não respondeu: nada foi comparado, então nunca conta como igual.
- Com `-ttl`, TTLs diferentes. Entre resolvedores eles sempre variam por causa do cache.
- Com `-flags`, os bits AA, RA e AD.

Um servidor que recusa EDNS (FORMERR ou NOTIMP sem OPT) é consultado de novo sem ele (`no_edns` no
JSON), e o que se compara é a segunda resposta. Isso não vale para `-subnets` e `-replay`, em que a
consulta depende do EDNS. Uma referência gravada com `-save` até a versão 1.15.7, de um servidor
assim, tem o FORMERR em vez dos dados: grave-a de novo.

Nomes servidos por CDN ou com balanceamento podem responder valores diferentes a cada
consulta; nesses casos uma diferença não é defeito.

## Sub-redes de clientes

Com `-subnets`, a primeira sub-rede é a referência. Em GeoDNS a diferença é o esperado, e o
código `1` só diz que as respostas variam. Cada resposta traz o escopo (`answer good for a
/24`): o tamanho de rede para o qual o servidor diz que ela vale. O programa avisa quando o
escopo é `/0` (igual para todos) e quando o servidor ignora a sub-rede.

## Reenviar uma captura

Com `-replay`, as consultas vêm de um arquivo pcap, pcapng ou dnstap. Com um servidor em
`-servers`, as respostas dele são comparadas com as gravadas na captura. Com dois ou mais, a
referência é o primeiro servidor, e as respostas gravadas não são usadas.

**O que é enviado.** Só consultas comuns: opcode QUERY, classe IN e uma pergunta. Nunca são
enviados UPDATE, NOTIFY, transferências de zona (AXFR, IXFR), outros tipos que não são dados
(TKEY, por exemplo) nem mensagens assinadas com TSIG ou SIG(0). Consultas iguais vão uma vez
só. Valem os sinais RD, AD, CD e DO e o tamanho de EDNS da captura. As opções EDNS (cookie,
sub-rede do cliente) ficam de fora, porque pertencem a quem fez a consulta. O resumo diz
quantas mensagens ficaram de fora e por quê.

**Para onde.** Só para os servidores de `-servers`. Nenhum endereço da captura é usado como
destino nem como origem; `-replay-server` só escolhe de qual servidor da captura tirar as
consultas. O transporte é o de `-servers`, não o da captura.

**Privacidade.** Os nomes consultados podem revelar o que pessoas acessam, e quem recebe as
consultas passa a vê-los. Por isso, e por ser tráfego que o servidor não pediu, endereços fora
de redes privadas exigem `-yes`. Só reenvie para servidores seus ou com permissão.

**Limites.** O padrão é 20 consultas por segundo a cada servidor, 1000 consultas diferentes e 5
minutos. Os máximos são 1000 por segundo, 100000 consultas e 1 hora. Uma consulta sem
resposta por UDP é repetida uma vez, e uma resposta truncada é pedida de novo por TCP; essas
repetições não entram na conta da taxa.

**O que é comparado.** RCODE, registros, os sinais AA, RA e AD e o TTL. Numa delegação, que
não tem seção de resposta, são comparados os NS e DS. Use `-flags=false` ou `-ttl=false` para
deixar os sinais ou o TTL de fora.

**TTL.** Num servidor autoritativo o TTL é fixo, então qualquer diferença conta. Numa resposta
de cache (sem AA) ele diminui com o tempo, e valores diferentes não dizem nada sobre os dados
(RFC 1035 §3.2.1); por isso não é comparado se uma das duas respostas não tiver AA. Com
`-ttl-tolerance`, por exemplo `-ttl-tolerance 1h`, o TTL de todas as respostas é comparado, e
diferenças até esse valor são aceitas.

**Respostas gravadas.** Uma resposta truncada na captura não serve de referência. Se a captura
tem respostas diferentes para a mesma consulta, vale a última, e o programa avisa. Dados que
mudaram depois da captura, balanceamento e CDN também aparecem como diferença.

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
| `-replay` | — | Captura cujas consultas são reenviadas; `-` lê da entrada padrão |
| `-replay-ports` | `53` | Portas de DNS na captura |
| `-replay-server` | — | Só o tráfego deste servidor, ou rede, da captura |
| `-replay-max` | `1000` | Consultas diferentes a enviar |
| `-replay-qps` | `20` | Consultas por segundo a cada servidor |
| `-replay-duration` | `5m` | Tempo máximo de envio |
| `-ttl-tolerance` | `0` | Diferença de TTL aceita; compara também respostas de cache |
| `-yes` | `false` | Confirma o reenvio para fora de redes privadas |
| `-timeout` | `3s` | Limite por consulta; por UDP há uma segunda tentativa |
| `-insecure` | `false` | Não valida certificados de DoT e DoH |
| `-all` | `false` | Lista também as respostas iguais |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

`-save` não grava nada se alguma consulta ficar sem resposta. Arquivos gravados até a versão
1.15.7 não têm os NS das delegações: `-baseline` avisa em stderr e compara o resto. Grave-os de novo
antes da mudança. As versões antigas recusam os arquivos novos.

Códigos de saída: `0` = tudo o que foi comparado é igual; `1` = alguma diferença, servidor sem
resposta ou reenvio interrompido por Ctrl-C; `2` = erro de uso ou de arquivo. Com `-replay`, as
consultas que passam de `-replay-max` ou `-replay-duration` não são comparadas e não mudam o
código; o resumo diz quantas foram.

## Docker

Para gravar ou ler arquivos, monte uma pasta. A imagem roda com o usuário 65532; use o seu
para poder gravar:

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/data" tmsoftbrasil/dns-compare \
  -servers 192.0.2.53 -save /data/antes.json example.com
```
