# dns-capture

Conta e lista as mensagens DNS de tráfego capturado. Faz o papel de `dnstop`, `dnspktflow` e
`dnstap-read`.

```bash
dns-capture trafego.pcap                                # pcap, pcapng ou dnstap
dns-capture -list -filter servfail trafego.pcapng
dns-capture -tables clients,names -levels 2 -top 20 dns.tap
sudo tcpdump -i any -U -w - port 53 | dns-capture -duration 30s -
sudo dns-capture -i eth0 -duration 1m                   # ao vivo, só no Linux
```

A captura ao vivo no Docker precisa da rede do computador e de permissão para ouvir:

```bash
docker run --rm --network host --cap-add NET_RAW -u 0 tmsoftbrasil/dns-capture -i any -duration 1m
```

No Mac, use o `tcpdump` como no exemplo.

O resumo traz consultas por segundo, latência por transporte (consulta casada com a
resposta), perguntas sem resposta por servidor e as tabelas `types`, `rcodes`, `opcodes`,
`transports`, `clients`, `servers`, `names`, `client_names`, `flows`, `sizes` e `suspects`.

| Flag | Padrão | Descrição |
|---|---|---|
| `-i` | — | Interface; `any` é todas |
| `-duration` | — | Para depois deste tempo |
| `-ports` | `53` | Portas DNS |
| `-list` | `false` | Uma linha por mensagem; com `-json` ou `-jsonl`, um objeto por linha |
| `-filter` | — | `unknown-tlds`, `a-for-a`, `rfc1918-ptr`, `qtype-any`, `refused`, `servfail` ou `nxdomain`. Com os três últimos só as respostas são contadas, e as tabelas saem delas |
| `-name`, `-type`, `-host` | — | Só este nome e os abaixo dele, este tipo, este endereço ou prefixo |
| `-levels` | `2` | Quantos rótulos do nome separar; `1` é o TLD, `0` o nome todo |
| `-top`, `-tables` | `10`, todas | Linhas por tabela e quais tabelas |
| `-timeout` | `5s` | Depois disto a consulta conta como sem resposta, e a resposta que ainda chegar, como resposta sem consulta |
| `-anonymize` | `false` | Mostra só o /24 ou /48 dos clientes; das duas pontas em mensagens malformadas, ou quando a porta e o bit QR discordam |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Capturas mostram o que as pessoas consultam. Capture só em redes suas, ou com autorização, e
use `-anonymize` antes de compartilhar o resultado.

- TCP é remontado, também fora de ordem; conexões paradas há 2 minutos dão lugar a novas quando há 65 mil abertas. DoT e DoH são cifrados: só aparecem com dnstap.
- Fragmentos IP e mensagens gravadas pela metade são contados, não lidos.
- Com `-i`, se os pacotes chegam mais rápido do que são lidos, o kernel descarta o excesso. O resumo
  avisa quantos foram (`capture.kernel_drops` no JSON; em stderr com `-list`), contando os que não são
  DNS. Nesse caso, consultas sem resposta podem ser falha da captura, e não do servidor. Para reduzir,
  aumente `net.core.rmem_max`, dê também `CAP_NET_ADMIN` ao programa ou leia do `tcpdump` com um filtro
  de porta.
- As mensagens seguintes de um AXFR ou IXFR por TCP contam como respostas, mas não como respostas sem consulta, enquanto não houver silêncio maior que `-timeout`. Uma resposta sem pergunta, como um FORMERR, é ligada à última consulta com o mesmo ID.
- Cada tabela guarda até 200 mil chaves; o que passar disso aparece somado.
- A lista de TLDs é a da IANA na data da versão.

Códigos de saída: `0` = havia mensagens DNS; `1` = nenhuma, ou arquivo com defeito; `2` = erro
de uso.
