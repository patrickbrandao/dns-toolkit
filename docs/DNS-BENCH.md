# dns-bench

Envia consultas a uma taxa fixa e mede como o servidor respondeu: taxa real, perda, RCODEs
e latência (p50, p95, p99).

**Teste só servidores seus, ou com permissão de quem os opera.** Carga sem autorização pode
ser tratada como ataque.

## Uso

```bash
dns-bench 192.168.0.53 example.com                       # 100 consultas/s por 10 s
dns-bench -qps 2000 -duration 1m -max-loss 0.1 192.168.0.53 example.com
dns-bench -norecurse -file nomes.txt tcp://10.0.0.53
dns-bench -ramp 20 -qps 20000 192.168.0.53 example.com   # até quanto ele aguenta?
dns-bench -qps 50 -update-zone lab.example -tsig-file chave.conf 192.168.0.53
docker run --rm tmsoftbrasil/dns-bench 192.168.0.53 example.com
```

O servidor é `host[:porta]` (UDP), `tcp://host`, `dot://host` ou `https://host/dns-query`.
O arquivo de nomes tem o mesmo formato do [`dns-compare`](DNS-COMPARE.md); os nomes são usados
em rodízio.

## Rampa

`-ramp N` sobe até `-qps` em N degraus iguais, que dividem `-duration` (1 minuto por padrão),
e para no primeiro que o servidor não sustenta: perda acima de `-max-loss` (1% por padrão na
rampa) ou consultas demais à espera. O resultado é a maior taxa sustentada. Se quem não
conseguiu foi este computador, o programa diz isso, e o limite do servidor continua
desconhecido.

Cada degrau mostra os RCODEs. Um erro, como SERVFAIL ou REFUSED, é uma resposta e não para a rampa.
Se, na taxa sustentada, as respostas que não são NOERROR nem NXDOMAIN passam de `-max-loss`, o
programa avisa: essa taxa não é de respostas úteis. O código de saída não muda.

## Atualizações dinâmicas

`-update-zone` envia atualizações (RFC 2136) no lugar das consultas. Elas gravam registros
TXT em 32 nomes próprios, abaixo de `_dns-bench-<aleatório>`, e os apagam no fim; se a remoção
falhar, o programa informa o que ficou. Cada atualização muda o serial da zona, então prefira
uma zona de teste.

## Comparar com o dnsperf

`-external dnsperf` repete o teste com o `dnsperf`, se ele já estiver instalado, e anexa o
resultado, identificado como de terceiros. Ele nunca roda sem essa opção, não vem nas nossas
imagens Docker e não muda o código de saída. Se faltar ou falhar, aparece como `SKIP`.

```bash
dns-bench -qps 1000 -external dnsperf 192.168.0.53 example.com
```

A carga dele é a mesma: servidor já conferido, nomes, taxa, duração, consultas em aberto, EDNS e DO,
com os mesmos limites e a mesma exigência de `-yes`. Ela vem **depois** da nossa, então o servidor
recebe o dobro de consultas no total. O `dnsperf` sempre pede recursão (RD=1), mesmo com `-norecurse`.
A opção só vale para consultas por UDP e TCP: ele não confere certificados, e a chave TSIG iria nos
argumentos, à vista de outros usuários. Também não combina com `-ramp`.

## Limites de segurança

- Padrão de 100 consultas/s por 10 s. O máximo é 50.000 consultas/s por 1 hora.
- Se o servidor não estiver em uma rede privada (loopback, RFC 1918, ULA ou link-local),
  nada é enviado sem `-yes`. Um nome com qualquer endereço fora dessas redes também exige
  a confirmação.
- O nome do servidor é resolvido uma vez, e a carga vai só para esse endereço. Com DoH, o
  nome é resolvido de novo a cada conexão, e redirecionamentos não são seguidos.
- Ctrl-C para o envio e mostra o que já foi medido.

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-qps` | `100` | Consultas por segundo |
| `-duration` | `10s` | Tempo de envio |
| `-in-flight` | `500` | Consultas aguardando resposta ao mesmo tempo |
| `-timeout` | `2s` | Espera por resposta; não há segunda tentativa |
| `-types` | `A` | Tipos para os nomes sem tipo próprio |
| `-file` | — | Arquivo de nomes |
| `-norecurse` | `false` | RD=0, para servidores autoritativos |
| `-dnssec`, `-noedns` | `false` | Pede registros DNSSEC (DO=1); não usa EDNS |
| `-ramp` | — | Número de degraus da rampa |
| `-update-zone` | — | Envia atualizações desta zona |
| `-tsig`, `-tsig-file` | — | Assina com TSIG |
| `-max-loss` | `100` | Sai com 1 se a perda, em %, passar deste valor |
| `-external` | — | Repete o teste com o `dnsperf`, se instalado |
| `-yes` | `false` | Confirma que você pode testar um servidor fora de redes privadas |
| `-insecure` | `false` | Não valida certificados de DoT e DoH |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Códigos de saída: `0` = teste feito; `1` = nenhuma resposta válida, ou perda acima de
`-max-loss`, ou rampa sem nenhum degrau sustentado, ou atualizações recusadas; `2` = erro de uso ou falta de `-yes`.

## Como ler o resultado

- A taxa não se adapta ao servidor. Se ele fica lento, as consultas continuam saindo no
  horário, até `-in-flight`; as que não couberem aparecem como não enviadas.
- **Perda** soma timeouts, erros de rede e respostas inválidas. SERVFAIL e REFUSED são
  respostas: aparecem nos RCODEs, não na perda.
- TCP, DoT e DoH reutilizam conexões. A latência inclui abrir a conexão quando nenhuma está
  livre.
- Os percentis têm precisão de cerca de 2%.
- O resultado também depende deste computador e da rede. Se aparecer o aviso de que a taxa
  não foi mantida, o limite medido não é o do servidor.
- Poucos nomes medem o cache de um servidor recursivo. Para medir a resolução, use `-file`
  com muitos nomes diferentes.
