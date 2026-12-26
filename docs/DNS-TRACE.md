# dns-trace

Segue as delegações da raiz até a resposta, sem usar resolvedor, e mostra o que **cada**
servidor do caminho disse. Faz o papel de `dnstracer` e de `dig +trace`.

```bash
dns-trace www.example.com
dns-trace -first example.com MX        # um servidor por zona, como o dig +trace
dns-trace -dnssec example.com DNSKEY
```

Por servidor aparece o resultado: indicação para outra zona, resposta, NXDOMAIN, sem dados,
*lame* (não é autoritativo), RCODE de erro ou sem resposta, com a latência. Servidores que
discordam ficam visíveis lado a lado.

Um servidor que recusa EDNS (FORMERR ou NOTIMP sem OPT) é consultado de novo sem ele, e aparece com
`without EDNS` (`no_edns` no JSON). Com `-dnssec` isso não ocorre, porque o DO precisa de EDNS.

| Flag | Padrão | Descrição |
|---|---|---|
| `-first` | `false` | Para no primeiro servidor que responder em cada zona |
| `-dnssec` | `false` | Pede também os registros DNSSEC |
| `-4` | `false` | Não consulta por IPv6. Sem rota IPv6, isso já acontece |
| `-root`, `-port` | internet, `53` | Raiz e porta de um laboratório |
| `-timeout` | `3s` | Limite por consulta |
| `-max-time` | `10m` | Limite para a execução inteira |
| `-strict` | `false` | Sai com 1 se algum servidor teve problema |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Para não ficar preso em uma zona hostil, o programa não segue listas com mais de 64 servidores,
usa no máximo 32 endereços por servidor e desiste de achar o endereço de um servidor depois de
100 buscas encadeadas ou cerca de 1 minuto. Somados, esses limites ainda dariam horas, porque é a zona
quem escolhe quantos servidores existem: por isso `-max-time` vale para a execução inteira. Depois do
prazo nada mais é perguntado, e termina só a consulta em andamento. Os servidores que faltaram saem
como não consultados (`not-asked` no JSON, com `timed_out`), nunca como falha nem como problema
para `-strict`, e sem resposta até ali o resultado é "não se sabe", com saída 1.

Códigos de saída: `0` = chegou a uma resposta autoritativa, mesmo negativa; `1` = não
chegou, ou não houve tempo; `2` = erro de uso. Para julgar a delegação em si, use o
[`dns-delegation`](DNS-DELEGATION.md).
