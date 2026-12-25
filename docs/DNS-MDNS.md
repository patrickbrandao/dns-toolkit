# dns-mdns

Consulta a rede local por DNS multicast (RFC 6762) e descobre os serviços anunciados
(RFC 6763). Faz o papel de `mquery` e testa respondedores como `mdnsd`, Avahi e Bonjour.

```bash
dns-mdns                              # todos os serviços da rede
dns-mdns -service _ipp._tcp           # um tipo
dns-mdns impressora                   # impressora.local, A e AAAA
dns-mdns 192.168.0.20                 # nome de um endereço
dns-mdns -strict -i en0 -wait 3s      # falha se houver conflito ou serviço incompleto
```

Aponta nomes disputados por dois aparelhos com dados diferentes, serviços anunciados sem SRV
ou sem endereço e respostas malformadas.

| Flag | Padrão | Descrição |
|---|---|---|
| `-service` | — | Tipo de serviço; pode repetir |
| `-i` | todas | Interface |
| `-wait` | `2s` | Espera por respostas de cada pergunta |
| `-4`, `-6` | — | Só IPv4 ou só IPv6 |
| `-to` | — | Pergunta só a este endereço, sem multicast |
| `-strict` | `false` | Sai com 1 também em conflitos e defeitos |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

- No Docker, o multicast só chega à rede local com `--network host`, em Linux.
- No macOS, o terminal precisa de permissão em *Ajustes do Sistema, Privacidade e Segurança,
  Rede Local*.
- As perguntas saem de outra porta que não a 5353, e os aparelhos respondem direto a ela.
  Assim o programa convive com o respondedor do sistema, mas não vê anúncios espontâneos.
- Respostas que não saem da porta perguntada (5353) são ignoradas, como manda a RFC 6762 §6.
- Um nome com endereços diferentes em dois aparelhos aparece como conflito, mas também pode ser um
  aparelho só, ligado à mesma rede por cabo e por Wi-Fi. As respostas não permitem distinguir.
- São no máximo 1000 perguntas por execução. Se sobrarem nomes, o programa avisa, informa a
  quantidade em `questions_skipped` no JSON e, com `-strict`, sai com 1.
- Alguns aparelhos não listam seus tipos; nesse caso use `-service`.

Para saber se o mDNS de uma rede está exposto a outras, use
[`dns-amp-scan -mdns`](DNS-AMP-SCAN.md).

Códigos de saída: `0` = algo respondeu; `1` = nada respondeu; `2` = erro de uso.
