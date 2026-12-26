# dns-compliance

Testa a conformidade de um servidor DNS com as RFCs: UDP, TCP, DNS-over-TLS (DoT), DNS-over-HTTPS (DoH),
EDNS0, tipos de registro, respostas negativas, DNSSEC, transferência de zona e segurança. Mostra a latência,
os recursos que o servidor tem e os que não tem, os erros e a RFC de cada verificação.

## Uso

```bash
dns-compliance [flags] <servidor> <nome> [nome...]
```

Exemplos:

```bash
# Resolvedor público
./bin/dns-compliance 1.1.1.1 example.com

# Vários nomes e apenas alguns tipos de registro
./bin/dns-compliance -types A,AAAA,MX,TXT -samples 10 8.8.8.8 example.com example.org

# DoH explícito (Google) e DoT na porta 853
./bin/dns-compliance -doh-url https://dns.google/dns-query dns.google example.com

# Servidor com certificado privado / laboratório
./bin/dns-compliance -insecure -tls-server-name dns.lab.test -doh-url https://dns.lab.test/dns-query 192.0.2.53 lab.test

# Saída JSON (para CI)
./bin/dns-compliance -json 1.1.1.1 example.com > report.json

# Servidor mock local, sem internet
make mock           # terminal 1
./bin/dns-compliance -insecure -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test   # terminal 2
```

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-port` | `53` | Porta UDP/TCP |
| `-tls-port` | `853` | Porta DoT |
| `-doh-url` | `https://<servidor>/dns-query` | Endpoint DoH |
| `-tls-server-name` | servidor | SNI/nome do certificado para DoT |
| `-doh-server-name` | host da URL | SNI para DoH |
| `-insecure` | `false` | Não valida certificados TLS (laboratório) |
| `-timeout` | `2s` | Timeout por consulta; por UDP há uma segunda tentativa |
| `-types` | todos | Lista separada por vírgula (A,AAAA,MX,DS,...) |
| `-open-resolver-name` | primeiro nome | Nome que o servidor não hospeda, para testar se ele resolve para qualquer um |
| `-samples` | `5` | Amostras de latência por transporte |
| `-profile` | — | Verificações e severidades inspiradas em outra suíte: `zonemaster` ou `icann-rst` ([PERFIS.md](PERFIS.md)) |
| `-format` | `text` | `text`, `json` ou `jsonl` |
| `-json` / `-jsonl` | — | Atalhos de `-format json` e `-format jsonl` |
| `-no-color` / `-color` | auto | Desliga/força cores ANSI, em texto e em JSON |
| `-strict` | `false` | Sai com código 1 também para avisos |
| `-version` | — | Versão |

Cada resultado do JSON traz um `id` estável (por exemplo `transport.udp`,
`edns.badvers` ou `types.aaaa`), que não muda quando o título muda. A lista está
em [RFC-CHECKLIST.md](RFC-CHECKLIST.md).

O campo `verdict` resume a execução: `compliant`, `compliant-core` (só itens
opcionais falharam), `inconclusive` (o servidor não responde pelo nome testado,
por exemplo com REFUSED, ou só indica outros servidores) ou `non-compliant`. Um
resultado inconclusivo sai com código `0`, ou `1` com `-strict`.

O relatório termina com uma nota de 0 a 100 e até três achados principais (`score` e
`top_findings` no JSON). O `dns-zonecheck` e o `dns-query -check` dão também uma
[nota a cada registro](DNS-ZONECHECK.md#nota-dos-registros). A nota do relatório é a parte das verificações
que passaram: um aviso vale metade, um item obrigatório conta como cinco, e INFO e SKIP não contam. Com uma falha obrigatória, a
nota não passa de 49. Um resultado inconclusivo não tem nota.

O JSON segue o esquema [report.schema.json](report.schema.json), também usado por
`dns-delegation`, `dns-keys`, `dns-update`, `dns-validate` e `dns-zonecheck`. O campo
`schema_version` só muda quando um campo é removido ou muda de sentido; campos novos podem
aparecer sem aviso.

Códigos de saída: `0` = todos os testes obrigatórios passaram; `1` = alguma
verificação obrigatória falhou (ou aviso, com `-strict`); `2` = erro de uso.

## O que é testado

### Transportes
- **UDP** (RFC 1035 §4.2.1) e **TCP** (RFC 1035 §4.2.2, RFC 7766 §5) — obrigatórios.
- Reuso de conexão TCP (RFC 7766 §6.2.1).
- **DoT** na 853 (RFC 7858): handshake, ALPN `dot`, certificado, consulta.
- **DoH** (RFC 8484): POST e GET com `application/dns-message`.
- Cabeçalho: QR, opcode, eco de pergunta, RCODE, flags AA/TC/RD/RA/AD/CD.

### Protocolo e EDNS0
- Truncamento com buffer de 512 bytes: TC=1 e recuperação via TCP (RFC 1035, RFC 2181).
- ANY minimalista / recusa (RFC 8482).
- Eco de caixa 0x20 (informativo).
- EDNS0: presença do OPT, tamanho anunciado, versão, negociação BADVERS (RFC 6891),
  opção e flag desconhecidas ignoradas, consulta sem EDNS respondida sem OPT, NSID (RFC 5001),
  DNS Cookies (RFC 7873).
- Recursão (RD/RA) e comportamento com RD=0.

### Tipos de registro
Varredura configurável: A, AAAA, CNAME, MX, NS, SOA, TXT, SRV, CAA, NAPTR, TLSA,
DS, DNSKEY, SVCB, HTTPS. Para cada tipo: RCODE, número de respostas, NODATA,
formato da primeira resposta e latência.

### Respostas negativas e DNSSEC
- NXDOMAIN e NODATA, com SOA/NSEC na seção authority para cache negativo (RFC 2308).
- Cadeias CNAME.
- DNSKEY com DO=1, presença de RRSIG, bit AD (RFC 4034/4035). DNSSEC é informativo.

### Segurança
- AXFR deve ser recusado (RFC 5936) — falha opcional se a zona for exposta.
- Divulgação de `version.bind` (informativo).
- Resolvedor aberto e amplificação medida (RFC 5358): aviso se o servidor resolve nomes em um
  endereço público, porque quem executa pode ser um cliente legítimo; em rede privada, só
  informa. Para um autoritativo, use `-open-resolver-name` com um nome que ele não hospeda. O
  [`dns-amp-scan`](DNS-AMP-SCAN.md) testa redes inteiras, também por mDNS.

### Latência
Amostras por transporte com mínimo, média, p50, p95 e máximo.

## Limitações

- É um teste rápido de conformidade e interoperabilidade, não uma validação exaustiva de cada RFC. Não
  substitui ferramentas como `zonemaster` e `dnsviz`, nem com `-profile`; o `dns-delegation -external` pode
  chamá-las, se instaladas.
- Testa o que está publicado no servidor. Para conferir o arquivo de zona, use o
  [`dns-zonecheck`](DNS-ZONECHECK.md).
- DNS sobre QUIC (DoQ, RFC 9250) não é testado: a biblioteca padrão do Go (1.27) não oferece QUIC, só o
  aperto de mãos TLS dele.
- DoT e DoH são opcionais: a falta deles é **WARN**, não falha obrigatória. AXFR aceito é **FAIL** (opcional),
  por risco de segurança.
- O teste de truncamento depende de uma resposta com mais de 512 bytes; sem ela, é só informativo.
