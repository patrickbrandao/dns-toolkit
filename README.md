# dns-toolkit

Conjunto de ferramentas para testar servidores DNS, escrito em Go, sem dependências
externas. Um único binário com subcomandos:

| Subcomando | Função |
|---|---|
| `dns-toolkit check` | Testa a conformidade de um servidor com as RFCs de DNS |
| `dns-toolkit mock` | Sobe um servidor DNS de laboratório (UDP/TCP/DoT/DoH) |

`dnscompliance` e `dnsmock` continuam disponíveis como atalhos para `check` e
`mock`, com as mesmas flags.

O `check` verifica UDP, TCP, DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), EDNS0, tipos de
registro, respostas negativas, DNSSEC, transferência de zona e aspectos de
segurança — sempre mostrando latência, recursos suportados e não suportados,
erros e a RFC relacionada a cada verificação.

![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Deps](https://img.shields.io/badge/depend%C3%AAncias-stdlib%20apenas-success)

## Instalação

Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y golang-go make
# opcional, útil para comparar resultados:
sudo apt install -y bind9-dnsutils ca-certificates
```

```bash
git clone <repo> dns-toolkit && cd dns-toolkit
make build          # gera bin/dns-toolkit e os atalhos dnscompliance e dnsmock
make test           # testes unitários + integração com servidor mock
make demo           # sobe o mock e roda um relatório completo
```

Em uma máquina Debian limpa, `sudo bash scripts/dev-setup.sh` instala o
toolchain via apt, formata, roda vet/build/testes e executa a demonstração
offline.

## Uso

```bash
dns-toolkit check [flags] <servidor> <nome> [nome...]
```

Exemplos:

```bash
# Resolvedor público
./bin/dns-toolkit check 1.1.1.1 example.com

# Vários nomes e apenas alguns tipos de registro
./bin/dns-toolkit check -types A,AAAA,MX,TXT -samples 10 8.8.8.8 example.com example.org

# DoH explícito (Google) e DoT na porta 853
./bin/dns-toolkit check -doh-url https://dns.google/dns-query dns.google example.com

# Servidor com certificado privado / laboratório
./bin/dns-toolkit check -insecure -tls-server-name dns.lab.test -doh-url https://dns.lab.test/dns-query 192.0.2.53 lab.test

# Saída JSON (para CI)
./bin/dns-toolkit check -json 1.1.1.1 example.com > report.json

# Servidor mock local, sem internet
make mock           # terminal 1
./bin/dns-toolkit check -insecure -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test   # terminal 2
```

### Flags do `check`

| Flag | Padrão | Descrição |
|---|---|---|
| `-port` | `53` | Porta UDP/TCP |
| `-tls-port` | `853` | Porta DoT |
| `-doh-url` | `https://<servidor>/dns-query` | Endpoint DoH |
| `-tls-server-name` | servidor | SNI/nome do certificado para DoT |
| `-doh-server-name` | host da URL | SNI para DoH |
| `-insecure` | `false` | Não valida certificados TLS (laboratório) |
| `-timeout` | `2s` | Timeout por consulta |
| `-types` | todos | Lista separada por vírgula (A,AAAA,MX,DS,...) |
| `-samples` | `5` | Amostras de latência por transporte |
| `-json` | `false` | Relatório JSON em stdout |
| `-no-color` / `-color` | auto | Desliga/força cores ANSI |
| `-strict` | `false` | Sai com código 1 também para avisos |
| `-version` | — | Versão |

Cada resultado do JSON traz um `id` estável (por exemplo `transport.udp`,
`edns.badvers` ou `types.aaaa`), que não muda quando o título muda. A lista está
em [docs/RFC-CHECKLIST.md](docs/RFC-CHECKLIST.md).

Códigos de saída: `0` = todos os testes obrigatórios passaram; `1` = alguma
verificação obrigatória falhou (ou aviso, com `-strict`); `2` = erro de uso.

## O que é testado

### Transportes
- **UDP** (RFC 1035 §4.2.1) e **TCP** (RFC 1035 §4.2.2, RFC 7766) — obrigatórios.
- Reuso de conexão TCP (RFC 7766 §6.2.1).
- **DoT** na 853 (RFC 7858): handshake, ALPN `dot`, certificado, consulta.
- **DoH** (RFC 8484): POST e GET com `application/dns-message`.
- Cabeçalho: QR, opcode, eco de pergunta, RCODE, flags AA/TC/RD/RA/AD/CD.

### Protocolo e EDNS0
- Truncamento com buffer de 512 bytes: TC=1 e recuperação via TCP (RFC 1035, RFC 2181).
- ANY minimalista / recusa (RFC 8482).
- Eco de caixa 0x20 (informativo).
- EDNS0: presença do OPT, tamanho anunciado, versão, negociação BADVERS (RFC 6891),
  opção desconhecida ignorada, NSID (RFC 5001), DNS Cookies (RFC 7873).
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

### Latência
Amostras por transporte com mínimo, média, p50, p95 e máximo.

## Instalação via apt (desenvolvimento)

```bash
sudo apt update
sudo apt install -y golang-go make git ca-certificates bind9-dnsutils openssl
```

## Estrutura

```
cmd/dns-toolkit/     binário principal
cmd/dnscompliance/   atalho para "dns-toolkit check"
cmd/dnsmock/         atalho para "dns-toolkit mock"
internal/cli/        subcomandos, flags e códigos de saída
internal/dnsmsg/     codec DNS (wire format) sem dependências
internal/client/     trocas DNS por UDP, TCP, DoT e DoH
internal/checker/    verificações e registro com IDs
internal/report/     modelo de resultados, estatísticas e JSON
internal/ui/         renderização ANSI
internal/mockdns/    zona de teste + servidor mock
docs/RFC-CHECKLIST.md  mapa verificação → RFC
```

## Limitações

- Não substitui ferramentas como `zonemaster`/`dnsviz`; é um smoke test de
  conformidade e interoperabilidade, não uma validação exaustiva de cada RFC.
- DoT/DoH são opcionais por natureza: indisponibilidade gera **WARN**, não falha
  obrigatória. AXFR aceito gera **FAIL** (opcional) por risco de segurança.
- Testes de truncamento dependem de respostas grandes; se o nome não produzir
  resposta > 512 bytes, o teste é marcado como informativo.

## Licença

MIT — veja [LICENSE](LICENSE).
