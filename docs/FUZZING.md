# Fuzzing

Quatro alvos recebem entradas geradas ao acaso e não podem travar nem entrar em pânico. São os que
leem dados de terceiros:

| Alvo | Pacote | O que lê |
|---|---|---|
| `FuzzUnpack` | `internal/dnsmsg` | Mensagens DNS, e tudo o que interpreta seus registros |
| `FuzzRead` | `internal/capture` | Arquivos pcap, pcapng e dnstap |
| `FuzzParse` | `internal/zonefile` | Arquivos de zona; o que é aceito deve ser lido igual de novo |
| `FuzzUnpunycode` | `internal/diagnose` | Nomes em punycode |
| `FuzzSet` | `internal/rrcheck` | O conteúdo de registros de qualquer tipo |

```bash
make fuzz                  # 1 minuto por alvo, um de cada vez
make fuzz FUZZTIME=10m
```

## No GitHub

O workflow [fuzz.yml](../.github/workflows/fuzz.yml) roda toda noite, 20 minutos por alvo, e
também à mão, em Actions → fuzz → Run workflow. Ele só lê o repositório. O que uma noite descobre
fica no cache do GitHub, e a seguinte continua dali.

Quando um alvo falha, a entrada fica 90 dias como artefato da execução, com o nome do alvo. Para
repetir a falha, ponha o arquivo em `testdata/fuzz/<alvo>/`, no pacote do alvo, e rode
`go test` nesse pacote. Depois da correção, deixe o arquivo ali: ele passa a ser um caso de teste.

## De onde partem

- **Casos escritos à mão:** as tabelas `malformed` e `broken` dos testes de cada pacote, com o
  defeito de cada entrada no nome. Os testes comuns também as conferem.
- **Pacotes do `dns-mock`:** `internal/dnsmsg/testdata/fuzz/FuzzUnpack/mock-*`, com respostas
  do servidor comum, com e sem falhas, e do laboratório. Foram gravados por
  `go run ./scripts/fuzzcorpus`.

O corpus [CZ-NIC/dns-fuzzing](https://github.com/CZ-NIC/dns-fuzzing), indicado no relatório, não é
usado. O repositório não tem licença (conferido em 25/12/2026), então seus arquivos não podem
ser redistribuídos aqui.
