# dns-resolver-burn

Gerador de estresse DNS de alto desempenho, com baixíssimo consumo de CPU e memória,
projetado para levar servidores recursivos ao limite e validar defesas contra ataques DoS,
esgotamento de CPU/RAM, inundação de cache negativo e esgotamento de banda.

Reimplementa em Go (sem dependências externas) todos os recursos do antigo
[`dns-stress`](https://github.com/patrickbrandao/dns-stress) do mesmo autor, eliminando seus
limites de soquete por pacote e acrescentando perfis de ataque realistas, ondas de tráfego,
soquetes UDP persistentes com zero alocações por pacote, modo *fire-and-forget* com sonda
canário independente e particionamento para múltiplos contêineres.

**Teste só servidores seus, ou com permissão de quem os opera.** Fora de redes privadas,
`-yes` é obrigatório.

## Uso

```bash
# Carga básica medida (1000 qps por 10 s)
dns-resolver-burn 192.168.0.53 example.com

# Ataque Water Torture (subdomínios aleatórios) sem teto de taxa, com sonda canário
dns-resolver-burn -qps 0 -no-recv -canary 500ms -interval 1s \
  -profile water-torture -duration 30s 10.0.0.53 example.com

# Lista de domínios + prefixos + www (equivalente ao dns-stress) com 4 workers e 8 soquetes cada
dns-resolver-burn -qps 50000 -workers 4 -sockets 8 \
  -file dominios.txt -prefix-file prefixos.txt -www 10.0.0.53

# Múltiplos contêineres dividindo a mesma lista de domínios (-shard)
docker run --rm -v ./dominios.txt:/d.txt:ro tmsoftbrasil/dns-resolver-burn \
  -qps 0 -no-recv -canary 1s -profile mixed-chaos -shard 1/4 -file /d.txt -duration 1m 10.0.0.53

# Onda em rajadas com telemetria JSON Lines e parada automática se perda > 5%
dns-resolver-burn -jsonl -interval 1s -wave burst -qps 20000 \
  -stop-on-loss 5 -duration 2m 10.0.0.53 example.com

# Todos os 16 tipos modernos (-all-types) ou os 16 tipos legados do dns-stress (-types LEGACY)
dns-resolver-burn -all-types -count 10000 -qps 2000 192.168.0.53 example.com
dns-resolver-burn -types LEGACY -file dominios.txt -duration 15s 192.168.0.53
```

O servidor pode ser `host[:porta]` (UDP), `tcp://host`, `dot://host` ou
`https://host/dns-query`. O arquivo de `-file` aceita um nome por linha, comentários `#` e
tipos opcionais por linha (como no `dns-bench`), ou `-` para ler de stdin.

## Perfis de estresse (`-profile`)

Cada perfil configura uma carga voltada a um ponto fraco específico do resolvedor. Flags
explícitas na linha de comando sempre sobrepõem o perfil, também em `mixed-chaos`: `-types`
vale para todas as partes, `-random-sub 0` tira os rótulos aleatórios e `-noedns` tira o EDNS
e o `DO`.

| Perfil | O que faz | O que testa no resolvedor |
|---|---|---|
| `classic` | Cicla domínios × prefixos × `www` × tipos (padrão) | Carga clássica do `dns-stress` com medição real |
| `water-torture` | Gera subdomínio aleatório de 12 caracteres a cada consulta (PRSD) | Bypass de cache, filas upstream, cache negativo / RFC 8198, limite por domínio |
| `cache-hit` | Pacotes mínimos (sem EDNS) sobre o conjunto quente | PPS bruto, `SO_RCVBUF`, `SO_REUSEPORT`, RRL, XDP/iptables |
| `cache-miss` | Subdomínios aleatórios em 3 níveis + 8 QTYPEs | QNAME minimization (RFC 9156), profundidade de árvore e pressão de RAM |
| `nxdomain-storm` | Subdomínios hexadecimais de 16 caracteres em 2 níveis | Estouro de cache negativo, política de NXDOMAIN e SERVFAIL |
| `amp-heavy` | EDNS 4096 + `DO=1` + `ANY,TXT,DNSKEY,RRSIG,MX,NS,SOA` | Banda de saída, fragmentação, taxa de `TC=1` e *RRL slip* |
| `dnssec-cpu` | `DO=1`, `CD=0`, rótulos aleatórios + `DNSKEY,DS,A,AAAA,TXT` | CPU de validação criptográfica e provas NSEC/NSEC3 |
| `mixed-chaos` | 40% Zipf quente, 40% water-torture, 10% amp-heavy, 10% caixa 0x20 | Ataque volumétrico realista misturado a tráfego legítimo |

## Ondas de tráfego (`-wave`)

Requer `-qps > 0`. Ajuda a avaliar como defesas dinâmicas (RRL, `ratelimit` do Unbound,
`DynamicBlockRules` do dnsdist, coleta de lixo e despejo de cache) reagem a variações:

| Onda | Comportamento |
|---|---|
| `flat` | Taxa constante (padrão) |
| `ramp` | Sobe linearmente de `-start-qps` (padrão 10% de `-qps`) até `-qps` ao longo de `-duration` |
| `burst` | Alterna metade de `-wave-period` em 100% e metade em 10% |
| `sine` | Oscila suavemente em senoide entre 20% e 100% a cada `-wave-period` |
| `sawtooth` | Sobe de 10% a 100% durante `-wave-period` e reinicia |

## Arquitetura de baixo consumo (muitos contêineres)

- **Zero alocações no caminho crítico:** os nomes base e prefixos são pré-codificados em
  formato de fio na inicialização; cada worker escreve diretamente no seu buffer reutilizável
  com gerador pseudoaleatório local (`xorshift64*`), sem bloqueios.
- **Soquetes UDP persistentes (`-workers` × `-sockets`):** em vez de abrir um soquete por
  pacote, cada worker mantém soquetes conectados persistentes. Usar vários `-sockets` espalha
  portas de origem entre todas as filas RSS / `SO_REUSEPORT` do servidor recursivo.
- **Modo medido sem locks:** tabela direta atômica O(1) por soquete e histogramas por worker
  eliminam contenção de mutexes e mantêm o consumo de memória na casa de poucos megabytes.
- **Modo *fire-and-forget* (`-no-recv`) + sonda canário (`-canary`):** não lê respostas no
  laço principal para atingir PPS máximo com CPU mínimo, enquanto uma única goroutine
  independente faz sondas reais a cada `-canary` para mostrar exatamente quando o resolvedor
  começa a degradar ou dar timeout.
- **Entropia por contêiner e sharding (`-shard k/n`):** cada instância gera semente aleatória
  criptográfica (ou fixa com `-seed`) para evitar colisões entre contêineres, e `-shard 1/4`
  divide automaticamente uma lista grande de domínios entre 4 contêineres sem repetição.

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-qps` | `1000` | Consultas por segundo (`0` = sem limite / velocidade máxima) |
| `-duration` | `10s` | Tempo de envio (`0` permitido com `-count` ou `-forever`) |
| `-count` | `0` | Número exato de consultas DNS a enviar |
| `-forever` | `false` | Envia até Ctrl-C / SIGTERM (equivale ao `-k` do `dns-stress`) |
| `-workers` | CPUs | Workers concorrentes (1..1024) |
| `-sockets` | `1` | Soquetes UDP persistentes por worker (1..64). Como `-socket-buf` e `-in-flight`, só vale em UDP sem TSIG ou com `-no-recv`; nos outros casos cada worker faz uma consulta por vez, e o relatório avisa que a flag não teve efeito |
| `-socket-buf` | `0` | Tamanho de `SO_SNDBUF`/`SO_RCVBUF` em bytes |
| `-in-flight` | `4096` | Consultas UDP pendentes no modo medido, divididas entre os soquetes (1.024 a 65.536 posições em cada um; cresce sozinho conforme `-qps` e `-timeout`). Se a tabela encher, o relatório avisa que a perda está superestimada |
| `-no-recv` | `false` | Modo *fire-and-forget* UDP (não lê respostas) |
| `-file` | — | Arquivo de domínios (um por linha; `-` é stdin) |
| `-prefix-file` | — | Arquivo de prefixos (expande `prefixo.domínio`) |
| `-prefix` | — | Prefixo avulso, repetível (`-prefix www -prefix mail`) |
| `-www` | `false` | Também consulta `www.<domínio>` |
| `-types` | `A` | Tipos separados por vírgula, `ALL` (16 modernos) ou `LEGACY` (16 do `dns-stress`) |
| `-all-types` | `false` | Atalho para `-types ALL` |
| `-shard` | — | Particiona a lista entre contêineres (`índice/total`, ex.: `1/4`) |
| `-profile` | `classic` | Perfil pronto de estresse |
| `-random-sub` | `0` | Comprimento do rótulo aleatório anteposto a cada consulta (0..63) |
| `-random-depth` | `1` | Níveis de subdomínios aleatórios (1..10) |
| `-random-mode` | `alnum` | Alfabeto aleatório: `alnum`, `alpha`, `hex`, `numeric` |
| `-zipf` | `0` | Expoente Zipf sobre a lista de domínios (ex.: `1.1`) |
| `-case-rand` | `false` | Mistura aleatória de maiúsculas/minúsculas (codificação 0x20) |
| `-edns-size` | `1232` | Tamanho UDP anunciado em EDNS0 |
| `-noedns` | `false` | Omite EDNS0 (menores pacotes), também na sonda de `-canary` |
| `-dnssec`, `-cd`, `-norecurse` | `false` | Flags `DO=1`, `CD=1`, `RD=0` |
| `-cookie` | `false` | Cookie EDNS0 aleatório de 8 bytes por consulta |
| `-payload-pad` | `0` | Padding EDNS0 (RFC 7830) em bytes |
| `-seed` | `0` | Semente do gerador (`0` = aleatória por instância) |
| `-wave`, `-start-qps`, `-wave-period` | `flat`, `0`, `5s` | Forma de onda da taxa |
| `-interval` | `0` | Telemetria periódica (`stderr` em texto, `line=interval` em `-jsonl`) |
| `-canary`, `-canary-name` | `0`, 1º nome | Sonda canário independente para medir saúde real sob carga extrema |
| `-max-loss` | `100` | Sai com 1 se a perda (%), sem arredondar, passar deste valor |
| `-stop-on-loss`, `-stop-on-servfail`, `-stop-on-latency` | `0` | Disjuntores de parada automática, avaliados a cada 250 ms ou menos. A perda e o SERVFAIL são medidos no teste inteiro e nos últimos 10 s: basta um passar do limite. `-stop-on-latency` olha o p99 das respostas que chegaram e também para quando 20 ou mais consultas enviadas depois da última resposta se perdem e o silêncio passa do limite, o que só se percebe cerca de um `-timeout` depois; perda parcial é com `-stop-on-loss`. Com `-no-recv`, só `-stop-on-latency`, e ele exige `-canary`. Com `-canary`, `-stop-on-latency` também para após duas sondas seguidas sem resposta. Por UDP, ele não pode passar de `-timeout` |
| `-timeout`, `-insecure`, `-tls-server-name`, `-ca`, `-pin`, `-source`, `-4`, `-6` | — | Opções de conexão comuns |
| `-tsig`, `-tsig-file` | — | Assinatura TSIG |
| `-yes` | `false` | Confirma estresse fora de redes privadas |
| `-format`, `-json`, `-jsonl`, `-color`, `-no-color` | texto | [Formatos de saída](SAIDA.md) |
| `-version` | — | Versão |

Códigos de saída: `0` = execução concluída dentro dos critérios; `1` = sem respostas válidas
(modo medido), perda acima de `-max-loss`, disjuntor acionado ou execução interrompida;
`2` = erro de uso ou falta de `-yes`.

## Relação com o `dns-stress` original

| `dns-stress` (C, 2014) | `dns-resolver-burn` (Go) |
|---|---|
| `-s host -P porta` | `<host[:porta]>` (também `tcp://`, `dot://`, `https://`) |
| `-n host` / `-f arq` | nomes posicionais e/ou `-file arq` (`-` = stdin) |
| `-p prefixos` | `-prefix-file arq` e/ou `-prefix p` (sempre `prefixo.domínio`) |
| `-w` | `-www` (funciona com todos os tipos e combinável com prefixos) |
| `-t TIPO` / `-x` | `-types TIPO,...`, `-all-types` (`ALL`) e `-types LEGACY` |
| `-c N` / `-k` | `-count N` (contagem exata de consultas) / `-forever` / `-duration D` |
| `-r N` | `-qps N` (`0` = sem limite) |
| `-4` / `-6` | `-4` / `-6` (detecção corrigida) e `-source` |
| Sem leitura de resposta | Modo medido por padrão; `-no-recv` + `-canary` para PPS extremo |
| `fork()` incondicional (`-d`) | Primeiro plano com resumo ao Ctrl-C; use `&` ou contêineres |

## Teste sem internet

```bash
dns-mock -port 5533                                            # terminal 1
dns-resolver-burn -qps 2000 -duration 3s -interval 1s \
  -profile water-torture 127.0.0.1:5533 example.test           # terminal 2
```
