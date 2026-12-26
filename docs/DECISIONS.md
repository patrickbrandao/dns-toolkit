# Decisões

Escolhas que uma revisão futura poderia questionar, com o motivo. Uma decisão nunca é apagada nem
reescrita: para mudá-la, crie outra e marque a anterior como substituída. As tarefas citadas são
notas locais do responsável, fora do repositório; o texto aqui basta para entender a decisão.

## DEC-001 — 2026-12-25 — Prazo total só no `dns-validate`, com `-max-time` de 10 minutos

- **Situação:** vigente
- **Tarefa:** 026-ZONA-HOSTIL-PRENDE-DNS-VALIDATE-SEM-PRAZO-TOTAL
- **Contexto:** a zona escolhe quantas consultas uma validação exige; com servidores mudos, a soma
  das esperas chegava a horas, sem nenhum limite para a execução inteira.
- **Opções consideradas:** baixar os limites por nome ou por lista (não limita a soma e muda
  resultados legítimos); encerrar a descida no primeiro NXDOMAIN (RFC 8020: reduz o custo, mas um
  servidor lento continua sem limite); um prazo para a execução inteira.
- **Decisão:** prazo para a execução inteira, com a flag `-max-time` e padrão `10m`. Nenhum programa
  tinha uma flag de mesmo sentido: `-timeout` vale por consulta, `-duration` é por quanto tempo
  enviar, `-wait` é por quanto tempo repetir e `-external-timeout` vale para a ferramenta chamada. O
  que faltava sai `indeterminate` ou SKIP, nunca `bogus`, porque o limite é deste programa. Os
  limites por nome e por lista continuam.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** validações legítimas passarem de 10 minutos, ou se for calculado que `dns-keys`,
  `dns-trace`, `dns-propagation` ou `dns-zonecheck -live`, que usam a mesma busca desde a raiz,
  também podem ficar presos por muito tempo.

## DEC-002 — 2026-12-25 — `-stop-on-latency` também para por silêncio, e só por silêncio

- **Situação:** vigente
- **Tarefa:** 027-STOP-ON-LATENCY-SEM-CANARIO-NAO-VE-SERVIDOR-MUDO
- **Contexto:** uma consulta perdida não tem latência; sem `-canary`, a trava do `dns-resolver-burn`
  não via um servidor que parou de responder.
- **Opções consideradas:** contar cada perda como latência infinita no p99 (uma perda de 1% pararia
  o teste, e para isso existe `-stop-on-loss`); parar com 20 perdas depois da última resposta, sem
  olhar quando foram enviadas (uma perda parcial no fim de uma rajada pararia o teste, porque ela só
  é percebida um `-timeout` depois); contar só o que foi enviado depois da última resposta.
- **Decisão:** parar quando 20 ou mais consultas enviadas depois da última resposta válida se perdem
  e o silêncio passa do limite. A parada demora cerca de um `-timeout` a mais, e perda parcial não a
  aciona.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** a demora de um `-timeout` for grande demais num uso real.

## DEC-003 — 2026-12-25 — Repetir sem EDNS só quando o servidor o recusa

- **Situação:** vigente
- **Tarefa:** 028-SERVIDOR-SEM-EDNS-DA-RESULTADO-FALSO-FORA-DO-COMPLIANCE
- **Contexto:** `dns-monitor`, `dns-compare`, `dns-trace`, `dns-propagation` e `dns-amp-scan` tomavam
  a recusa do EDNS, que é opcional, pela resposta do servidor.
- **Opções consideradas:** repetir também no silêncio (dobraria a espera por servidores fora do ar,
  esconderia perda de pacotes e o silêncio não prova o motivo); repetir em BADVERS (quem responde
  assim conhece EDNS e tem um defeito, que deve aparecer); uma opção para tirar o EDNS (o resultado
  padrão continuaria falso); repetir em FORMERR ou NOTIMP sem OPT, como manda a RFC 6891 §7.
- **Decisão:** a última, com `client.AskOrdinary`. O resultado diz que foi sem EDNS (`no_edns`).
  Consultas que dependem do EDNS (DO=1, opções, `-replay`) vão uma vez só. No `dns-compliance`, que
  confirma o motivo do silêncio uma única vez por execução, nada muda.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** servidores reais que descartam EDNS precisarem ser vigiados; o caminho seria uma opção
  explícita, não uma repetição automática.

## DEC-004 — 2026-12-25 — Referências do `dns-compare` na versão 2, com leitura da versão 1

- **Situação:** vigente
- **Tarefa:** 030-DNS-COMPARE-DIZ-IGUAL-COM-DELEGACAO-DIFERENTE
- **Contexto:** o `dns-compare` passou a comparar os NS e DS de uma delegação, como o `-replay` já
  fazia. Os arquivos de `-save` anteriores não têm esses registros.
- **Opções consideradas:** manter a versão 1 (todos os NS de delegações sairiam como diferença, sem
  nada ter mudado); recusar os arquivos antigos (quem gravou antes de uma mudança perderia a
  referência); subir para 2 e ler as duas.
- **Decisão:** `-save` grava a versão 2. Um arquivo de versão 1 continua aceito, é comparado como
  antes, sem as delegações, e gera um aviso em stderr, sem mudar o código de saída. A mudança fica só
  no `dns-compare`: `answer.FromMessage` e `Ask` não mudam, porque no `dns-propagation` e no
  `dns-monitor` um encaminhamento não é a resposta.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** outra mudança no formato exigir uma versão 3; nesse caso, decidir até quando a 1 é
  lida.

## DEC-005 — 2026-12-25 — Erro só por TCP deixa o `dns-compliance` inconclusivo, sem reprovar

- **Situação:** vigente
- **Tarefa:** 029-DNS-COMPLIANCE-APROVA-O-TCP-SEM-CONFERIR-A-RESPOSTA
- **Contexto:** `transport.tcp`, obrigatório, passava com qualquer resposta, até SERVFAIL ou REFUSED
  quando o UDP respondia NOERROR.
- **Opções consideradas:** FAIL e saída 1 (um SERVFAIL passageiro reprovaria o servidor, e o RCODE de
  erro não reprova o transporte no UDP); WARN com veredito inconclusivo e saída 0.
- **Decisão:** WARN e inconclusivo, só quando o UDP dá NOERROR ou NXDOMAIN e o TCP dá outro RCODE. Uma
  resposta malformada, ou de outra pergunta, é FAIL, como `transport.header` no UDP. `-strict` e o
  perfil `icann-rst` reprovam os dois casos. DoT e DoH, opcionais, também ficam em WARN, sem mudar o
  veredito. O servidor que recusa o nome nos dois transportes continua como antes.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** quem usa o programa em CI precisar que o caso reprove sem `-strict`.

## DEC-006 — 2026-12-25 — KSK que não assina as chaves é aviso no arquivo e conclusão só com `-live`

- **Situação:** vigente
- **Tarefa:** 034-ZONECHECK-APROVA-DNSKEY-SEM-ASSINATURA-DA-CHAVE-DO-DS
- **Contexto:** o `dns-zonecheck` aceitava o conjunto DNSKEY assinado só por uma ZSK, e um DS que leva a
  uma chave publicada que não assina. Quem valida recusa essa zona inteira.
- **Opções consideradas:** FAIL no arquivo, como o `dnssec-verify` (reprovaria uma zona válida, com uma
  chave 256 no DS e uma 257 só de reserva, e o flag SEP é só uma dica: RFC 4034 §2.1.1); acusar dentro
  de `dnssec.signatures` (mudaria o sentido de um ID público); corrigir só o `-live` (quem confere o
  arquivo antes de publicar continuaria sem saber).
- **Decisão:** ID novo, `dnssec.entry`: WARN quando há chave SEP em uso e nenhuma assina as chaves, INFO
  sem nenhuma chave SEP. Com `-live`, `live.parent` é WARN e `live.children` é FAIL quando nenhum DS leva
  a uma chave que assina (RFC 4035 §2.4). O código de saída padrão não muda; `-strict` reprova. Confere-se
  se a assinatura existe, sem criptografia nova: no arquivo, `dnssec.signatures` já verifica todas.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** o falso aviso da chave 257 de reserva aparecer em zonas reais.

## DEC-007 — 2026-12-25 — `-max-time` também em `dns-trace`, `dns-keys`, `dns-propagation` e `dns-zonecheck -live`

- **Situação:** vigente; complementa a DEC-001, que continua valendo para o `dns-validate`
- **Tarefa:** 033-ZONA-HOSTIL-PRENDE-TRACE-KEYS-E-PROPAGATION-POR-HORAS
- **Contexto:** a DEC-001 mandava rever o caso destes programas se fosse calculado que também ficam
  presos. Foi: com servidores mudos, de 2 a 8 horas nos três primeiros. No `dns-propagation`, nem o Ctrl-C
  encerrava a busca.
- **Opções consideradas:** um padrão diferente por programa (mais difícil de lembrar, sem ganho claro);
  no `dns-propagation`, um prazo único para a execução (uma verificação presa gastaria todo o `-wait`); no
  `dns-zonecheck`, tornar inconclusivo o `-live` cortado (a saída passaria de 0 para 1, embora a zona do
  arquivo tenha sido conferida); incluir o `dns-delegation` (o documento já aceita a demora, e com o prazo
  vencido a busca em vários pais diria que a zona não é delegada).
- **Decisão:** a mesma flag e o mesmo padrão, `10m`, nos quatro. No `dns-propagation` o prazo é por
  verificação; no `dns-zonecheck` conta desde a primeira pergunta do `-live`. O que faltou sai SKIP,
  `not-asked` ou inconclusivo, nunca falha, aviso, `bogus` ou "não delegada". Sem nenhuma resposta, a saída
  é 1; o `-live` cortado não muda a saída, nem com `-strict`. No `dns-propagation`, o primeiro SIGINT ou
  SIGTERM encerra na hora. O `dns-delegation` fica sem o prazo, e o texto dele passa a dizer que pode levar
  horas.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** um `-live` legítimo com muitas filhas passar de 10 minutos, ou alguém depender do
  `dns-delegation` em automação com zonas de terceiros.

## DEC-008 — 2026-12-25 — `dns-validate -dane` sem certificado comparado é inconclusivo, com saída 1

- **Situação:** vigente
- **Tarefa:** 035-DNS-VALIDATE-DANE-DIZ-OK-SEM-COMPARAR-O-CERTIFICADO
- **Contexto:** com a porta bloqueada ou o servidor fora do ar, o certificado não era comparado, e o
  programa dizia "OK", com saída 0, porque os registros TLSA tinham sido lidos. O documento já prometia
  `0` só quando há conclusão.
- **Opções consideradas:** mudar só o veredito e manter a saída 0 (contraria o próprio documento, e o
  script de quem usa `-dane` continuaria enganado); sair com 1 sempre que um serviço ficar sem comparação
  (o documento promete `0` quando houve conclusão em outra pergunta); WARN no lugar de SKIP (contraria a
  DEC-001).
- **Decisão:** **a saída padrão muda de 0 para 1** quando nada do que foi pedido teve conclusão. Com
  vários `-dane`, ou com perguntas junto, um serviço sem comparação já deixa o veredito inconclusivo, com
  o nome dele, mas a saída só é 1 com `-strict`. Basta um endereço comparado para haver conclusão. Falta de
  STARTTLS com TLSA seguro é FAIL em `dane.certificate` (RFC 7672 §2.2), sem mudar a saída padrão. A linha
  SKIP continua SKIP, e um TLSA `indeterminate` também é SKIP em `dane.tlsa`, não FAIL: o que não se pôde
  provar não é defeito do serviço.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** quem usa vários `-dane` sem `-strict` esperar saída 1 com um só inalcançável.

## DEC-009 — 2026-12-25 — `ns.tcp` do `dns-delegation` é aviso quando o TCP só devolve erro

- **Situação:** vigente
- **Tarefa:** 036-DNS-DELEGATION-APROVA-TCP-QUE-SO-DEVOLVE-ERRO
- **Contexto:** `ns.tcp`, obrigatório, passava com qualquer resposta bem formada, até REFUSED ou SERVFAIL,
  e o erro não aparecia. A DEC-005 decidiu o caso igual só para o `dns-compliance`.
- **Opções consideradas:** FAIL e saída 1, como o RCODE de erro por UDP em `ns.authoritative` (mudaria a
  saída padrão, e um erro passageiro reprovaria a delegação); WARN com veredito inconclusivo, como na
  DEC-005 (aqui um inconclusivo sai com 1 e esconderia o resultado da zona por causa de um servidor); WARN.
- **Decisão:** WARN em `ns.tcp`, com o motivo, só quando o servidor tem autoridade por UDP e, por TCP, dá
  RCODE de erro, AA=0 ou resposta sem o SOA. O veredito e o código de saída padrão não mudam; `-strict` e o
  perfil `icann-rst` reprovam. Quem recusa nos dois transportes continua com FAIL em `ns.authoritative`, e
  uma resposta malformada por TCP continua FAIL em `ns.tcp`.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** quem usa o programa em CI precisar que o caso reprove sem `-strict`.

## DEC-010 — 2026-12-26 — `dns-mcp` é um módulo Go à parte, com SQLite

- **Situação:** vigente; é a única exceção à regra "só a biblioteca padrão"
- **Tarefa:** pedido do responsável: um servidor MCP com todas as ferramentas, em um binário, com SQLite
- **Contexto:** a biblioteca padrão do Go não tem SQLite, e o projeto não aceita módulos externos. O
  responsável pediu o SQLite. O módulo escolhido exige Go 1.26, e o projeto promete 1.22.
- **Opções consideradas:** pôr a dependência no `go.mod` da raiz (todos os programas passariam a exigir
  Go 1.26 e a ter código de terceiros); `mattn/go-sqlite3` (exige cgo e um compilador C por plataforma);
  chamar o programa `sqlite3` (deixa de ser um binário só); escrever um formato próprio (não é o pedido).
- **Decisão:** `modernc.org/sqlite`, em Go puro, em um módulo próprio, `cmd/dns-mcp`, com
  `replace dnstoolkit => ../..`. Só `main.go` e `sqlite.go` ficam nele. O resto, com o protocolo MCP e o
  cliente de Valkey, está em `internal/`, só com a biblioteca padrão. As licenças vão junto do binário, em
  `THIRD_PARTY.md`.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** o Go ganhar SQLite, ou o projeto passar a exigir Go 1.26.

## DEC-011 — 2026-12-26 — O `dns-mcp` implementa o protocolo MCP, sem o SDK oficial

- **Situação:** vigente
- **Tarefa:** a mesma da DEC-010
- **Contexto:** a revisão 2026-07-28 do MCP não tem sessão e muda o transporte HTTP. Também era preciso
  atender clientes de revisões anteriores, inclusive o antigo HTTP+SSE.
- **Opções consideradas:** o SDK oficial de Go (mais uma dependência, com as dela, também para os testes);
  só a revisão nova (muitos clientes ainda não a usam).
- **Decisão:** `internal/mcp`, só com a biblioteca padrão, com HTTP em JSON ou SSE, `stdio` e o transporte
  antigo, desligado por padrão. Ficam de fora *sampling*, *elicitation*, *roots* e OAuth. Conferido com o SDK
  de Python, o Inspector e o conjunto de conformidade oficial.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** sair outra revisão do protocolo, ou alguém precisar de OAuth no próprio programa.

## DEC-012 — 2026-12-26 — Padrões de segurança do `dns-mcp`

- **Situação:** vigente
- **Tarefa:** a mesma da DEC-010; a chave é opcional, a pedido do responsável
- **Contexto:** quem usa o servidor escolhe para onde ele abre conexões, e um agente lê textos escritos por
  estranhos, como TXT e WHOIS.
- **Opções consideradas:** exigir chave sempre (contraria o pedido); aceitar qualquer endereço sem chave
  (um esquecimento abriria a rede interna a todos); proibir redes privadas (o uso principal inclui os
  servidores de dentro); carga na internet com a confirmação do próprio agente (a confirmação é uma exigência
  para pessoas, e um agente a daria sozinho).
- **Decisão:** sem chave, só escuta em loopback, a não ser com `allow_open`. Os limites de `dns-bench`,
  `dns-resolver-burn`, `dns-amp-scan` e `dns-compare -replay` continuam, e alvos fora de redes privadas
  exigem `allow_public_load` na configuração, além da confirmação. `dns_update`, a captura ao vivo e o mDNS
  ficam desligados, e o Atlas só existe com a chave dele. `targets.deny` vale na hora da conexão.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** houver pedido de mais isolamento entre chaves, como redes permitidas a cada uma.

## DEC-013 — 2026-12-26 — `delegation.sibling-glue` segue a regra do BIND e não muda o código de saída

- **Situação:** vigente
- **Tarefa:** correções da pesquisa de recursos que faltavam, pedidas pelo responsável
- **Contexto:** o BIND 9.18 e o 9.20 deixaram de confiar no glue de zonas irmãs em outubro de 2025. A RFC
  9471 §3.2 não obriga o pai a enviá-lo, e o ramo de desenvolvimento do BIND voltou a aceitá-lo.
- **Opções consideradas:** não verificar (a zona falha em boa parte dos resolvedores e nada avisa); tornar
  obrigatória (nenhuma RFC proíbe essa dependência); recusar todo glue fora da zona, sem guardar o que já foi
  aceito (acusava zonas boas, porque `.com` e `.net` dependem uma da outra).
- **Decisão:** verificação opcional, sem palavra da RFC. O glue aceito numa delegação vale para as outras,
  como no BIND. Conferida com o BIND 9.20.32 na homologação.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** uma versão estável do BIND voltar a aceitar esse glue, ou outro resolvedor o recusar.

## DEC-014 — 2026-12-26 — A sentinela da raiz usa nomes direto na raiz

- **Situação:** vigente
- **Tarefa:** a mesma da DEC-013
- **Contexto:** a RFC 8509 permite perguntar a um resolvedor em que chaves da raiz ele confia, com nomes
  especiais em qualquer zona assinada.
- **Opções consideradas:** uma zona de terceiros feita para isso (depende dela e conta a ela quem testa);
  uma zona do projeto (mais uma coisa para manter); nomes direto na raiz, que não existem.
- **Decisão:** nomes direto na raiz. O resolvedor precisa só de uma resposta segura, e a prova de que o nome não
  existe também é. Quem não tem a sentinela sai como informação, nunca como falha.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** algum resolvedor só aplicar a sentinela a nomes que existem.

## DEC-015 — 2026-12-26 — O CAA é julgado como no Let's Encrypt onde a RFC 8657 se cala

- **Situação:** vigente
- **Tarefa:** avaliação dos parâmetros do CAA, pedida pelo responsável
- **Contexto:** a RFC 8657 não diz o que fazer com `validationmethods` repetido, nem com um rótulo inválido
  no fim da lista. Um veredito errado aqui faz alguém confiar numa renovação que falhará.
- **Opções consideradas:** recusar tudo o que foge da gramática (contraria uma autoridade real); aceitar
  tudo o que é ambíguo (esconde um erro que outra autoridade pode recusar).
- **Decisão:** seguir o Boulder, o servidor do Let's Encrypt: repetido não vale; rótulo inválido depois de um
  método bom é aviso. Conferido com o código dele em 200 mil valores sorteados, com o mesmo veredito em todos.
  `dns-persist-01` é aceito como método, embora ainda não esteja no registro da IANA.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** a RFC for atualizada, ou outra autoridade documentar uma regra diferente.

## DEC-016 — 2026-12-26 — O conteúdo de um registro só reprova a zona quando o BIND a recusaria

- **Situação:** vigente
- **Tarefa:** validação de cada tipo de registro, pedida pelo responsável
- **Contexto:** o `dns-zonecheck` lia todos os registros, mas só olhava o conteúdo de poucos: um DMARC
  inválido ou um TLSA com o resumo cortado passavam em silêncio. Reprovar a zona por tudo isso mudaria o
  código de saída de quem já usa o programa antes de publicar.
- **Opções consideradas:** só avisos (esconde o que impede o carregamento); toda violação reprova (a zona carrega e
  responde, e o programa deixaria de concordar com o `named-checkzone`); reprovar só o que o BIND recusa.
- **Decisão:** a terceira. As regras ficam em `internal/rrcheck`, uma vez só para todos os programas, cada uma com
  a sua RFC. O que pode ser de propósito, como um endereço privado, é informação. Exceção: um IPSECKEY com
  algoritmo sem chave é aceito aqui, porque a RFC 4025 §2.4 só proíbe o contrário; o BIND o recusa.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** uma versão estável do BIND mudar o que recusa.

## DEC-017 — 2026-12-26 — A nota de um registro é 100 menos o peso de cada problema

- **Situação:** vigente
- **Tarefa:** nota por registro com peso pela gravidade, pedida pelo responsável
- **Contexto:** nenhuma RFC define como pontuar um registro. A nota do relatório é a parte das verificações que
  passaram e não diz qual registro está ruim, nem quanto.
- **Opções consideradas:** a mesma conta do relatório (um registro tem poucas regras, e uma falha grave valeria
  pouco); a nota do pior problema (dois erros valeriam o mesmo que um); descontar o peso de cada problema.
- **Decisão:** a terceira. Pesos: 100 quando o BIND recusaria a zona, 60 para uma falha, e 30, 20 ou 10 para um
  aviso contra um MUST, um SHOULD ou só a prática. Avisos sozinhos não levam abaixo de 50, para que um registro
  que não funciona fique sempre abaixo de um que funciona. A média vem sempre junto da menor nota. A nota não
  muda códigos de saída. No `dns-query`, conferir é opção (`-check`), porque ele também serve para ver respostas
  erradas de propósito; no `dns-mcp`, é sempre feito.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** os pesos esconderem um problema real, ou alguém depender de outra escala.

## DEC-018 — 2026-12-26 — Toda opção de um programa está no dns-mcp ou numa lista do que ficou de fora

- **Situação:** vigente
- **Tarefa:** garantir que o dns-mcp tenha todos os recursos novos, pedida pelo responsável
- **Contexto:** recursos entravam num programa e ninguém notava que faltavam no `dns-mcp`: foi assim com o
  laboratório do `dns-mock` e com os valores esperados do `dns-monitor`.
- **Opções consideradas:** conferir à mão a cada versão (já falhou); gerar os argumentos a partir das opções (um
  agente veria centenas, a maioria sem uso para ele); um teste que obrigue a decidir.
- **Decisão:** a terceira. `internal/dnsmcp/coverage_test.go` lê a ajuda de cada programa e falha quando uma opção
  não está em nenhuma ferramenta nem na lista das que ficaram de fora, com o motivo. Ficam de fora, por
  exemplo, arquivos, segredos e certificados do operador e o que só muda a aparência da saída.
- **Quem decidiu:** agente (modo autônomo)
- **Rever se:** a lista crescer a ponto de esconder um recurso útil.
