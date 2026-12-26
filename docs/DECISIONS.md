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
