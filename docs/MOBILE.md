# dnsmonitor-mobile

Aplicativo para iOS e Android que mostra a situação dos sensores de um
[`dnsmonitor`](DNSMONITOR.md) rodando em um servidor.

<img src="images/dnsmonitor-mobile.png" alt="Lista de sensores no celular" width="280">

## Por que depende de um servidor

iOS e Android suspendem aplicativos em segundo plano, então o celular não consegue
monitorar o tempo todo. O `dnsmonitor` faz isso no servidor e o aplicativo consulta a
[API dele](DNSMONITOR.md#api-de-consulta).

## Uso

1. No servidor, inicie o `dnsmonitor` com a API e um token.
2. No aplicativo, informe o endereço e o token e toque em **Conectar**. Os dados só são
   salvos se o monitor aceitar.
3. Toque em um sensor para ver cada nome ou domínio, e em uma linha para ler o motivo
   completo. A aba **Eventos** mostra quedas e recuperações.

Aberto, o aplicativo atualiza a cada 15 segundos. Se perder contato, mantém os últimos
dados na tela com o aviso **Dados antigos** e o horário deles.

O cadastro de sensores é feito no servidor ou no [aplicativo desktop](DESKTOP.md), que
usa o mesmo arquivo de configuração.

## Limites

- **Não avisa com o aplicativo fechado.** Para receber alertas no celular, configure o
  webhook do `dnsmonitor` em um serviço que envie notificações.
- Acompanha um monitor por vez.
- O endereço e o token ficam no armazenamento privado do aplicativo, sem criptografia
  própria.
- Use HTTPS. O certificado precisa ser de uma autoridade reconhecida pelo celular.

## Compilar

Os alvos geram os pacotes em `dist/mobile/`:

| Comando | Requisitos |
|---|---|
| `make mobile-android` | NDK do Android, com `ANDROID_NDK_HOME` apontando para ele |
| `make mobile-iossimulator` | Mac com Xcode |
| `make mobile-ios` | Mac com Xcode, certificado e perfil de assinatura da Apple |

Para experimentar no computador, sem celular nem simulador:

```bash
cd apps/dnsmonitor-mobile && go run -tags mobile .
```

Os pacotes de Android e iOS ainda não foram gerados nem testados em aparelhos: até aqui,
o aplicativo rodou só nesse modo de simulação. Antes de publicar no Android, revise as
permissões: o manifesto padrão do Fyne pede acesso ao armazenamento, que este aplicativo
não usa.

O identificador do aplicativo é `dnstoolkit.mobile`, em `main.go` e `FyneApp.toml`.
Escolha o definitivo antes de publicar em uma loja: ele não pode mudar depois.
