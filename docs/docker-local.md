# Evolution Go da Acelera: rodar localmente

O Compose da raiz constrói o Evolution Go deste checkout e roda PostgreSQL 17 e um proxy HTTP em containers separados. Só o proxy publica porta, em `127.0.0.1:14000`; o app e o PostgreSQL ficam na rede interna sem saída para a internet. O ambiente local não usa banco, licença, contas ou números de produção. `CONNECT_ON_STARTUP` fica desativado.

```sh
bash docker/local/up.sh
curl --fail --silent --show-error http://127.0.0.1:14000/server/ok
```

O healthcheck retorna `{"status":"ok"}` sem licença. As rotas operacionais retornam `503` enquanto o Evolution não estiver licenciado; isso não é falha do Compose. Os volumes locais são preservados ao parar com `docker compose --env-file docker/local/.env down`. `EVOGO_HTTP_PORT` pode ser alterada no arquivo de ambiente local. Não use chaves reais neste ambiente.

O comando gera `docker/local/.env` com credenciais aleatórias e modo 600 na primeira execução, sem imprimir valores. Em execuções seguintes, preserva as credenciais e os volumes.

## Webhook seguro

O override `docker/local/compose.webhook.yaml` monta como secret o arquivo indicado por `EVOGO_WEBHOOK_DESTINATIONS_CONFIG`. Aponte também `EVOGO_WEBHOOK_GLOBAL_URL` se houver um destino global. Use os dois arquivos Compose (`-f compose.yaml -f docker/local/compose.webhook.yaml`), com o mesmo `--env-file` local. O override não libera egress.

O arquivo de destinos fica fora do Git e da imagem. Cada entrada em `destinations` tem `url`, `instances` (IDs do Evolution), `secret` e, na rotação, `previous_secret`. As chaves são distintas por ambiente e destino, no formato Standard Webhooks `whsec_` seguido do base64 de 32 bytes aleatórios. Fora do Compose padrão, `WEBHOOK_CA_FILE` permite acrescentar uma CA de teste à validação normal, sem desabilitar verificação do certificado. Todo `WEBHOOK_URL` também precisa constar entre os destinos aprovados.

O emissor mantém o JSON atual, assina os bytes, exige TLS 1.3 com um grupo híbrido ML-KEM negociado e não segue redirecionamentos. Não há fallback para HTTP, TLS clássico ou webhook sem assinatura. As retentativas têm limite e vivem em memória: elas não sobrevivem ao reinício do processo. O conteúdo legado pode incluir `instanceToken`; trate todo o corpo como sensível e não o registre em logs ou amostras.

O verificador Deno fica em `integrations/supabase/webhook/receiver.ts`. Ele autentica o corpo antes de parsear, confere janela de tempo e vincula a instância à configuração do receptor. Para ligar à Edge Function existente, use `createEvolutionWebhookHandler` e implemente `processOnce` na camada de negócio: o destino distingue previamente suas instâncias e registra ID e efeito local na mesma transação (ou usa idempotência real do serviço que aplica o efeito). Não chame efeitos externos não idempotentes após uma simples checagem em memória. O código da Mariah não faz parte deste repositório.

## Validação local do contrato

```sh
bash tests/local/webhook-smoke.sh
```

Esse comando roda os testes Deno e a integração do produtor Go, terminador TLS e receptor Deno em rede Docker interna, com segredo e certificado descartáveis. O receptor do smoke é só uma fixture local. A integração verifica TLS 1.3 com `X25519MLKEM768`, assinatura, escopo e retentativa do mesmo ID após perda do primeiro ACK. Não usa a API de licença, o número de suporte, a função Supabase de produção nem o runner remoto do GitHub.

Antes de trocar a imagem na VPS, ainda é necessário validar o caminho real Go → ingresso → Edge Function em homologação (incluindo o grupo negociado em cada fronteira de confiança), testar o consumidor real com número e licença de teste, comprovar a idempotência do processamento de negócio e ensaiar o rollback. A validação local não cobre esses itens.
