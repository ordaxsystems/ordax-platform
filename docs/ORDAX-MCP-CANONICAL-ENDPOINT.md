# Forge MCP — endpoint canônico e papel arquitetural

## Serviço oficial

**Identidade externa:** `Forge MCP`
**Tipo no ChatGPT:** servidor MCP personalizado  
**Endpoint canônico:** `https://mcp.ordax.com.br/mcp`  
**Worker:** `ordax-mcp`  
**Owner de código:** `ordaxsystems/ordax-platform`  
**Entrypoint:** `control-plane/cloudflare/src/product_mcp_entry.ts`  
**Transporte:** Streamable HTTP  
**Auth:** OAuth 2.1 / Supabase Auth  
**Autoridade persistente:** PostgreSQL via Hyperdrive `POSTGRES`

A nomenclatura de produto é **Forge MCP**. O Worker `ordax-mcp` permanece como identificador interno de infraestrutura, não como nome apresentado ao cliente. A área da interface do ChatGPT pode aparecer sob “Plugins”, e o repositório ainda contém arquivos internos com `plugin` no nome por compatibilidade de empacotamento/review, mas isso não muda a identidade da integração.

**Transportes do mesmo produto:** o adaptador local `stdio` é iniciado pelo host MCP e não exige OAuth; o adaptador remoto Streamable HTTP em `https://mcp.ordax.com.br/mcp` exige OAuth 2.1 e mantém grants/identidade do cliente. São duas formas de entrada do mesmo Forge MCP, com fronteiras de segurança distintas — não dois produtos nem dois servidores públicos.

A configuração e o fluxo de atualização estão em [CHATGPT-CUSTOM-MCP-SERVER.md](CHATGPT-CUSTOM-MCP-SERVER.md).

## OAuth e diagnóstico de 401

`product_token_claims_invalid` é emitido quando o bearer JWT falha em um dos claims pré-verificados: `iss`, `aud`, `sub`, `exp`, `nbf`. A descoberta OAuth publicada aponta para o issuer Supabase canônico e o audience esperado é `authenticated`; isso confirma a configuração anunciada, mas não revela os claims do token recebido pelo Worker. A instrumentação candidata registra somente a categoria de falha e o `cf-ray` para correlação — nunca token, subject, client ID ou valores dos claims.

## Estado e fontes canônicas — 13/11/2026

O contrato oficial continua em `control-plane/cloudflare/production-foundation.json#mcp_release`, com PostgreSQL/Hyperdrive, OAuth 2.1, domínio `mcp.ordax.com.br` e um único Worker `ordax-mcp`. `supports_remote_actions=true` não significa `deployment_ready=true`: o guard de produção exige provas autenticadas de grants, atestação e ações reais.

### Inventário de ferramentas: não duplicar

O inventário de ferramentas **não é mantido neste documento**. A fonte de verdade é `control-plane/cloudflare/src/mcp_http.ts` (`tools/list`), filtrada pelo roteamento atestado em `product_mcp_entry.ts`. A ferramenta `ordax_session` anuncia revisão, contagem e, na revisão candidata, `mcp_tool_names` derivados do mesmo inventário. O cliente GPT pode receber um subconjunto: somente a comparação por nomes permite distinguir uma revisão antiga de filtragem pelo host.

Na verificação autenticada de 12/11/2026, a versão pública reportou **51 ferramentas** e esta conversa recebeu **44**. Esse dado é uma observação temporal, não uma lista fixa ou garantia de atualização. A versão do Worker ainda não incorporava as PRs #346/#347; publicar código novo exige o gate completo e atualizar a conexão não concede grants.

### Permissões e prova de execução

Em 12/11/2026, `computer.terminal_exec` foi executado no `DESKTOP-4UFL03B` pelo MCP público: comando inofensivo, `status=succeeded`, saída correta e código 0. Isso demonstra somente aquele caminho autenticado até o Runtime; **não comprova** transferência de arquivos, revogação, funcionamento multidispositivo nem os sete recibos independentes exigidos pelo gate de produção.

Os grants Owner são snapshots explícitos, não aliases dinâmicos de perfil. Novas capacidades adicionadas a um perfil não são inseridas retroativamente nos grants já consentidos. A projeção `profile_alignment` de `ordax_targets` agora classifica essas diferenças como `grant_snapshot_subset`: apenas as capacidades adicionais não estão concedidas pelo snapshot. Isso não invalida as capacidades já consentidas, não exige reautorização global e não altera grants. A resposta informa `profile_reauthorization_required=false` e `capability_authorization=per_action`: capacidades ausentes só exigem grant quando a ação correspondente for solicitada. Cada ação continua sendo validada pelo par exato `capability` + `access_mode` no PostgreSQL antes do despacho. Quando uma funcionalidade adicional for necessária, ela deverá receber seu perfil específico e grant explícito; app intelligence e repository catalog não pertencem ao perfil `full-computer-control`.

A validação física de 13/11/2026 encerrou três lacunas de candidato que não devem voltar a aparecer como bloqueadores: o grant interativo está autorizado, o caminho atestado foi exercitado E2E no Desktop Windows e ações remotas canônicas foram concluídas com recibos reais. Isso **não** equivale à promoção de produção: `validation_evidence.production_release_authority=false` existe justamente para separar validação funcional de evidência formal de release.

Na mesma data, o Runtime físico foi atualizado pelo lifecycle canônico para `7a1be0cb24b2b32d0ef24ad953e2a3338fab2260` (transação `8804f522f7784713827261ee141d5561`, `committed`). O update preservou uma única instalação: um `ORDAX Runtime.exe` e seu Python embutido no mesmo install root, readiness local/transport/Product pronta. A regressão `action_expired` por wake perdido foi reproduzida antes da correção e validada depois dela: durante um terminal de 76,8 s, ações independentes foram reivindicadas em 8,925 s, 1,885 s e 11,916 s; houve **zero** `action_expired` após o boot verificado. A regra canônica é: trabalho ativo mantém fallback de claim ≤18 s; somente Runtime realmente ocioso com wake já verificado pode usar reconciliação de 60 s, sempre abaixo do TTL **da ação Product/claim** de 120 s. Esse TTL pertence ao item de trabalho enfileirado; **não** é TTL de sessão nem do binding conversa → dispositivo, que é persistente até revogação/invalidação autoritativa.

O Worker legado principal `ordax-control-plane-v3` já estava ausente na conta oficial. Em 13/11/2026 o canário público histórico `ordax-control-plane-v3-canary` também foi aposentado; o domínio `mcp.ordax.com.br` permanece ligado somente a `ordax-mcp`. O arquivo de candidato continua existindo apenas para `wrangler --dry-run`, com nome `ordax-mcp-validation-candidate` e `workers_dev=false`, portanto não deve recriar uma superfície pública paralela.

Os bloqueios canônicos restantes são:

- `multi_device_end_to_end_not_verified`: ainda falta prova real com mais de um dispositivo elegível;
- `production_release_evidence_incomplete`: o conjunto independente de sete URLs de execução exigido por `REQUIRED_PROOFS` ainda não está completo. Isso inclui o comprovante formal de retirement em URL de workflow, embora a retirada física já esteja concluída.

O guard de produção continua fail-closed. Remover esses bloqueios sem preencher `release_evidence` com os sete comprovantes válidos e sem `device_dispatch_via_trusted_host_verified=true` continua rejeitado pelos testes. Não reintroduzir os antigos bloqueadores apenas por histórico documental: eles descreviam o estado anterior à validação física de 13/11.

**Candidato de integração (ainda não promovido):** `terminal_exec`, `process_status`, `process_list`, `process_logs`, `process_start`, `process_write_stdin` e `process_stop` são ações de projeto, não herdam `full-computer-control`; exigem a prova canônica do Git origin, a associação Space/projeto, o perfil Owner `project-native-terminal` ou `project-native-process` e Runtime com suporte à atestação. Essa fronteira reutiliza o executor `terminal.exec`/supervisor `process.*` existente. O candidato não cria outro daemon, MCP ou banco de grants. Um terminal não deve ser simulado por `computer_type`.

**Ordem de liberação:** (1) Runtime com contrato de projeto comprovado; (2) autorização Owner explícita via Studio **apenas no Windows** e, no OrdaX OS, via gerenciador de permissões **do próprio sistema**; (3) canary E2E autenticado executando argv inofensivo; (4) verificação de receipts e revogação; (5) promoção da Platform e atualização de ferramentas no ChatGPT. O merge isolado da Platform não comprova disponibilidade de execução.

### Autoridade e superfícies por sistema

- **OrdaX OS:** o sistema operacional é dono da política e dos serviços locais de permissões. O aplicativo Studio consome contratos públicos e não concede privilégios por conta própria, nem é dependência de boot, de uso da IA ou do MCP. A interface de consentimento Owner faz parte do sistema, não do Studio.
- **Windows com OrdaX Runtime:** o Studio fornece uma interface de autorização para o proprietário do PC, utilizando os endpoints Owner e a autoridade PostgreSQL já existentes; não é um segundo serviço de autorização nem um substituto da política Windows/Runtime.
- **Ambos:** grants remotos pertencem à autoridade Product/Platform e são associados a conta, cliente MCP, dispositivo, Space/projeto e capacidade. A política local do host é outra condição necessária. `full_access` local não cria automaticamente um grant de terminal remoto. O MCP nunca autoriza a si próprio.
- A resposta do MCP **não deve exigir Studio no OrdaX OS** nem assumir a presença de um aplicativo first-party para conceder permissão. Dicas de autorização devem apontar o responsável correto pelo ambiente. O texto de hints do catálogo é apenas orientação, não um mecanismo de concessão.


A publicação de uma tool só torna seu contrato descobrível pelo cliente. A execução continua condicionada a OAuth, target, grant, sessão atestada, Runtime online, política local e validação dos argumentos.

## Tarefas longas sem bloquear o MCP

`computer_terminal_exec` e `terminal_exec` são comandos **foreground**, mas o Runtime Product usa execução concorrente limitada — **não existe fila global serial**. Um comando longo ocupa apenas seu slot de job e os recursos que realmente conflitam com ele; leituras, metadados, outros projetos e ações independentes podem ser reivindicados e executados em paralelo. Exclusividade é aplicada somente onde existe conflito real (por exemplo, mesmo recurso de escrita, terminal/recurso incompatível, GUI/foco compartilhado ou lifecycle/update).

O fallback de claim também não pode transformar wake advisory em requisito para concorrência: com qualquer job ativo, novas ações independentes continuam sendo reconciliadas em até **18 segundos**. Somente quando o Runtime está realmente ocioso e já recebeu um wake autenticado na conexão atual a reconciliação pode subir para **60 segundos**, ainda abaixo do TTL **da ação Product/claim** de **120 segundos**. Esse prazo limita o trabalho pendente/claim e não expira o binding persistente da conversa com o dispositivo.

Comandos foreground com timeout explícito maior continuam válidos, porém para compilações, servidores e tarefas que precisam de acompanhamento/cancelamento independente prefira o supervisor existente (`computer_process_start` ou `process_start`), acompanhado por `*_process_status` e `*_process_logs`. Isso fornece IDs estáveis e supervisão sem criar segundo daemon, fila ou autoridade.

A capacidade legada `ordax.product.read.invoke` foi retirada do Runtime: o contrato vigente usa operações Product tipadas e, quando aplicável, `ordax.product.invoke` com auditoria e autorização próprias. Comandos já aceitos não devem ser enfileirados novamente só porque a verificação de status demorou. Essa regra não altera nem afrouxa grants Owner.

## Atualização do servidor no ChatGPT

A URL pública é estável e não deve mudar a cada release:

```text
https://mcp.ordax.com.br/mcp
```

Atualizações internas do Worker/Control Plane/Runtime que preservam o catálogo e os schemas das tools são transparentes ao cadastro existente.

Quando o catálogo ou schema MCP mudar, a ação esperada no ChatGPT é **Atualizar ferramentas** nas configurações do servidor MCP. Isso faz o cliente reler a superfície publicada; não reinstala o Runtime, não troca a URL e não concede capabilities adicionais.

Não criar `/mcp-v2`, `/mcp-v3` ou um novo cadastro apenas para versionar ferramentas. Contratos devem ser versionados internamente e mudanças incompatíveis precisam de migração explícita.

## Não confundir MCP com OrdaX Central

O MCP canônico pertence ao **Modo 1 — ChatGPT direto do usuário** descrito em `docs/ORDAX-AI-CONNECTION-MODES.md`.

```text
Usuário -> conta ChatGPT do usuário -> MCP OrdaX -> Runtime autorizado
```

Neste modo, o OrdaX não recebe a mensagem do usuário para chamar um modelo em nome dele. O ChatGPT já é o ambiente de conversa/inferência e chama o MCP somente para acessar capacidades OrdaX.

O Worker pode executar autenticação, descoberta de targets, grants, auditoria e coordenação/atestado de sessão. Isso **não** o transforma no OrdaX Central de inferência.

O **Modo 2 — OrdaX Central** continua sendo outro caminho de conversa:

```text
Apps/PCs -> OrdaX Central -> Model Router/provedor -> Central -> origem correta
```

A Central pode reutilizar identidade, Runtime, grants, contratos de tools e auditoria, mas não deve ser inserida obrigatoriamente no caminho do MCP direto.

## URL versus túnel

No ChatGPT, o MCP é cadastrado como uma **URL de servidor HTTPS**. O transporte que torna essa URL alcançável pode variar internamente.

Hoje a identidade externa permanece `https://mcp.ordax.com.br/mcp`, servida pelo Worker Cloudflare. Um futuro transporte direto/atestado por dispositivo pode usar conexão ou túnel seguro iniciado pelo próprio Runtime sem alterar a identidade pública do produto.

Logo, “usar URL” e “usar túnel” não são conceitos opostos: uma URL pública pode ser a ponta externa de uma topologia de transporte segura.

## Segurança

Regras que permanecem obrigatórias:

- OAuth canônico; nenhum bypass `No Auth`;
- PostgreSQL como autoridade persistente do MCP novo;
- nenhuma autoridade D1 paralela;
- nenhum fallback para Worker legado;
- nenhuma sessão compartilhada entre usuários/clientes;
- grants por capability e, quando aplicável, por Space/projeto;
- política local do Runtime como uma segunda fronteira de autorização;
- ações gráficas de computador limitadas e tipadas; terminal nativo somente com grant de projeto específico, sem transformar `computer.type` em shell;
- auditoria e status/receipt para ações remotas;
- nenhuma promoção final sem E2E atestado.

`workers.dev` permanece desabilitado para o endpoint oficial e a identidade estável do serviço é o domínio canônico.

## Evidência e SSOT

A fonte de verdade de release é `control-plane/cloudflare/production-foundation.json#mcp_release`. No baseline registrado em 16/10/2026 ela registra `supports_remote_actions=true`, candidato interativo atestado e blockers explícitos para a promoção final.

A verificação funcional do cliente deve sempre distinguir:

1. tool presente na superfície MCP;
2. sessão OAuth válida;
3. target descoberto;
4. capability realmente concedida ao target;
5. Runtime alcançável;
6. ação concluída com resultado verificável.

Não inferir o passo seguinte apenas porque o anterior está verde.

## Eficiência SQL da sessão MCP — 21/11/2026

No gateway canônico, a ferramenta ordax_session agora consulta primeiro a
autoridade PostgreSQL (resolve). Para vínculo já atestado, elimina-se o
segundo RPC de abertura: **2 → 1 consulta**, sem cache e com validação
atual de OAuth, grants e vínculo. Somente sessões não vinculadas recebem
o desafio open existente; se open anunciar bound, resolve ainda precisa
confirmar a autoridade. Nenhuma resposta de abertura concede execução.

A recuperação de sessão ainda pendente preserva **32 segundos** de espera:
quatro intervalos de 2s seguidos de seis intervalos de 4s, em vez dos
16 intervalos de 2s anteriores. O máximo de resoluções de recuperação cai
de **16 para 10** (ou **17 para 11** com o primeiro read). Nos 8 segundos
iniciais a cadência anterior permanece; depois pode chegar a 4s. Sem
alterações em ProductDeviceWake, no Runtime, nas permissões ou no SQL.

Prova direcionada do código de 21/11: **54/54 testes aprovados**
(product_mcp_entry.test.mts e owner_central_device_selection_route.test.mts);
incluem espera de 32s, disputa entre confirmação e abertura de sessão,
e rejeição de autoridade sem atestação. Não foi executada carga artificial
em produção.

Telemetria passiva Cloudflare Analytics SQL de 21/11/2026, configuração
Hyperdrive 4b601ec5815f43259bd8040053825d2a, usando contagem estimada
sum(sampleInterval) no dataset events.hyperdriveEvents: 17h–18h UTC,
9.403 consultas; 18h–19h, 5.404; 19h–20h, 7.655; 20h–21h, 15.703.
No dataset events.workersInvocations, ordax-mcp teve 9.601 requisições
estimadas e 27 falhas estimadas das 19h às 21h UTC. Essa amostragem não
atribui todas as consultas a um Worker, não separa a carga por tipo de
operação, nem equivale a comparar cargas iguais antes/depois.

**Meta global de redução ≥70% ainda não comprovada.** Coletar a mesma
composição de carga para consulta por ação, claims vazios, heartbeats,
resoluções, erros e latência p50/p95/p99 após publicação autorizada.
Não misturar essas contagens com Forge/PostgREST. Alteração de fonte na
main não representa deploy; somente o workflow canônico com gates e
autorização pode publicar a revisão, sem repetir releases existentes.

### Wake em replays já reivindicados ou terminais — 21/11/2026

O adaptador canônico de enqueue na Platform continua a emitir ProductDeviceWake
**somente após o PostgreSQL confirmar** uma ação que ainda possa exigir
claim. Se a mesma operação for repetida por idempotência e o recibo
PostgreSQL já indicar leased, running, succeeded, failed, cancelled ou
expired, nenhum novo wake é enviado: não há trabalho novo que possa
ser reivindicado por outro claim. Replays ainda queued continuam
gerando o sinal de recuperação, inclusive quando o anterior tiver sido perdido.
A recuperação de leases/running expirados continua com o claim
periódico e a autoridade de expiração PostgreSQL; o DO não concede leases.
A ausência do sinal nunca vira prova de execução ou autorização; OAuth,
grants e recibos permanecem no PostgreSQL canônico. Sem migração SQL,
tabela, cache ou novo Durable Object.

Provas locais em 21/11: 16/16 testes direcionados do wake passaram,
incluindo replay terminal em três resultados, replay ainda pendente,
negativa de enqueue, falta de contexto waitUntil e entrega concorrente.
A economia real depende da frequência de replays terminais e não deve
ser declarada como uma porcentagem de Hyperdrive antes de medir a
composição de carga.

### Forge App pelo Forge MCP: leitura direta de recibo autorizado — 21/11/2026

A ferramenta `forge_action_status` não executa `mcp_resolve` antes do
`mcp_get`. A resolução da instância era descartada nesse caminho: o recibo
`public.ordax_get_forge_action_v1` já verifica
`private.ordax_forge_oauth_client_authorized_v1(owner, client)` e procura
exclusivamente o `request_id` pertencente ao mesmo owner/client. No transporte
HTTPS, `public.ordax_forge_http_rpc_v1` também valida a identidade OAuth e
encaminha `mcp_get` à autoridade PostgreSQL, sem reaproveitar uma autorização
anterior ou armazenar tokens/grants no Worker.

Consultas válidas de status passam de **dois RPCs Supabase a um**; entradas
inválidas ou métodos desconhecidos não precisam resolver a instância.
`tools/list`, `forge_connection_status` e a execução de ferramentas continuam
resolvendo a instância dinamicamente. Não há nova tabela, serviço, cache,
grant nem modificação no app Forge. Provas locais: 21/21 testes do gateway,
incluindo erro de autorização, transporte HTTPS e controle de chamadas.
A economia medida é **por consulta de status**; o Forge HTTPS não deve ser
somado indevidamente às consultas Hyperdrive do Worker Product.

### Medição passiva de custo — 21/11/2026 (UTC)

O agrupamento Cloudflare Analytics para o Hyperdrive canônico em
**21:20–21:25 UTC** apresentou inicialmente 3.837 consultas estimadas e,
após ingestão adicional, **4.138 consultas estimadas**, correspondentes a
**1.000 eventos registrados** (`sum(sampleInterval)` vs. `count()`).
Esses números são amostrados e sujeitos a atualização; não são a contagem
exata de comandos SQL de uma requisição nem permitem atribuir todo o
consumo a um único endpoint. No mesmo agrupamento, os logs do Worker
`ordax-mcp` estimaram 1.027 invocações, mas os dois conjuntos não incluem
uma chave de correlação direta. `pg_stat_statements` mantém contadores
acumulados desde outubro, não um recorte de cinco minutos. Uma comparação de
antes/depois deve normalizar as consultas pelo volume e composição de
operações, separar PostgREST HTTPS do Hyperdrive e usar intervalos
concluídos de duração equivalente. O objetivo de 70% de redução global
**ainda não está comprovado**.

A alteração no wake evita exclusivamente a notificação de replays já
`leased`/`running` ou terminais. Seu ganho depende de quantos replays
desse tipo ocorrerem; não se deve extrapolar o ganho para todo o
Hyperdrive sem contadores por origem. Nenhuma consulta/alteração adicional
é necessária para aplicar a nova política.

### MCP: conclusão antecipada por sinal, com leitura SQL obrigatória (21/11/2026)

Para uma ação cujo enqueue PostgreSQL **já confirmou** um recibo `queued`,
o gateway pode aguardar **uma única vez**, antes da primeira leitura de status,
uma notificação de conclusão no ProductDeviceWake **existente**. O destino
da notificação é exclusivamente o `deviceId` derivado da resolução da
sessão atestada pelo PostgreSQL nesta própria requisição; não provém de
argumentos do modelo, headers arbitrários, cache global ou outro serviço.
O período inicial é limitado a **25% da espera explícita, até 1 segundo**.
Um sinal antecipado pode suprimir a consulta SQL inicial que normalmente
retornaria `queued` para uma ação muito rápida.

Um sinal é somente orientação: após aviso, timeout, erro ou indisponibilidade
do Durable Object, o gateway executa **uma leitura PostgreSQL fresca,
autenticada e restrita ao cliente** antes de declarar execução, resultado
ou falha. Um sinal antigo não pode gerar ciclo de consultas rápidas. Uma
consulta `ordax_action_status` independente continua **SQL-first**,
porque precisa validar o direito do cliente de observar o `request_id`.
Sem novo serviço, tabela, armazenamento, alteração no Runtime ou cache de
grants. O `wait_for_completion_ms=0` e as confirmações de enqueue já
existentes permanecem inalterados.

Testes direcionados: sinal rápido evita uma leitura SQL de status num caso
controlado (1 em vez de 2); canal indisponível consulta SQL normalmente;
sinal obsoleto nunca cria sucesso; ação consultada por ID permanece
autorizada pelo PostgreSQL antes de aguardar o sinal. Esta economia
**não é uma redução global medida de Hyperdrive**: depende da distribuição
de latência das ações e de sinais realmente recebidos. A meta de 70%
continua condicionada a uma comparação de carga equivalente.

### ProductDeviceWake — espera de conclusão de até 10 segundos (21/11/2026)

O mesmo Durable Object canônico agora aceita uma única espera de conclusão de
até 10 s (antes 5 s), limitada pelo prazo restante do próprio chamador.
Em ações que permanecem pendentes por 20 s, isso pode reduzir a quantidade
de ciclos DO timeout → leitura PostgreSQL de aproximadamente quatro para
aproximadamente dois, sem alterar o período total da chamada ou a prontidão
de um sinal real de conclusão (que encerra a espera imediatamente).
Status direto de um ID arbitrário continua SQL-first; todo timeout, falha,
aviso antigo ou aviso novo depende de uma leitura SQL autenticada para
publicar o estado real. Nenhuma fila, credencial, grant ou resultado passa
a ser armazenado no DO. A economia global só pode ser afirmada com medição
comparável de tráfego/consultas; prolongar uma espera também pode afetar
custos de duração do Durable Object, a serem acompanhados em Analytics.

### OAuth MCP: uma verificação por requisição HTTP para leituras e status (21/11/2026)

O gateway cria um autenticador **exclusivo da requisição entrante** para
reutilizar a mesma identidade OAuth já **assinada e verificada** entre
`session`, `targets`, `getAction` e o handler de execução nativa/projeto.
O reuso é permitido apenas com o **mesmo Authorization Bearer exato e a
mesma instância do ambiente**; troca de token/ambiente exige outra
verificação, e o prazo `exp` é reavaliado em **cada** reutilização segundo
a tolerância de relógio já prevista no contrato JWT. Nenhuma identidade,
token, grant, status ou resultado é armazenado entre requisições, em DO,
KV, banco adicional ou cache global. O gateway pode continuar verificando
o OAuth separadamente durante a recuperação atestada da sessão; a
correção não altera os seus gates de abertura/confirmação.

Nos testes, `ordax_action_status` passa de duas verificações criptográficas
(session + status) a uma por requisição, mantendo leitura SQL autenticada
para cada status; requisições subsequentes verificam novamente. Isto
**reduz trabalho criptográfico no Worker**, não o número de consultas
Hyperdrive. A pré-checagem de perfil do catálogo anterior ao enqueue
permanece obrigatória: ela não pode ser removida enquanto o PostgreSQL
não aplicar as mesmas regras de `profile_key` para ações, inclusive
replays, projetos, dispositivos e revogação.

### `ordax_targets`: materialização e catálogo em um único SQL (21/11/2026)

O endpoint mantém o token OAuth assinado e sua identidade exata de Owner e
cliente, mas troca a sequência anterior de **duas conexões e duas consultas
Hyperdrive** (descoberta seguida de catálogo) por **uma conexão e uma
consulta SQL**. Essa consulta composta invoca exclusivamente as duas funções
PostgreSQL existentes, nesta ordem:

1. `public.ordax_ensure_product_mcp_target_discovery_v1(owner, client)`
   verifica em todas as chamadas consentimento OAuth não revogado, cliente
   público ativo, elegibilidade do Owner e reconciliação idempotente apenas
   do grant `product.target.read/read`.
2. Apenas se a primeira etapa retornar `ok=true`,
   `public.ordax_list_product_targets_v1(owner, 'product-mcp', client)`
   lê o catálogo atual autorizado. `WITH ... AS MATERIALIZED` garante
   uma única avaliação da descoberta; `CASE` impede enumeração após
   recusa. O identificador do cliente vem do token assinado, nunca de
   argumentos do modelo, headers alternativos ou outro chat.

Ambas as funções SQL continuam sendo as autoridades originais; não foram
criadas migrações, funções SECURITY DEFINER paralelas, caches de grants,
serviços adicionais ou tabelas. Cada leitura volta ao PostgreSQL, inclusive
após expiração ou revogação. Os testes de contrato verificam uma conexão,
uma chamada SQL, retorno fail-closed e projeção sem dados secretos.
A consulta foi testada no banco real com identidade inexistente, que foi
rejeitada antes de enumerar dispositivos.

**Economia determinística por leitura válida de catálogo:** 2 consultas
Hyperdrive → 1 (redução de 50% nesse fluxo específico), sem afirmar que o
consumo geral da conta caiu 50% ou atingiu a meta global de 70%.

### Indisponibilidade PostgreSQL/Hyperdrive na sessão MCP (21/11/2026)

Quando a resolução de sessão atestada falha por indisponibilidade do
PostgreSQL/Hyperdrive, a chamada não deve ser classificada como uma autorização
ausente. O gateway retorna `central_session_unavailable`, sem detalhes privados,
com `action_dispatched=false`, `retryable=true` e recomendação de intervalo
mínimo de 300 s antes de uma nova tentativa. Não abre desafios de Owner,
não presume grants, não consulta outro banco e não despacha uma ação.
Falhas não classificadas continuam recebendo o erro genérico e fail-closed.

O intervalo informado é um **sinal para clientes**, não um atraso imposto
pelo Worker. A retomada real depende da autoridade PostgreSQL voltar a
responder; não equivale a cache de permissão nem contorno de franquia.

### Forge Native: cadência SQL ociosa com primeira tentativa imediata (22/11/2026)

No endpoint canônico `/v1/forge/instance/claim`, o primeiro claim
continua imediato e autenticado pelo PostgreSQL. Quando a resposta tem
`job=null`, os intervalos seguintes passam a 1 s, 5 s e 10 s (limitados
ao prazo da requisição), sem nova consulta no instante do vencimento.
Para a espera padrão de 15 s, há no máximo **três claims SQL** em vez de
cinco (40% menos leituras ociosas nesse fluxo); em 20 s, quatro em vez de
seis. A próxima requisição volta a consultar imediatamente. Não existe
cache de grants, jobs, tokens nem novo executor, DO ou fila; um claim só
retorna trabalho efetivamente concedido pela função SQL canônica.

**Limite da métrica:** quando a configuração ativa usa o transporte
HTTPS autorizado ao Supabase, a economia é de operações no PostgreSQL
sem passagem por Hyperdrive; não atribuir esses 40% a redução da franquia
Hyperdrive sem medição de rota. A prontidão e o consumo global precisam
continuar sendo medidos separadamente.
