## O que muda

Nova meta-tool `forge_instances_prune` no gateway Forge (`mcp.ordax.com.br`), última peça do P0 de expansão do MCP (health, watch, restart, prune).

- **SQL** — nova migration `20261208041000_forge_mcp_instances_prune_v1.sql`:
  - `public.ordax_prune_forge_mcp_instances_v1(owner, client, instance_id, older_than_seconds)`: dois modos exclusivos — um `instance_id` ou `older_than_seconds` (3600–31536000 s). Remoção é **soft revoke** (`revoked_at`), nunca `DELETE`.
  - Nunca poda: a instância vinculada a este cliente (`forge_instance_prune_bound`), uma instância viva na janela de 75 s/15 s (`forge_instance_prune_online`), uma instância com actions `queued`/`leased`/`running` não expiradas deste cliente (`forge_instance_prune_pending_actions`), instância inexistente, revogada ou de outra conta (`forge_instance_prune_not_found`, sem vazar existência cross-account).
  - Modo em lote: mais antigas primeiro, no máximo 32 candidatas por chamada (mesmo teto da listagem), com `truncated` quando há mais. Resposta: `{ok, bound_instance_id, pruned[], skipped[{instance_id, reason}], pruned_count, truncated}`.
  - Mesmas travas de autorização de list/select (trusted actor + OAuth client autorizado) e `revoke all` para os roles públicos.
  - Dispatcher `ordax_forge_http_rpc_v1` redefinido com a operação `mcp_instances_prune` (payload com 1–2 chaves, só `instance_id`/`older_than_seconds`, nunca as duas); demais operações intactas.
- **Gateway** — `forge_app_adapter.ts`: tool `forge_instances_prune` (meta-tool, `destructiveHint:true`, `idempotentHint:false`), na `tools/list` e no `META_NAMES` (não entra no catálogo do App). Handler antes do gate de resolução/offline — podar instância obsoleta tem que funcionar mesmo sem instância viva vinculada — e sem enqueue: chama o store direto, como list/select. Validação de argumentos no gateway antes de qualquer chamada ao store.
- **Store/RPC** — `pruneForgeMcpInstances` em `forge_mcp_store.ts` (caminho Postgres direto) e `pruneInstances` em `forge_supabase_rpc.ts` (operação `mcp_instances_prune`, só envia as chaves presentes).
- **Só Owner**: a tool só opera sobre as instâncias da própria conta autenticada — a identidade (`owner_user_id`/`client_id`) vem do JWT, nunca do input, e o SQL rejeita qualquer outro dono/cliente. Não há grant profile novo: meta-tools do adapter não usam o sistema de grant profiles do `mcp_http.ts` (mesmo modelo de `forge_instance_select`, que também é escrita).

## Testes (PC, Node 24.22.2)

- `forge_mcp_instances_prune_sql.test.mts` (novo, PGlite): validação dos dois modos, bound/online/pending/not-found, autorização, soft revoke, lote com skips, dispatcher via `ordax_forge_http_rpc_v1` (operação válida, payload inválido e operação desconhecida).
- `forge_mcp_instances_prune_adapter.test.mts` (novo): prune sem resolução de instância e sem enqueue, recusa do SQL surfacing, 9 casos de input inválido sem tocar no store, transporte HTTPS com operação/payload exatos.
- `forge_app_adapter.test.mts`: lista de meta-tools atualizada (3 pontos) + `forge_instances_prune` rejeitada no validador de catálogo do App.
- Rodada: `forge_mcp_instances_prune_sql + forge_mcp_instances_prune_adapter + forge_app_adapter` = **37/37 pass**; `forge_mcp_instance_selection_sql + product_mcp_surface_revision` = **3/3 pass** (sem regressão nas vizinhas).

## Pendente (fora deste PR)

- Merge + deploy do gateway (a tool só aparece no catálogo após o deploy; a migration precisa ser aplicada no Supabase).
- Não há Runtime envolvido: prune é gateway + SQL, sem DevAgent.
- Sem grant do dono envolvido: a autorização é a do OAuth da própria conta, como list/select.
