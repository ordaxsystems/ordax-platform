# Product Store → D1 migration map

Source baseline: current `main` D1 Forge Store port.
Source contract: `control-plane/cloudflare/src/product_postgres_store.ts` (48 RPC specs; source blob `19394bc0c4bb00ee44f8fd64d0bcbe9a9e019bca`).
Proposal source: `control-plane/supabase/proposals/project_workspace_resource_authority_v1.sql` (blob `0efe0278b2ae609db9aa8cfb8ffa5f7669ac0535`).

The final-definition column is the last chronological migration in the checked-in migration sequence that defines that exact RPC name. Later migrations may alter dependency tables, helper predicates, indexes, constraints, grants or capability ceilings without redefining the RPC. Those dependencies are listed below. The four Workspace Resource RPCs were proposal-only and are now ported in this branch; they intentionally remain part of the 48-operation target.

## RPC-by-RPC final definition inventory

| # | RPC | Last definition source | Slice |
|---:|---|---|---|
| 1 | `ordax_owner_project_onboarding_state_v1` | `20261113214943_owner_project_onboarding_authority_v1.sql` | **Ported in this slice** |
| 2 | `ordax_create_project_v1` | `20261007212000_trusted_actor_auth_eligibility_v1.sql` | **Ported in this slice** |
| 3 | `ordax_owner_create_project_device_binding_intent_v1` | `20261113235000_owner_project_device_binding_authority_v1.sql` | **Ported in this slice** |
| 4 | `ordax_device_read_project_binding_intents_v1` | `20261113235000_owner_project_device_binding_authority_v1.sql` | **Ported in this slice** |
| 5 | `ordax_device_confirm_project_binding_v1` | `20261208000100_project_workspace_capability_ceiling_v1.sql` | **Ported in this slice** |
| 6 | `ordax_owner_create_github_authorization_challenge_v1` | `20261113223950_owner_github_installation_authority_v1.sql` | **Ported in this slice** |
| 7 | `ordax_owner_begin_github_authorization_completion_v1` | `20261113223950_owner_github_installation_authority_v1.sql` | **Ported in this slice** |
| 8 | `ordax_owner_complete_github_authorization_v1` | `20261113223950_owner_github_installation_authority_v1.sql` | **Ported in this slice** |
| 9 | `ordax_owner_read_github_repository_candidates_v1` | `20261113223950_owner_github_installation_authority_v1.sql` | **Ported in this slice** |
| 10 | `ordax_owner_select_github_repository_v1` | `20261114004000_github_user_authorization_revocation_v1.sql` | **Ported in this slice** |
| 11 | `ordax_apply_github_authority_revocation_v2` | `20261114004000_github_user_authorization_revocation_v1.sql` | **Ported in this slice** |
| 12 | `ordax_approve_project_workspace_resource_v1` | `proposals/project_workspace_resource_authority_v1.sql` | **Ported in this slice** |
| 13 | `ordax_commit_project_workspace_resource_v1` | `proposals/project_workspace_resource_authority_v1.sql` |  **Ported in this slice** |
| 14 | `ordax_revoke_project_workspace_resource_v1` | `proposals/project_workspace_resource_authority_v1.sql` |  **Ported in this slice** |
| 15 | `ordax_verify_project_workspace_resource_v1` | `proposals/project_workspace_resource_authority_v1.sql` |  **Ported in this slice** |
| 16 | `ordax_forge_read_authorization_v1` | `20261107133613_forge_read_authorization_v1.sql` | **Ported in this slice** |
| 17 | `ordax_enqueue_product_action_v1` | `20261119221101_product_device_attested_capacity_v1.sql` | **Ported in this slice** |
| 18 | `ordax_claim_product_action_v1` | `20261119221101_product_device_attested_capacity_v1.sql` | **Ported in this slice** |
| 19 | `ordax_authenticated_claim_product_action_v1` | `20261121031500_product_authenticated_claim_v1.sql` | **Ported in this slice** |
| 20 | `ordax_authenticated_start_product_action_v1` | `20261121041000_product_authenticated_start_v1.sql` | **Ported in this slice** |
| 21 | `ordax_authenticated_renew_product_action_lease_v1` | `20261121071000_product_authenticated_lease_progress_v1.sql` | **Ported in this slice** |
| 22 | `ordax_authenticated_progress_product_action_v1` | `20261121071000_product_authenticated_lease_progress_v1.sql` | **Ported in this slice** |
| 23 | `ordax_report_product_action_v1` | `20261020154500_product_orphaned_running_lease_recovery_v1.sql` | **Ported in this slice** |
| 24 | `ordax_authenticated_report_product_action_v1` | `20261121070000_product_authenticated_report_v1.sql` | **Ported in this slice** |
| 25 | `ordax_get_product_action_v1` | `20261122060457_product_action_space_status_projection_v1.sql` | **Ported in this slice** |
| 26 | `ordax_list_product_mcp_recent_actions_v1` | `20261120084000_product_mcp_recent_actions_v1.sql` | **Ported in this slice** |
| 27 | `ordax_replace_remote_grant_group_v1` | `20261007212500_product_owner_auth_eligibility_v1.sql` | **Ported in this slice** |
| 28 | `ordax_revoke_remote_grant_group_v1` | `20261007185000_product_grant_groups_v2.sql` | **Ported in this slice** |
| 29 | `ordax_owner_mcp_devices_v1` | `20261104040000_owner_product_device_retirement_v1.sql` | **Ported in this slice** |
| 30 | `ordax_owner_mcp_remote_authority_v1` | `20261016063000_owner_mcp_grant_authority_v1.sql` | **Ported in this slice** |
| 31 | `ordax_revoke_owner_product_device_v1` | `20261130195000_owner_mcp_device_revoke_v2.sql` | **Ported in this slice** |
| 32 | `ordax_replace_owner_mcp_grant_group_v1` | `20261130190000_owner_dev_full_computer_blender_v1.sql` | **Ported in this slice** |
| 33 | `ordax_revoke_owner_mcp_grant_group_v1` | `20261016063000_owner_mcp_grant_authority_v1.sql` | **Ported in this slice** |
| 34 | `ordax_bind_central_conversation_v1` | `20261007213500_central_durable_conversation_binding_v1.sql` | **Ported in this slice** |
| 35 | `ordax_verify_central_conversation_v1` | `20261007213500_central_durable_conversation_binding_v1.sql` | **Ported in this slice** |
| 36 | `ordax_revoke_central_conversation_v1` | `20261007213500_central_durable_conversation_binding_v1.sql` | **Ported in this slice** |
| 37 | `ordax_list_product_targets_v1` | `20261208110000_product_target_metadata_projection_v1.sql` | **Ported in this slice** |
| 38 | `ordax_record_product_heartbeat_v1` | `20261208100000_product_heartbeat_rpc_canonical_v1.sql` | **Ported in this slice** |
| 39 | `ordax_authenticated_product_heartbeat_v1` | `20261208100000_product_heartbeat_rpc_canonical_v1.sql` | **Ported in this slice** |
| 40 | `ordax_authenticated_product_heartbeat_v2` | `20261208100000_product_heartbeat_rpc_canonical_v1.sql` | **Ported in this slice** |
| 41 | `ordax_record_product_capacity_v1` | `20261119221101_product_device_attested_capacity_v1.sql` | **Ported in this slice** |
| 42 | `ordax_record_product_presence_v1` | `20261208100000_product_heartbeat_rpc_canonical_v1.sql` | **Ported in this slice** |
| 43 | `ordax_record_product_mcp_usage_v1` | `20261022071118_ordax_product_mcp_usage_meter_v1.sql` | **Ported in this slice** |
| 44 | `ordax_get_product_mcp_usage_v1` | `20261022201500_product_mcp_usage_self_read_v1.sql` | **Ported in this slice** |
| 45 | `ordax_prune_product_mcp_usage_v1` | `20261022071118_ordax_product_mcp_usage_meter_v1.sql` | **Ported in this slice** |
| 46 | `ordax_enroll_product_device_v1` | `20261007212500_product_owner_auth_eligibility_v1.sql` | **Ported in this slice** |
| 47 | `ordax_identify_product_device_v1` | `20261007154000_product_device_identity_v1.sql` | **Ported in this slice** |
| 48 | `ordax_authenticate_product_device_v1` | `20261007154000_product_device_identity_v1.sql` | **Ported in this slice** |

## Dependency groups and chronological hardening

- **Identity and trusted actor eligibility:** `20261007192500_subject_authorization_ssot_v1.sql`, `20261007212000_trusted_actor_auth_eligibility_v1.sql`, and repair `20261016041134_repair_trusted_actor_auth_eligibility_v1.sql`. The trusted-actor predicate joins `auth.users` with `ordax_accounts` and requires non-deleted, non-anonymous, confirmed, not-banned account state. D1's `product_owners` row is only the verified JWT `(issuer, subject)` projection. Until the eligibility projection is replaced by a verified equivalent, the current `product_owner_auth_eligibility` row remains an additional fail-closed gate.
- **Space/Project authority:** `20261007193000_space_authority_v1.sql`, `20261007193500_project_authority_v1.sql`, `20261007192500_subject_authorization_ssot_v1.sql`, `20261113214943_owner_project_onboarding_authority_v1.sql`, and the trusted-actor repair above. Space owner or active admin membership is required; Project creation requires an active Space.
- **GitHub installation and revocation (ported in this branch):** `20261113223950_owner_github_installation_authority_v1.sql`, `20261114002500_github_authority_revocation_webhook_v1.sql`, and `20261114004000_github_user_authorization_revocation_v1.sql`. The D1 slice reuses the canonical server OAuth/PKCE and signed-webhook handlers, persists only server-verified candidates, revalidates revocation markers at Project selection, and atomically cascades signed provider removals.
- **Project↔Device binding:** `20261113235000_owner_project_device_binding_authority_v1.sql`, followed by capability ceiling refinements in `20261119205000_blender_project_binding_capability_ceiling_v1.sql`, `20261120063000_browser_project_binding_capability_ceiling_v1.sql`, `20261121093125_project_artifact_read_capability_v1.sql`, `20261124015000_project_local_service_read_capability_v1.sql`, and `20261208000100_project_workspace_capability_ceiling_v1.sql`. Intent creation, read, and confirmation are a two-party flow; intent consumption, Project lock ordering, repository revalidation, one-active-binding uniqueness and capability ceiling must remain atomic.
- **Workspace Resources (ported in this branch):** the four functions were defined in `control-plane/supabase/proposals/project_workspace_resource_authority_v1.sql` and are ported by migration `0011_project_workspace_resource_authority.sql` plus `dev/project_workspace_resource_d1_store.ts` and `dev/project_workspace_resource_d1_routes.ts`. They depend on trusted Owner eligibility, Space/Project access, active OAuth consent, existing Product grant/capability, and revocation of the parent grant invalidating resource verification. The migration remains DEV-only and is not applied to the remote D1 registry.
- **Action lifecycle and fencing:** initial queue in `20261007150000_product_remote_authority_v1.sql`; device identity `20261007154000_product_device_identity_v1.sql`; client/grant isolation `20261007203000_product_client_grant_isolation_v1.sql`; action status scoping `20261007204500_product_client_scoped_action_status_v1.sql`; result digest `20261016053000_product_action_edge_verified_result_digest_v1.sql`; runtime provenance `20261016113000_product_action_runtime_provenance_v1.sql`; queued expiry and orphaned lease recovery `20261020091500_product_action_queued_expiration_v1.sql` / `20261020154500_product_orphaned_running_lease_recovery_v1.sql`; concurrency, grant revalidation and revocation terminalization `20261113070000_product_action_concurrent_claim_v1.sql`, `20261117150000_product_action_grant_revalidation_v1.sql`, `20261117164000_product_queued_revocation_terminal_v1.sql`; admission/capacity/fencing `20261119212342` through `20261119221101`; recent receipts `20261120084000_product_mcp_recent_actions_v1.sql`; authenticated claim/start/report/lease/progress `20261121031500`, `20261121041000`, `20261121070000`, `20261121071000`; final status projection `20261122060457_product_action_space_status_projection_v1.sql`. Atomic wrappers `ordax_report_product_action_atomic_v1` and `ordax_start_product_action_atomic_v1` are separate helpers, not additional members of the 48-RPC list.
- **Grant/device authority:** `20261007184500_product_capability_contract_v2.sql`, `20261007185000_product_grant_groups_v2.sql`, `20261007212500_product_owner_auth_eligibility_v1.sql`, `20261016063000_owner_mcp_grant_authority_v1.sql`, `20261104005500_owner_mcp_device_inventory_v1.sql`, `20261104040000_owner_product_device_retirement_v1.sql`, `20261130190000_owner_dev_full_computer_blender_v1.sql`, and `20261130195000_owner_mcp_device_revoke_v2.sql`.
- **Central session binding:** `20261007213500_central_durable_conversation_binding_v1.sql`, with device/session attestation and selection refinements in `20261015133000_central_device_attested_session_v1.sql`, `20261021032000_central_session_operational_device_selection_v1.sql`, `20261021183531_orchestrator_read_authorization_v1.sql`, `20261028145500_owner_central_session_targets_v1.sql`, `20261028145600_central_owner_device_selection_v1.sql`, `20261104024500_central_attested_session_reconnect_v1.sql`, `20261113085000_central_session_sliding_binding_v1.sql`, `20261113085500_central_session_activity_lease_v1.sql`, `20261113151500_central_session_persistent_binding_v1.sql`, and `20261117132500_central_confirm_revocation_revalidation_v1.sql`.
- **Heartbeat and target discovery:** initial presence/target migrations `20261022014630_product_presence_freshness_v1.sql`, `20261015193000_product_mcp_target_discovery_grant_v1.sql`, `20261015194500_product_mcp_target_discovery_auto_v1.sql`, `20261101204500_product_mcp_target_discovery_idempotent_v1.sql`, then target/runtime identity `20261207090000_product_target_runtime_identity_v1.sql`, desktop session/instance `20261207230000_product_desktop_session_attestation_v1.sql` and `20261207230440_product_target_desktop_instance_v1.sql`, canonical heartbeat overloads `20261208100000_product_heartbeat_rpc_canonical_v1.sql`, and target metadata `20261208110000_product_target_metadata_projection_v1.sql`. `20261208114046_product_heartbeat_rpc_overload_cleanup_v1.sql` drops only the four ambiguous later overloads; it does not redefine the canonical functions.
- **Usage metering:** `20261022071118_ordax_product_mcp_usage_meter_v1.sql` and `20261022201500_product_mcp_usage_self_read_v1.sql`.

## Published implementation in this branch

- Migration `0007_project_onboarding.sql`: adds Space kind, Project detail (creator/kind/metadata) and GitHub connection projection.
- `dev/project_onboarding_d1_store.ts`: ports RPCs #1 and #2. Project creation rechecks active Space and Owner/admin authority in the same D1 batch as the Project/detail writes. Onboarding read reproduces the Space/Project next-state projection.
- DEV routes: `POST /v3/owner/projects/onboarding` and `POST /v3/owner/projects`. They use `authenticateProductRequest` + `authorizeProductOwnerIdentity`; the Owner subject is derived only from verified JWT claims. The MCP route still requires signed OAuth `client_id`; no 401 bypass was added.
- Eligibility remains fail-closed via the existing account-status projection. No identity table/bootstrap was added. No GitHub connection or Product grant is created by Project onboarding.
- Workspace Resource authority (#12–15) is ported through migration `0011_project_workspace_resource_authority.sql` and the DEV-only D1 store/routes; the proposal source is not an applied PostgreSQL migration.
- Owner grant/device administration (#29–33) is ported through the canonical Owner handler with D1 persistence in `dev/owner_grant_admin_d1_routes.ts`; the signed Owner JWT boundary, strict request schema and registered grant profiles are reused without duplicating authorization.
- Generic grant-group RPCs (#27–28) are implemented by `replaceRemoteGrantGroupD1` and `revokeRemoteGrantGroupD1` in `dev/product_d1_action_store.ts`. Replacement rechecks Owner eligibility and Device/Space/Project authority, enforces the Project capability ceiling, atomically revokes the prior matching profile and inserts the new capability set. The baseline D1 `client_id NOT NULL` constraint is preserved with an internal reserved sentinel for the canonical nullable identity; accepted client IDs cannot collide with it. No new public route is mounted because the canonical PostgreSQL RPCs were storage boundaries, not public endpoints. Central conversation sessions (#34–36) are implemented by `bindProductCentralConversationD1`, `verifyProductCentralConversationD1` and `revokeProductCentralConversationD1` in `dev/product_d1_central_session_store.ts`, backed by migration `0012_central_conversation_bindings.sql`. Only the SHA-256 of the provider correlation marker is stored, never the marker itself. Bind and verify require the Owner to stay eligible (fail-closed) and a live `product-mcp` read grant for the exact client, device and scope, within 30 minutes; exact replay is idempotent. Revocation is never blocked by the eligibility gate, so the system can always revoke. These are trusted-server operations only: no model-facing route and no public HTTP route is mounted. The D1 source adapter is deliberately not imported by the shared DEV Worker. PostgreSQL's `ordax_central_attestation_executor` (`NOLOGIN`, `NOINHERIT`, `NOBYPASSRLS`) has no D1 role analogue; therefore bind/revoke remain dormant storage methods and must not be wired into the shared Worker. Before activation, create an isolated trusted attestor Worker/service with a separate D1 binding and independently verified Central host attestation. The full current Runtime challenge protocol (OAuth-derived per-client marker, server-side target/Owner selection, two-minute challenge, exact device-token poll/confirm, thirty-minute binding, reconnect/lease/revocation revalidation) is a separate parity scope and is not yet ported. See `docs/product_central_session_d1_port_plan.md`; do not mount the endpoint until its acceptance gates pass. Product heartbeat, presence and capacity (#37–42): targets are listed by `listCanonicalProductTargetsD1` in `dev/product_d1_action_store.ts` (no DEV route: the canonical wrapper has no caller); the heartbeat is served by `handleDeviceHeartbeat` in `dev/forge-mcp-d1-dev.mjs` (`POST /v3/device/transport/heartbeat`), mirroring the canonical transport's `heartbeatAuthenticated`. No new migration: presence, the six-minute capacity clock and the manifest digest already live in `0001`/`0002`/`0005`. Behavioural coverage is in `control-plane/tests/product_d1_device_heartbeat.test.mts` (11 tests), the first test to drive the DEV worker's `fetch` against an in-memory D1. D1 adaptations: offline heartbeats preserve `last_seen_at_ms` (PostgreSQL clears it; pinned by `tests/test_cloudflare_d1_development_mcp.py`); a shape-valid Desktop attestation is stored as-is (PostgreSQL nulls attestations older than 60 minutes or more than five minutes in the future; login enforcement still applies the ten-minute `desktopSessionFresh` window); target `connected` requires a public OAuth client and listing does not auto-create the `product.target.read` grant (run `ensureProductMcpTargetDiscoveryD1` first); devices owned by another user appear under an active grant; 200-device limit (`product_target_limit_exceeded`); the unauthenticated `#38` entry point has no DEV route (the DEV ingress is authenticated-only, like the canonical transport).
- All 48 Product Store RPCs are now ported in this branch.


## Project↔Device binding slice (DEV only)

Migration `0008_project_device_binding.sql` evolves the existing D1 binding table without rewriting baseline `0001`: it preserves existing rows, assigns stable binding IDs, records `local_project_ref`, renames the capabilities JSON field to the canonical `allowed_capabilities`, and adds the partial one-active-binding index. Historical rows retain a NULL local reference because that opaque local catalog ID cannot be reconstructed from D1 data. Space-device rows retain a NULL grant actor when the original D1 schema did not record who granted access; only the recoverable creation timestamp is backfilled. New writes require an explicit grant actor and update timestamp. Pending intents have a five-minute maximum and a partial unique pending key.

`dev/project_device_binding_d1_store.ts` implements the three RPCs. Owner intent creation derives identity from the verified Supabase JWT, preserves the existing fail-closed account eligibility projection, checks active Device ownership, Space admin authority and exactly one active GitHub repository, then serializes on the Project row while superseding any pending intent. Device reads and confirmations require the active Device token. Confirmation serializes on the Project row, revalidates Owner eligibility, active Device ownership, Project/Space authority and the exact GitHub connection, and writes Space-device and Project-binding projections atomically. It uses the final capability ceiling from `20261208000100_project_workspace_capability_ceiling_v1.sql`; it creates no Product grant.

DEV routes:
- `POST /v3/owner/projects/device-binding-intents`
- `POST /v3/device/transport/project-binding-intents`
- `POST /v3/device/transport/project-binding-confirm`

These routes are DEV-only. No D1 remote migration or Worker redeploy is implied by the source change.


## Forge read authorization slice (DEV only)

`0009_forge_read_authorization.sql` adds indexes for the complete action fence and the existing `forge-app-read` grant projection. `dev/forge_read_authorization_d1_store.ts` ports `ordax_forge_read_authorization_v1` as a read-only operation. It derives Owner, client and grant only from the active action row and D1 grant/consent records; the caller supplies only the enrolled Device token and complete execution fence. It rechecks Owner eligibility, live OAuth consent/client status, active Device ownership, grant profile/capability/access mode, running status and both lease/operation expiry clocks. The authorization expiry is bounded by the lease, action expiry, grant expiry and five-minute maximum.

DEV route: `POST /v3/device/transport/forge-read-authorization`.

This is RPC #16 only; it does not enqueue work, create grants, accept client-supplied Owner/client IDs, or change the public read-only MCP tool surface.


## GitHub authorization and revocation (DEV only)

Migration `0010_github_authority.sql` adds the challenge/candidate ledger, verified connection metadata, provider revocation markers, signed delivery receipts and cascade-delivery audit keys. It evolves the D1 `product_project_connections` projection with installation/account/default-branch/access/metadata fields and enforces one active GitHub connection per Project.

`dev/github_authority_d1_store.ts` ports RPCs #6–#11: `ordax_owner_create_github_authorization_challenge_v1`, `ordax_owner_begin_github_authorization_completion_v1`, `ordax_owner_complete_github_authorization_v1`, `ordax_owner_read_github_repository_candidates_v1`, `ordax_owner_select_github_repository_v1`, and `ordax_apply_github_authority_revocation_v2`.

The DEV adapter reuses the canonical server modules `src/product_owner_github_authorization.ts` and `src/product_github_webhook.ts` rather than copying their trust logic. These shared verifier modules are persistence-agnostic; the PostgreSQL adapter lives separately in `src/product_github_postgres_adapter.ts` and is imported only by the canonical Worker. The DEV Worker injects D1 persistence and does not bundle a PostgreSQL driver/RPC adapter. OAuth code exchange, PKCE state validation, GitHub `/user`, installation/repository enumeration, raw-body HMAC-SHA256, event normalization and retry semantics remain in the shared server handlers. D1 receives only server-verified GitHub user/candidate values or normalized signed webhook authority. The Owner endpoints require the verified primary Owner session; delegated MCP clients cannot start or complete authorization. Selection rechecks challenge/Project/Space authority, candidate identity and revocations at the Project serialization point. Webhook delivery processing is idempotent and cascades connection revocation to bindings, grants, pending intents and nonterminal actions atomically.

DEV routes: `POST /v3/owner/github/authorization-challenges`, `POST /v3/owner/github/authorization-completions`, `GET /v3/owner/github/repository-candidates`, `POST /v3/owner/github/repository-selections`, and `POST /v3/github/webhook`.

Webhook ingress remains disabled unless `PRODUCT_GITHUB_APP_WEBHOOK_ENABLED=enabled` and a valid Cloudflare secret are configured. OAuth endpoints fail closed until the GitHub App client ID, client secret, PKCE secret and install URL are configured. No secret values are committed.

## Workspace Resource authority slice (DEV only)

Migration `0011_project_workspace_resource_authority.sql` adds the lab authority, resource binding and Owner intent tables (intent TTL five minutes, binding TTL at most 24 hours). `dev/project_workspace_resource_d1_store.ts` ports RPCs #12–15: approve, commit, revoke and verify. Approval upserts the lab authority with `binding_id = intent_id` and writes a five-minute intent; commit binds the resource for at most one hour, capped by the parent grant `valid_until`, and consumes the intent in the same D1 batch.  Verification is read-only and internal to the Device proof route; revocation needs no live consent or grant. Project access is Space admin/owner membership plus an active Project owned by that Owner; Owner eligibility stays fail-closed. Adaptação D1: `ordax_workspace_owner_intents.resource_id` não tem UNIQUE (a proposta tem); a re-aprovação cria um segundo intent para o mesmo resource, o que um UNIQUE rejeitaria.

DEV routes: `POST /v3/owner/workspace-resources/approvals`, `DELETE /v3/owner/workspace-resources/{resourceId}?client_id=...`, `POST /v3/device/transport/workspace-confirm` and `POST /v3/device/transport/workspace-proof`.

These routes are DEV-only. No D1 remote migration or Worker redeploy is implied by the source change.

## Product action lifecycle slice (DEV only)

The authenticated action lifecycle (#17-26) is wired to D1 through two HTTP adapters over one shared store. dev/product_action_d1_routes.ts provides Owner administration routes behind the primary Owner JWT; dev/product_d1_mcp_action_routes.ts provides the signed Product OAuth enqueue/status/history boundary and reuses the canonical attested-device action policy.

Authenticated routes:
- POST /v3/owner/actions: Owner enqueue with exact client, target, capability, payload, idempotency and expiry fields.
- GET /v3/owner/actions/{requestId}?client_kind=...&client_id=...: Owner-scoped receipt read.
- GET /v3/owner/actions/recent?client_id=...&device_id=...&pending_only=...&limit=...: Owner-scoped recent history.
- POST /v3/mcp/actions, GET /v3/mcp/actions/{requestId}, and GET /v3/mcp/actions/recent: signed Product OAuth action, receipt and history boundary using the canonical MCP policy.
- POST /v3/device/transport/claim, /start, /lease, /progress, /report: enrolled Runtime token authentication and full request/effect/attempt/lease/epoch/agent/boot fencing.

The D1 enqueue adapters do not emit the PostgreSQL advisory device-wake signal; DEV Runtime delivery relies on its authenticated claim/poll loop. The D1 worker's unauthenticated MCP tools remain aggregate/read-only diagnostics. No remote D1 migration, Worker deployment or production route change is implied.


## Product MCP usage meter slice (DEV only)

Migration `0013_product_mcp_usage_meter.sql` adds `product_mcp_usage_monthly` and `product_mcp_usage_dedup`; the dedup primary key has no tool name, matching the canonical meter (a replay with another tool returns `recorded=false` with that tool's count).

`dev/product_d1_mcp_usage_store.ts` implements RPCs #43-45. Recording requires an eligible Owner (fail-closed) and an active public `product-mcp` consent for the exact client; replayed fingerprints are not counted twice. The self-read returns the current and previous month, newest month first.

DEV route: `GET /v3/product/usage`, behind a verified Supabase product JWT. No HTTP route exists for recording or pruning: recording has no live caller in DEV, and pruning runs via `ctx.waitUntil` after a self-read. D1 adaptations: shadow-only meter gate plus a key of at least 32 characters; no `FOR SHARE` lock, so concurrent recorders may read a count one behind the winner; `db.batch()` is the transactional boundary.

Tests: `control-plane/tests/product_d1_mcp_usage.test.mts` (19 tests).

This route is DEV-only. No D1 remote migration or Worker redeploy is implied by the source change.

## Product device enrollment and identity slice (DEV only)

Migration `0014_product_device_identity.sql` folds the canonical device credential table into `product_devices` (`0001` already stores `token_sha256` UNIQUE and `machine_binding_sha256`): it adds the partial UNIQUE index on `machine_binding_sha256` and the enrollment window columns (`enrollment_window_started_at_ms`, `enrollment_count`). There is no `device_public_id` column - `device_id` is the public identifier - and revocation in D1 is the device `state`, with no `revoked_at` per credential

`dev/product_d1_device_identity_store.ts` implements RPCs #46-48: `enrollProductDeviceD1`, `identifyProductDeviceD1` and `authenticateProductDeviceD1`. Enrollment keeps the old eligibility gate fail-closed, validates exactly like the canonical function, replays by machine binding with a one-hour window and a limit of 10 enrollments, and adopts a device whose owner is NULL (the canonical replay does not reject  a NULL owner, and the D1 CHECK requires an owner for any state other than `pending_owner`).

DEV route: `POST /v3/device/setup`, behind a verified Supabase product JWT for enrollment; identify uses the device token header. `product_owner_auth_ineligible` maps to 403 (a deliberate adaptation the canonical handler has no mapping for it).

D1 adaptations: no advisory lock and no `FOR UPDATE`, so the 10-per-hour limit is exact only for sequential enrollments; `device_credential_missing` stays in the result type for contract compatibility but cannot occur in the D1 layout, where the credential lives on the device row.

Tests: `control-plane/tests/product_d1_device_identity.test.mts` (23 tests), including the post-CI fixes - the enroll auth failure now returns `error(auth.status, auth.error)` (the previous `auth.response` did not exist and fell through to 404), the `insertDevice` helper seeds the device owner, and the unknown-token worker test sends a well-formed 32-character token (the previous 31-character token was rejected as `device_auth_required` before lookup).

This route is DEV-only. No D1 remote migration or Worker redeploy is implied by the source change.
