# Forge MCP — Cloudflare D1 development Worker

This is an **isolated development-only MCP** used while the operational data layer is being moved to Cloudflare D1.

## Runtime

- Worker: `forge-mcp-d1-dev`
- Entry point: `dev/forge-mcp-d1-dev.mjs`
- Wrangler config: `wrangler.d1-dev.toml`
- D1 binding: `DB` → `ordax-product-state`
- Public development endpoint: `https://forge-mcp-d1-dev.ordaxsystems.workers.dev/mcp`
- Health endpoint: `https://forge-mcp-d1-dev.ordaxsystems.workers.dev/health`

This Worker has no PostgreSQL or Hyperdrive dependency. Current DEV code still verifies user/client identity through Supabase Auth (issuer, audience and JWKS); this is a known migration gap, not the target architecture. The approved target defers user authentication during development and uses technical/dev identity. Do not treat this DEV Worker as ready for production until that identity boundary and the remaining parity gates are implemented. Its public MCP tool surface remains read-only: status, device inventory, recent action receipts (redacted fields only), and schema inventory.

The unauthenticated MCP endpoint exposes aggregate reads only; it has no model-facing tool that enqueues or executes a computer action. Device Runtime HTTP transport is separate and requires `x-ordax-device-id` plus `x-ordax-device-token`, hashed and checked inside D1.

The token-authenticated transport accepts heartbeat, claim, start, lease renewal, progress and terminal report operations. Each action mutation is fenced by request/effect/attempt/lease/execution-epoch/agent-instance/boot identity and revalidates the device credential and live grant in D1. The transport does not create grants or enqueue jobs. Forge operations are exposed only at the authenticated DEV endpoint `/v3/forge/rpc`. The JWT-verified `(issuer, subject)` is projected into `product_owners`; the signed `client_id` must exist in `product_oauth_clients` and have active `product-mcp` consent in `product_client_consents`. No native Owner login or independent identity bootstrap exists. Missing Owner/client/consent rows fail closed.

## D1 schema

`d1-dev/migrations/0001_product_state.sql` is the checked-in baseline for a fresh development D1 database. It was exported from the existing `ordax-product-state` schema. Cloudflare's internal `_cf_KV` and SQLite internal tables are intentionally excluded.

`d1-dev/migrations/0002_product_action_capacity_attestation.sql` adds the separate timestamp used to expire Runtime capacity attestations. Apply it exactly once to an existing D1 database before deploying a Worker version that reads or writes `remote_capacity_reported_at_ms`.

The existing D1 database is currently the development store; its existing test records are not reseeded by this worker or migration. Heartbeats are accepted only for devices in `pending_owner` or `active` state whose `token_sha256` matches the supplied device token.

The Runtime may coalesce identical presence writes for five minutes, while online capacity is refreshed independently and expires after six minutes. Offline heartbeats must not renew either online last-seen time or capacity attestation.


`0003_product_owner_auth_eligibility.sql` adds the D1 predicates corresponding to trusted Owner eligibility and live OAuth-client deletion state. Missing or incomplete eligibility rows remain fail-closed. The action lifecycle mutations are mounted only behind a verified primary Owner JWT, signed Product OAuth or enrolled Device credentials, and Owner grant issuance/revocation reuses the canonical Owner JWT boundary with D1 persistence.

`0004_owner_grant_and_client_projection.sql` adds the canonical Space-member admin boundary, OAuth client metadata, and consent scopes used by Owner grant administration and authority projections. The D1 schema history is tracked by Wrangler's native `d1_migrations` table; the existing `0001` baseline was registered as already present before applying `0002` and `0003`.

`0005_product_target_discovery_projection.sql` adds an independent capability-manifest digest and an explicit OAuth client type. Target discovery only auto-grants read access to active, eligible Owners using an explicitly public OAuth client; unknown client types remain denied.

The action lifecycle storage remains in dev/product_d1_action_store.ts. Its Owner and signed Product OAuth DEV HTTP adapters are mounted by the D1 Worker; the unauthenticated MCP diagnostic tools remain read-only. Production source and deployment remain isolated.

## Relationship to production

This does **not** replace the current canonical `ordax-mcp` Worker or move `mcp.ordax.com.br`. Production deployment remains untouched until the complete D1 data adapter, device transport, Forge operations, and end-to-end checks are ported. This separation prevents an incomplete D1 adapter from taking down the installed Runtime.

## Local deploy

Use the account's existing Cloudflare CLI workflow with `wrangler.d1-dev.toml`. Do not deploy with `wrangler.mcp.toml`; that remains the current production target during this migration.


## Forge gateway on D1 (DEV only)

`d1-dev/migrations/0006_forge_gateway.sql` adds the Forge instance registry, per-client binding and action receipt tables. `dev/forge_d1_store.ts` ports the 12 operations: registration, presence, resolve, list, select, prune, enqueue, claim, start, renew, report and get. Idempotency is unique per `(owner_user_id, client_id, idempotency_key)`; claims use atomic D1 batches with attempt/lease/agent/boot fencing; expired leases are recovered or terminalized according to execution state. Catalogs retain the 128-entry ceiling.

The authenticated JSON dispatcher is `POST /v3/forge/rpc`; identity is taken only from the verified bearer JWT and never from request payload fields. The public `/mcp` diagnostic surface remains read-only. This route and schema are DEV-only and do not change the canonical Worker.


## Owner onboarding and Project creation (DEV only)

`0007_project_onboarding.sql` adds the D1 Project detail and GitHub-connection projections used by the first Store slice. `dev/project_onboarding_d1_store.ts` ports the exact Owner onboarding-state read and Project creation behavior from `ordax_owner_project_onboarding_state_v1` and `ordax_create_project_v1`.

The DEV-only `POST /v3/owner/projects/onboarding` and `POST /v3/owner/projects` routes verify the Supabase Auth JWT (signature, issuer, audience, expiry and role) and derive the Owner subject from that verified identity. Request bodies cannot select an Owner. The existing eligibility projection is still required fail-closed (non-anonymous, confirmed, not deleted/banned, account exists); it is not an identity provider and is not removed in this slice. Project creation repeats the active-Space and Owner/admin predicate in the same D1 batch as the Project/detail writes. No GitHub connection or Product grant is created by Project onboarding.


## 48-RPC Store migration inventory

The canonical inventory is the 48 entries in `product_postgres_store.ts`'s `RPC_SPECS`. The matrix in `product_store_d1_port_map.md` records the last chronological migration definition found for each RPC, separates the four Workspace Resource functions, ported from the proposal source, and groups the shared schema/authority dependencies. This is a source-to-D1 port map, not a claim that all 48 operations are already implemented in D1.

Published Store slices currently port 31 of the 48 Product Store RPCs: Owner onboarding/Project creation (#1-2), Project-Device binding (#3-5), GitHub authorization and signed revocation (#6-11), Workspace Resource authority (#12-15), fenced Forge read authorization (#16), action lifecycle (#17-26), and Owner grant/device administration (#29-33). The other 17 RPCs remain pending: generic grant-group operations (#27-28), central sessions, heartbeat, usage, target discovery and device enrollment/identity.

## Project↔Device binding (DEV only)

Migration `0008_project_device_binding.sql` adds the canonical binding identity, local Project catalog reference, capability ceiling and partial active-binding uniqueness while preserving existing D1 binding rows. Historical rows receive a stable binding ID but keep a NULL local reference; the opaque Runtime catalog ID is not inferred. Historical Space-device rows keep a NULL grant actor because the prior D1 schema did not record it; the recoverable creation timestamp is backfilled. New Space-device writes require a grant actor and update timestamp. The migration also adds pending Owner→Device intents with a strict five-minute maximum and one pending intent per Project/Device.

`dev/project_device_binding_d1_store.ts` ports `ordax_owner_create_project_device_binding_intent_v1`, `ordax_device_read_project_binding_intents_v1` and `ordax_device_confirm_project_binding_v1`. Owner intent creation authenticates with Supabase Auth and keeps the old eligibility projection fail-closed. Device read and confirmation require the enrolled active Device token. The Project row is the serialization point; confirmation revalidates eligibility, Device ownership, Space admin authority and the exact active GitHub repository. The final capability ceiling is the one from `20261208000100_project_workspace_capability_ceiling_v1.sql`. Binding is not a Product grant and never inserts grant rows.

DEV-only routes:
- `POST /v3/owner/projects/device-binding-intents`
- `POST /v3/device/transport/project-binding-intents`
- `POST /v3/device/transport/project-binding-confirm`

Do not apply this migration to remote D1 or redeploy the DEV Worker until the complete Store port and end-to-end parity checks are ready.


## Forge read authorization (DEV only)

`0009_forge_read_authorization.sql` adds lookup indexes for the canonical Forge read action fence and `forge-app-read` Product grant. `dev/forge_read_authorization_d1_store.ts` ports `ordax_forge_read_authorization_v1` as a read-only D1 operation. The `POST /v3/device/transport/forge-read-authorization` route authenticates the enrolled Device token and accepts only the full request/effect/attempt/lease/epoch/agent/boot fence. Owner, OAuth client and grant identity are derived exclusively from the matching running action and D1 authority rows; client-supplied identity fields are rejected. It revalidates fail-closed Owner eligibility, live OAuth consent/client status, active Device ownership, grant profile/capability/access mode, lease and action expiry, and caps authorization at five minutes. It does not create grants or enqueue actions.


## GitHub authorization and revocation (DEV only)

Migration `0010_github_authority.sql` adds the Owner challenge and verified repository candidate ledgers, provider revocation markers and signed delivery receipts. It extends the Project GitHub connection projection with verified installation/account/repository metadata and enforces one active GitHub connection per Project.

`dev/github_authority_d1_routes.ts` deliberately reuses the canonical server handlers in `src/product_owner_github_authorization.ts` and `src/product_github_webhook.ts`. Their provider-verification logic is persistence-agnostic; the PostgreSQL implementation is isolated in `src/product_github_postgres_adapter.ts`, which only the canonical Worker imports. The shared verifier modules use type-only Store contracts, and the DEV Worker injects D1 persistence, so no PostgreSQL driver or RPC adapter enters the DEV bundle. The existing Owner handler validates the Supabase Auth primary Owner session, creates a short-lived nonce-backed state and PKCE challenge, exchanges the OAuth code server-to-server, calls GitHub `/user`, lists the authenticated user's installations and repositories, validates account/repository boundaries, then persists only those server-verified candidates. The browser supplies only the OAuth code/state and a repository ID from the stored candidate list; it cannot supply GitHub user, installation or repository authority. Repository selection rechecks the verified challenge, Owner eligibility, Project/Space admin authority, candidate and all user/installation/repository revocations.

The webhook handler verifies HMAC-SHA256 over the raw request body before parsing it, validates the delivery ID/event, normalizes only provider IDs from signed events, and returns failure rather than acknowledging a destructive event if D1 persistence fails. D1 delivery processing is idempotent and atomically revokes the affected Project connection, active Device bindings, Product grants, pending binding intents and nonterminal actions. Per-row delivery IDs preserve exact aggregate counts for replay receipts.

DEV routes: `POST /v3/owner/github/authorization-challenges`, `POST /v3/owner/github/authorization-completions`, `GET /v3/owner/github/repository-candidates`, `POST /v3/owner/github/repository-selections`, and `POST /v3/github/webhook`.

GitHub OAuth routes remain unavailable until `PRODUCT_GITHUB_APP_CLIENT_ID`, `PRODUCT_GITHUB_APP_CLIENT_SECRET`, `PRODUCT_GITHUB_APP_PKCE_SECRET` and `PRODUCT_GITHUB_APP_INSTALL_URL` are configured as Worker variables/secrets. Webhook ingress is hidden unless `PRODUCT_GITHUB_APP_WEBHOOK_ENABLED=enabled` and `PRODUCT_GITHUB_APP_WEBHOOK_SECRET` are configured. No secret values are committed.

## Workspace Resource authority (DEV only)

Migration `0011_project_workspace_resource_authority.sql` adds the Owner/client/lab authority, workspace resource binding and Owner intent tables. `dev/project_workspace_resource_d1_store.ts` ports `ordax_approve_project_workspace_resource_v1`, `ordax_commit_project_workspace_resource_v1`, `ordax_revoke_project_workspace_resource_v1` and `ordax_verify_project_workspace_resource_v1` (RPCs #12–15). Owner approval creates the authority and a five-minute intent; the Device commit binds the resource for at most one hour, capped by the parent grant's `valid_until`, and consumes the intent atomically in the same D1 batch. Verification is a read-only internal operation used by the Device proof route; it has no route of its own. Revocation revokes intents and bindings through the lab authority and does not require a live consent or grant. Project access is Space admin/owner membership plus an active Project owned by that Owner; Owner eligibility stays fail-closed. Adaptação D1: `ordax_workspace_owner_intents.resource_id` não tem UNIQUE (a proposta tem); a re-aprovação cria um segundo intent para o mesmo resource, o que um UNIQUE rejeitaria.

DEV-only routes:
- `POST /v3/owner/workspace-resources/approvals`
 - `DELETE /v3/owner/workspace-resources/{resourceId}?client_id=...`
 - `POST /v3/device/transport/workspace-confirm`
 - `POST /v3/device/transport/workspace-proof`

 Do not apply this migration to remote D1 or redeploy the DEV Worker until the complete Store port and end-to-end parity checks are ready.
 


The action lifecycle (#17-26) is now mounted through authenticated DEV routes. dev/product_action_d1_routes.ts exposes Owner enqueue, status and recent-history routes behind the primary Owner JWT; dev/product_d1_mcp_action_routes.ts exposes the signed Product OAuth action boundary and reuses the canonical attested-device policy. Both adapters share the same D1 store. Runtime claim/start/lease/progress/report remain on the separate enrolled-device-token transport with full execution fencing. The diagnostic MCP tools remain read-only; these authenticated HTTP routes are not anonymous MCP tools. DEV enqueue does not send the PostgreSQL advisory wake signal, so the Runtime claim/poll loop is the delivery path. No remote migration or deploy is implied.
## Owner grant and device administration (DEV only)

`dev/owner_grant_admin_d1_routes.ts` injects the existing D1 Owner grant/device stores into the canonical `src/product_owner_grant_admin.ts`. The shared handler remains responsible for signed Supabase Owner JWT verification, pinned first-party Owner identity, strict request parsing, registered grant profiles and public response validation; the adapter replaces only persistence. It does not create a parallel Owner identity or duplicate authorization logic.

DEV-only routes:
- `GET /v3/owner/devices`
- `DELETE /v3/owner/devices/:device_id`
- `GET /v3/owner/remote-authority?device_id=...`
- `POST /v3/owner/remote-grant-groups`
- `DELETE /v3/owner/remote-grant-groups/:group_id?client_id=...`

The adapter uses the existing `listOwnerMcpDevicesD1`, `listOwnerMcpRemoteAuthorityD1`, `replaceOwnerMcpGrantGroupD1`, `revokeOwnerMcpGrantGroupD1` and `revokeOwnerProductDeviceD1` functions in `product_d1_action_store.ts`. It converts the canonical validated ISO expiry into the D1 millisecond representation. Owner eligibility and active OAuth consent remain fail-closed; project grants still require active Space admin authority, executable Space-device access and the active Project binding capability ceiling. Device revocation atomically revokes its grant groups, retires the device and clears online presence.

This slice uses the existing D1 schema from `0001` and `0004`; no new migration is required. The DEV Worker public MCP tool surface remains read-only, and production Worker/Hyperdrive are untouched.
