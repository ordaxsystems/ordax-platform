# Product Central Session: D1 port plan

Status: design and parity gates only. This document does not authorize a D1 migration, route activation, deployment, or production authority change.

## Scope and source of truth

The D1 port must reproduce the current device-attested Product Central session protocol, not merely the generic conversation-binding RPCs #34–#36.

Canonical Platform source:
- `control-plane/cloudflare/src/product_central_device_session.ts`
- `control-plane/cloudflare/src/product_central_device_session_store.ts`
- `control-plane/supabase/migrations/20261015133000_central_device_attested_session_v1.sql`
- Subsequent canonical refinements: operational device selection, Owner selection, reconnect, sliding/persistent binding, and confirmation-time revocation revalidation migrations listed in `product_store_d1_port_map.md`.

Runtime counterpart:
- `ordax_dev_agent/product_central_session.py` in `ordaxsystems/ordax-runtime`.
- Runtime polls the canonical device endpoint with its existing device credential, then confirms the exact server-issued challenge. It does not choose the device or hold a second credential.

The current D1 branch already has:
- `0012_central_conversation_bindings.sql` and `product_d1_central_session_store.ts` for the generic bind/verify/revoke storage boundary.
- Device identity in `product_devices`, including `token_sha256` and active/revoked state.
- Product grants, consent/client projections, heartbeat/presence, capacity, and target metadata in the preceding D1 migrations.

Those pieces are necessary but are not, by themselves, a port of the canonical challenge protocol.

## Required end-to-end contract

1. **MCP admission and marker derivation**
   - Authenticate the signed Product OAuth client and derive Owner + exact `client_id` from verified claims.
   - Follow the current vendor-neutral admission contract: derive the stable per-client correlation marker `product-mcp-v1:<client_id>`.
   - Do not trust model arguments, provider `_meta`, a caller-supplied device ID, or an unsigned client identity.
   - Hash the marker before persistence. Never persist or log the raw marker.

2. **Server-side target selection and challenge opening**
   - Revalidate Owner eligibility, public OAuth client status, active consent, and the exact active Product-MCP grant.
   - Select the target from canonical eligibility facts, never from request/model input.
   - Preserve the canonical behavior for zero, one, and multiple eligible devices, including Owner selection when target resolution is ambiguous or an explicit Owner choice is pending.
   - Challenge lifetime is two minutes; the resulting binding lifetime is thirty minutes, with canonical renewal/reconnect behavior.
   - Enforce one pending challenge per Owner + client + marker digest. D1 concurrency must be serialized with a unique constraint and transactional conditional writes; do not emulate PostgreSQL advisory locks with an unsafe read-then-write sequence.

3. **Device poll**
   - Expose only the exact device transport endpoint and method used by Runtime.
   - Validate canonical device UUID and bounded device-token syntax; hash the raw token in memory.
   - Authenticate the hash against the active device row and return only a pending challenge belonging to that exact device.
   - Expire stale challenges before selecting a pending one. Never return Owner, grant, marker, or other device data.

4. **Device confirmation**
   - Accept only the canonical challenge UUID field; reject extra fields.
   - Recheck the exact active device credential, challenge ownership, challenge state/expiry, Owner eligibility, consent, and the current exact-client device grant at the transaction boundary.
   - Confirmation is idempotent for the same challenge/device. A different device, revoked grant, expired challenge, revoked binding, or target mismatch fails closed.
   - Atomically mark the challenge confirmed and create/renew the existing durable binding. Do not call the generic privileged bind/revoke adapter or broaden its authority.
   - Binding itself grants no capability. Every later action/read still checks its own live capability grant.

5. **Resolve**
   - Resolve only by verified Owner + exact signed client ID + marker digest.
   - Require an active, unexpired binding and revalidate the current exact-client device grant and Owner eligibility on every resolution.
   - Return only the bound device and bounded correlation receipt fields; never expose hashes or credentials.

6. **Owner selection and lifecycle parity**
   - Port the current Owner target inspection, pending selection listing, exact challenge selection, and optional Development target preference only after their source SQL and D1 projections are reconciled.
   - Preserve current heartbeat/runtime readiness gates, single-device preflight, reconnect semantics, sliding lease behavior, and confirmation-time revocation checks. Do not silently replace these with a simpler active-device test.

## Security boundary and rollout

- Keep `product_d1_central_session_store.ts` (generic #34–#36) dormant and unimported by the shared DEV Worker.
- Do not mount `/v3/product/device/central-session` until the complete challenge/poll/confirm/resolve path is implemented and tested against the current Runtime client contract.
- No generic bind/revoke endpoint, model-facing tool, or public route may be added.
- Do not create a D1 analogue of the PostgreSQL `ordax_central_attestation_executor` by placing a secret in the shared Worker. The canonical Runtime's device-token proof is the constrained attestation mechanism; the generic privileged role remains separate.
- Keep the D1 migration DEV-only. Do not apply remote D1 migrations, change secrets, deploy a Worker, or change Supabase authority as part of this source port.

## Required tests before any route is mounted

- Schema checks: pending uniqueness, valid state transitions, challenge and binding expiry, foreign-key cleanup, and indexes.
- Admission tests: invalid/unsigned OAuth identity, wrong client kind, ineligible Owner, inactive consent/client, and model-supplied device IDs never influence selection.
- Selection tests: zero/one/multiple eligible targets, Owner-selected target, stale heartbeat, offline Runtime, revoked grant, and target change between open and confirm.
- Device tests: wrong token/device, revoked/inactive device, oversized/malformed requests, extra confirmation fields, expired/unknown challenge, and no credential leakage.
- Concurrency tests: duplicate opens, simultaneous confirmations, replay, and revocation racing confirmation.
- Resolve tests: exact Owner/client/digest match, expiry, revoked binding, Owner ineligibility, and grant revocation after confirmation.
- Runtime contract tests: the existing Runtime client can poll and confirm without changing its protocol; HTTP errors and receipts remain compatible.
- Worker isolation tests: no route or module import until every preceding gate passes; no route is reachable from the shared Worker by default.

## Exit criteria

The D1 port is ready for an isolated DEV route only when all required behavior above has parity tests, the full control-plane suite passes, and the Worker bundle proves it contains no PostgreSQL driver. Route activation, remote migration, and deployment remain separate explicit release gates.
