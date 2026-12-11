import { authenticateProductRequest, authorizeProductOwnerIdentity, type ProductAuthEnv } from "./product_auth.ts";
import {
  approveProjectWorkspaceResource,
  listOwnerMcpRemoteAuthority,
  listOwnerMcpDevices,
  revokeOwnerProductDevice,
  replaceOwnerMcpGrantGroup,
  revokeOwnerMcpGrantGroup,
  revokeProjectWorkspaceResource,
  ProductPostgresError,
  type ProductPostgresEnv,
} from "./product_postgres_store.ts";
import {
  ownerMcpGrantProfile,
  SPACE_SCOPED_OWNER_GRANT_PROFILES,
} from "./product_owner_grant_profiles.ts";
import { scheduleProductDeviceWake } from "./product_device_wake.ts";
import {
  inspectOwnerCentralSessionTargets,
  listOwnerCentralSelections,
  selectOwnerCentralDevice,
  getOwnerCentralDevTarget,
  setOwnerCentralDevTarget,
} from "./product_central_device_session_store.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";
import { readBoundedJsonObject } from "./request_json.ts";
import { hasExactQueryParameters } from "./request_query.ts";
import { canonicalOwnerWorkspaceApproval } from "./project_workspace_issue_contract.ts";

type Env = ProductAuthEnv & ProductPostgresEnv & {
  CENTRAL_OWNER_TARGET_PREFLIGHT_ENABLED?: string;
  CENTRAL_OWNER_SELECTION_ENABLED?: string;
};
type Json = Record<string, unknown>;
const ROOT = "/v3/owner/remote-authority";
export const PRODUCT_OWNER_MCP_DEVICES_PATH = "/v3/owner/devices";
export const PRODUCT_OWNER_CENTRAL_SESSION_TARGETS_PATH = "/v3/owner/central-session-targets";
export const PRODUCT_OWNER_CENTRAL_SESSION_SELECTIONS_PATH = "/v3/owner/central-session-selections";
export const PRODUCT_OWNER_CENTRAL_DEV_TARGET_PATH = "/v3/owner/central-dev-target";
const GROUPS = "/v3/owner/remote-grant-groups";
const WORKSPACE_RESOURCES = "/v3/owner/workspace-resources/";
const WORKSPACE_APPROVALS = WORKSPACE_RESOURCES + "approvals";
const RESOURCE_ID_RE = /^resource_[A-Za-z0-9_-]{8,160}$/;
const CLIENT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PROFILE_KEY_RE = /^[a-z][a-z0-9._-]{1,79}$/;

const json = (body: unknown, status = 200) => Response.json(body, {
  status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
});

/** Strict shape parser only. Ownership comes from the already authenticated
 * Owner session and is checked by the canonical PostgreSQL RPC.
 */
export function parseOwnerWorkspaceResourceRevocation(
  url: URL,
): { clientId: string; resourceId: string } | null {
  if (!url.pathname.startsWith(WORKSPACE_RESOURCES)) return null;
  const resourceId = url.pathname.slice(WORKSPACE_RESOURCES.length);
  const clientId = url.searchParams.get("client_id") ?? "";
  if (!RESOURCE_ID_RE.test(resourceId) || !isCanonicalUuid(clientId)
      || !hasExactQueryParameters(url, ["client_id"]))
    return null;
  return { clientId, resourceId };
}

async function owner(request: Request, env: Env): Promise<string | Response> {
  const identity = authorizeProductOwnerIdentity(
    await authenticateProductRequest(request, env), env,
  );
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  return identity.ownerUserId;
}

function failure(error: unknown, unavailableError = "product_postgres_unavailable"): Response {
  if (error instanceof ProductPostgresError) return json({ ok: false, error: error.code }, error.status);
  return json({ ok: false, error: unavailableError }, 503);
}

// Owner's authenticated selection is distinct from OAuth authorization.
// A stale/ambiguous ticket is a state conflict, not a permission denial;
// retain fail-closed 403 for missing consent or revoked grant.
function ownerCentralSelectionStatus(result: { ok: boolean; error?: string }): number {
  if (result.ok === true) return 200;
  switch (result.error) {
    case "owner_central_selection_invalid": return 400;
    case "owner_central_selection_not_found": return 404;
    case "owner_central_selection_not_pending":
    case "owner_central_selection_ambiguous":
    case "central_session_target_mismatch":
    case "central_device_runtime_not_ready": return 409;
    default: return 403;
  }
}

// SQL is the authority for Owner and client eligibility, but its JSON value
// is NOT the public HTTP schema. Project only the fields the first-party
// Account bridge consumes. Never reflect new internal SQL columns or errors.
function ownerRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const OWNER_CENTRAL_PUBLIC_ERRORS = new Set([
  "owner_central_client_not_consented",
  "owner_auth_ineligible",
  "owner_central_targets_invalid",
  "owner_central_selection_invalid",
  "owner_central_selection_not_found",
  "owner_central_selection_not_pending",
  "owner_central_selection_ambiguous",
  "central_session_target_mismatch",
  "central_device_runtime_not_ready",
  "central_device_grant_revoked",
  "owner_dev_target_invalid",
  "owner_dev_target_not_development",
]);

function ownerCentralError(raw: unknown, kind: "targets" | "selections"): Response | null {
  if (!ownerRecord(raw) || raw.ok !== false) return null;
  if (typeof raw.error !== "string" || !OWNER_CENTRAL_PUBLIC_ERRORS.has(raw.error)) {
    return json({ ok: false, error: "owner_central_response_unavailable" }, 503);
  }
  const error = raw.error;
  return json({ ok: false, error },
    kind === "targets" ? 403 : ownerCentralSelectionStatus({ ok: false, error }));
}

function validOwnerDate(value: unknown): value is string {
  return typeof value === "string" && value.length <= 64
    && Number.isFinite(Date.parse(value));
}

function ownerCentralTargetsResponse(raw: unknown, clientId: string): Response {
  const failure = ownerCentralError(raw, "targets");
  if (failure) return failure;
  if (!ownerRecord(raw) || raw.ok !== true || raw.client_id !== clientId
      || !Array.isArray(raw.targets)
      || !Number.isSafeInteger(raw.eligible_device_count)
      || (raw.eligible_device_count as number) < 0
      || (raw.eligible_device_count as number) > 25
      || raw.targets.length !== raw.eligible_device_count
      || raw.attested !== false || raw.dispatch_authorized !== false
      || raw.owner_choice_performed !== false) {
    return json({ ok: false, error: "owner_central_targets_response_invalid" }, 502);
  }
  const expectedState = raw.targets.length === 0 ? "no_action_grant"
    : raw.targets.length === 1 ? "single_granted_target" : "owner_selection_required";
  if (raw.state !== expectedState) {
    return json({ ok: false, error: "owner_central_targets_response_invalid" }, 502);
  }
  const ids = new Set<string>();
  const targets: { device_id: string; reported_online: boolean; runtime_ready: boolean }[] = [];
  for (const value of raw.targets) {
    if (!ownerRecord(value) || !isCanonicalUuid(value.device_id)
        || typeof value.reported_online !== "boolean"
        || typeof value.runtime_ready !== "boolean"
        || ids.has(value.device_id)) {
      return json({ ok: false, error: "owner_central_targets_response_invalid" }, 502);
    }
    ids.add(value.device_id);
    targets.push({
      device_id: value.device_id, reported_online: value.reported_online,
      runtime_ready: value.runtime_ready,
    });
  }
  return json({
    ok: true, client_id: clientId, state: expectedState,
    eligible_device_count: targets.length, targets,
    attested: false, dispatch_authorized: false, owner_choice_performed: false,
  });
}

function ownerCentralSelectionsResponse(raw: unknown): Response {
  const failure = ownerCentralError(raw, "selections");
  if (failure) return failure;
  if (!ownerRecord(raw) || raw.ok !== true || !Array.isArray(raw.pending_selections)
      || !Number.isSafeInteger(raw.count) || (raw.count as number) < 0
      || (raw.count as number) > 25 || raw.pending_selections.length !== raw.count
      || raw.attested !== false || raw.dispatch_authorized !== false) {
    return json({ ok: false, error: "owner_central_selections_response_invalid" }, 502);
  }
  const ids = new Set<string>();
  const pending: { challenge_id: string; created_at: string; expires_at: string }[] = [];
  for (const value of raw.pending_selections) {
    if (!ownerRecord(value) || !isCanonicalUuid(value.challenge_id)
        || ids.has(value.challenge_id) || !validOwnerDate(value.created_at)
        || !validOwnerDate(value.expires_at)) {
      return json({ ok: false, error: "owner_central_selections_response_invalid" }, 502);
    }
    ids.add(value.challenge_id);
    pending.push({
      challenge_id: value.challenge_id,
      created_at: value.created_at, expires_at: value.expires_at,
    });
  }
  return json({
    ok: true, count: pending.length, pending_selections: pending,
    attested: false, dispatch_authorized: false,
  });
}

function optionalUuid(value: unknown): string | null | undefined {
  // null is the *explicit* unscoped choice. Empty/omitted form fields are
  // not permission to create a device-wide grant.
  if (value === null) return null;
  if (typeof value !== "string" || !isCanonicalUuid(value)) return undefined;
  return value;
}

function validUntil(value: unknown): string | null | undefined {
  // An unbounded grant must be intentional. Never interpret a blank expiry
  // input or omitted field as an explicit request for no expiration.
  if (value === null) return null;
  if (typeof value !== "string" || value.length > 64) return undefined;
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp) || timestamp <= Date.now()
      || timestamp > Date.now() + 365 * 24 * 60 * 60 * 1000) return undefined;
  return new Date(timestamp).toISOString();
}

export async function handleProductOwnerGrantAdmin(
  request: Request, env: Env,
  deps: {
    inspectCentralTargets?: typeof inspectOwnerCentralSessionTargets;
    listSelections?: typeof listOwnerCentralSelections;
    selectDevice?: typeof selectOwnerCentralDevice;
    getDevTarget?: typeof getOwnerCentralDevTarget;
    setDevTarget?: typeof setOwnerCentralDevTarget;
    signalWake?: typeof scheduleProductDeviceWake;
    scheduleWake?: (wake: Promise<void>) => void;
    allowSpaceScopedGrants?: boolean;
    replaceGrantGroup?: typeof replaceOwnerMcpGrantGroup;
    listAuthority?: typeof listOwnerMcpRemoteAuthority;
    revokeGrantGroup?: typeof revokeOwnerMcpGrantGroup;
    listDevices?: typeof listOwnerMcpDevices;
    revokeDevice?: typeof revokeOwnerProductDevice;
    unavailableError?: string;
  } = {},
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== ROOT && url.pathname !== PRODUCT_OWNER_MCP_DEVICES_PATH
      && url.pathname !== PRODUCT_OWNER_CENTRAL_SESSION_TARGETS_PATH
      && url.pathname !== PRODUCT_OWNER_CENTRAL_SESSION_SELECTIONS_PATH
      && url.pathname !== PRODUCT_OWNER_CENTRAL_DEV_TARGET_PATH
      && !url.pathname.startsWith(PRODUCT_OWNER_MCP_DEVICES_PATH + "/")
      && !url.pathname.startsWith(GROUPS) && !url.pathname.startsWith(WORKSPACE_RESOURCES))
    return json({ ok: false, error: "not_found" }, 404);

  const ownerId = await owner(request, env);
  if (ownerId instanceof Response) return ownerId;

  try {
    if (url.pathname === PRODUCT_OWNER_CENTRAL_DEV_TARGET_PATH) {
      // This setting is a DEV routing preference only. All operations still
      // require current OAuth consent, grant and Runtime-attested session.
      if (env.CENTRAL_OWNER_SELECTION_ENABLED !== "enabled")
        return json({ ok: false, error: "not_found" }, 404);
      if (request.method === "GET") {
        if (!hasExactQueryParameters(url, ["client_id"]))
          return json({ ok: false, error: "owner_dev_target_invalid" }, 400);
        const clientId = (url.searchParams.get("client_id") ?? "").toLowerCase();
        if (!CLIENT_ID_RE.test(clientId))
          return json({ ok: false, error: "owner_dev_target_invalid" }, 400);
        const result = await (deps.getDevTarget ?? getOwnerCentralDevTarget)(env, {
          ownerUserId: ownerId, clientId,
        });
        if (result.ok === false) return ownerCentralError(result, "selections")
          ?? json({ ok: false, error: "owner_dev_target_response_invalid" }, 502);
        const state = result.state;
        const deviceId = result.device_id;
        if (result.ok !== true || !["none","preferred","inactive"].includes(state ?? "")
            || (state === "none" ? deviceId !== null : !isCanonicalUuid(deviceId)))
          return json({ ok: false, error: "owner_dev_target_response_invalid" }, 502);
        return json({ ok: true, state, device_id: deviceId });
      }
      if (request.method !== "PUT")
        return json({ ok: false, error: "method_not_allowed" }, 405);
      if (url.search !== "") return json({ ok: false, error: "owner_dev_target_invalid" }, 400);
      const mime = (request.headers.get("content-type") ?? "").split(";", 1)[0].trim().toLowerCase();
      if (mime !== "application/json")
        return json({ ok: false, error: "content_type_invalid" }, 415);
      const body = await readBoundedJsonObject(request, 1024);
      if (!body || Object.keys(body).length !== 2
          || Object.keys(body).some(key => !["client_id","device_id"].includes(key)))
        return json({ ok: false, error: "owner_dev_target_invalid" }, 400);
      const clientId = typeof body.client_id === "string" ? body.client_id.toLowerCase() : "";
      const deviceId = body.device_id === null ? null
        : typeof body.device_id === "string" ? body.device_id.toLowerCase() : "";
      if (!CLIENT_ID_RE.test(clientId) || (deviceId !== null && !isCanonicalUuid(deviceId)))
        return json({ ok: false, error: "owner_dev_target_invalid" }, 400);
      const result = await (deps.setDevTarget ?? setOwnerCentralDevTarget)(env, {
        ownerUserId: ownerId, clientId, deviceId,
      });
      if (result.ok === false) return ownerCentralError(result, "selections")
        ?? json({ ok: false, error: "owner_dev_target_response_invalid" }, 502);
      const state = deviceId === null ? "cleared" : "preferred";
      if (result.ok !== true || result.state !== state || result.device_id !== deviceId
          || result.attested !== false || result.dispatch_authorized !== false)
        return json({ ok: false, error: "owner_dev_target_response_invalid" }, 502);
      return json({ ok: true, state, device_id: deviceId,
        attested: false, dispatch_authorized: false });
    }
    if (url.pathname === PRODUCT_OWNER_CENTRAL_SESSION_SELECTIONS_PATH) {
      // Owner action is separately feature-gated from advisory target reads.
      // The signed Owner session never conveys an implicit action grant.
      if (env.CENTRAL_OWNER_SELECTION_ENABLED !== "enabled")
        return json({ ok: false, error: "not_found" }, 404);
      if (request.method === "GET") {
        if (!hasExactQueryParameters(url, ["client_id"]))
          return json({ ok: false, error: "owner_central_selection_invalid" }, 400);
        const clientId = (url.searchParams.get("client_id") ?? "").toLowerCase();
        if (!CLIENT_ID_RE.test(clientId))
          return json({ ok: false, error: "owner_central_selection_invalid" }, 400);
        const result = await (deps.listSelections ?? listOwnerCentralSelections)(env, {
          ownerUserId: ownerId, clientId,
        });
        return ownerCentralSelectionsResponse(result);
      }
      if (request.method !== "POST")
        return json({ ok: false, error: "method_not_allowed" }, 405);
      if (url.search !== "")
        return json({ ok: false, error: "owner_central_selection_invalid" }, 400);
      const mime = (request.headers.get("content-type") ?? "").split(";", 1)[0].trim().toLowerCase();
      if (mime !== "application/json")
        return json({ ok: false, error: "content_type_invalid" }, 415);
      const body = await readBoundedJsonObject(request, 1024);
      if (!body || Object.keys(body).length !== 3
          || Object.keys(body).some(key => !["client_id","challenge_id","device_id"].includes(key)))
        return json({ ok: false, error: "owner_central_selection_invalid" }, 400);
      const clientId = typeof body.client_id === "string" ? body.client_id.toLowerCase() : "";
      const challengeId = typeof body.challenge_id === "string" ? body.challenge_id.toLowerCase() : "";
      const deviceId = typeof body.device_id === "string" ? body.device_id.toLowerCase() : "";
      if (!CLIENT_ID_RE.test(clientId) || !isCanonicalUuid(challengeId) || !isCanonicalUuid(deviceId))
        return json({ ok: false, error: "owner_central_selection_invalid" }, 400);
      const result = await (deps.selectDevice ?? selectOwnerCentralDevice)(env, {
        ownerUserId: ownerId, clientId, challengeId, deviceId,
      });
      if (result.ok === true) {
        // A committed selection is still only a pending Runtime challenge,
        // never a grant or an attested conversation binding. Validate the
        // canonical SQL receipt before signalling the exact chosen device.
        if (result.status !== "pending" || result.challenge_id !== challengeId
            || result.device_id !== deviceId || result.attested !== false
            || result.dispatch_authorized !== false
            || typeof result.expires_at !== "string"
            || !Number.isFinite(Date.parse(result.expires_at))
            || Date.parse(result.expires_at) <= Date.now()) {
          return json({ ok: false, error: "owner_central_selection_response_invalid" }, 502);
        }
        try {
          // Reuse the existing non-authoritative Product wake after PostgreSQL
          // accepted the Owner choice. Lost wake never retries selection or
          // implies that Runtime confirmed: its existing polling is fallback.
          await (deps.signalWake ?? scheduleProductDeviceWake)(
            env, deviceId, deps.scheduleWake,
          );
        } catch { /* SQL receipt remains pending; no duplicate Owner action */ }
      }
      if (result.ok === false) {
        return ownerCentralError(result, "selections")
          ?? json({ ok: false, error: "owner_central_selection_response_invalid" }, 502);
      }
      if (result.ok !== true) {
        return json({ ok: false, error: "owner_central_selection_response_invalid" }, 502);
      }
      // A SQL receipt is not a public response envelope. Keep the confirmed
      // ticket visible but discard SQL columns added in future migrations.
      return json({
        ok: true, status: "pending", device_id: deviceId,
        challenge_id: challengeId, expires_at: result.expires_at,
        attested: false, dispatch_authorized: false,
      });
    }
    if (url.pathname === PRODUCT_OWNER_CENTRAL_SESSION_TARGETS_PATH) {
      // Advisory-only Owner preflight: not a device selector, grant or dispatch.
      // Remain off until the read-only SQL authority is governed and deployed.
      if (env.CENTRAL_OWNER_TARGET_PREFLIGHT_ENABLED !== "enabled")
        return json({ ok: false, error: "not_found" }, 404);
      if (request.method !== "GET") return json({ ok: false, error: "method_not_allowed" }, 405);
      if (!hasExactQueryParameters(url, ["client_id"]))
        return json({ ok: false, error: "owner_central_targets_invalid" }, 400);
      const clientId = (url.searchParams.get("client_id") ?? "").toLowerCase();
      if (!CLIENT_ID_RE.test(clientId)) return json({ ok: false, error: "owner_central_targets_invalid" }, 400);
      const result = await (deps.inspectCentralTargets ?? inspectOwnerCentralSessionTargets)(env, {
        ownerUserId: ownerId, clientId,
      });
      return ownerCentralTargetsResponse(result, clientId);
    }
    if (url.pathname.startsWith(WORKSPACE_RESOURCES)) {
      // Owner consent cannot be issued just because the READ verifier gate is
      // enabled. This second gate remains OFF pending native picker E2E.
      if (url.pathname === WORKSPACE_APPROVALS) {
        if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled"
            || env.WORKSPACE_RESOURCE_ISSUANCE_ENABLED !== "enabled")
          return json({ ok: false, error: "not_found" }, 404);
        if (request.method !== "POST")
          return json({ ok: false, error: "method_not_allowed" }, 405);
        if (url.search.length !== 0)
          return json({ ok: false, error: "workspace_approval_invalid" }, 400);
        const body = await readBoundedJsonObject(request, 2048);
        const input = canonicalOwnerWorkspaceApproval(body);
        if (!input) return json({ ok: false, error: "workspace_approval_invalid" }, 400);
        // The Owner ID comes exclusively from the signed Product session
        // above; neither a body field nor opaque resourceId authenticates it.
        const approved = await approveProjectWorkspaceResource(env, {
          ownerUserId: ownerId, ...input,
        });
        return json({ ok: approved, approved }, approved ? 200 : 403);
      }
      // Disabled until governance-approved SQL migration and real picker
      // attestation. Explicitly signed Owner identity is already verified.
      if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled")
        return json({ ok: false, error: "not_found" }, 404);
      if (request.method !== "DELETE")
        return json({ ok: false, error: "method_not_allowed" }, 405);
      const input = parseOwnerWorkspaceResourceRevocation(url);
      if (!input)
        return json({ ok: false, error: "workspace_resource_invalid" }, 400);
      const revoked = await revokeProjectWorkspaceResource(env, {
        ownerUserId: ownerId, ...input,
      });
      return json({ ok: true, revoked });
    }

    if (url.pathname.startsWith(PRODUCT_OWNER_MCP_DEVICES_PATH + "/")) {
      // A signed-in Owner can revoke this exact computer at any time.
      // Platform atomically invalidates its credential and every app grant.
      if (request.method !== "DELETE")
        return json({ok:false,error:"method_not_allowed"},405);
      const deviceId = url.pathname.slice((PRODUCT_OWNER_MCP_DEVICES_PATH + "/").length);
      if (!isCanonicalUuid(deviceId) || url.search !== "" || request.body !== null)
        return json({ok:false,error:"owner_device_revoke_invalid"},400);
      const result = await (deps.revokeDevice ?? revokeOwnerProductDevice)(env,ownerId,deviceId);
      if (result.ok === true && result.revoked === true && result.device_id === deviceId)
        return json(result);
      if (result.ok !== false || typeof result.error !== "string")
        return json({ok:false,error:"owner_device_revoke_response_invalid"},502);
      const status:Record<string,number> = {
        owner_device_not_found:404,
        owner_auth_ineligible:403,
        owner_device_not_active:409,
      };
      return json({ok:false,error:result.error},status[result.error] ?? 403);
    }

    if (url.pathname === PRODUCT_OWNER_MCP_DEVICES_PATH) {
      if (request.method !== "GET") return json({ ok: false, error: "method_not_allowed" }, 405);
      // No client-selected device, owner id, scope or paging overrides.
      if (url.search !== "") return json({ ok: false, error: "owner_devices_invalid" }, 400);
      const result = await (deps.listDevices ?? listOwnerMcpDevices)(env, ownerId);
      if (result.ok === false) return json(result, 403);
      const rows = result.devices;
      if (result.ok !== true || result.schema !== "ordax.owner-mcp-devices/1"
          || !Array.isArray(rows) || rows.length > 200
          || result.count !== rows.length || new Set(rows.map(d => d?.device_id)).size !== rows.length
          || !rows.every(d => d && typeof d === "object" && isCanonicalUuid(d.device_id)
              && typeof d.name === "string" && d.name.length >= 1 && d.name.length <= 120
              && typeof d.kind === "string" && typeof d.channel === "string"
              && typeof d.state === "string" && typeof d.online === "boolean"
              && typeof d.runtime_ready === "boolean"
              && (d.last_seen_at === null || (typeof d.last_seen_at === "string"
                && Number.isFinite(Date.parse(d.last_seen_at)))))) {
        return json({ ok: false, error: "owner_devices_response_invalid" }, 502);
      }
      return json(result);
    }

    if (request.method === "GET" && url.pathname === ROOT) {
      const deviceId = (url.searchParams.get("device_id") ?? "").toLowerCase();
      if (!isCanonicalUuid(deviceId) || !hasExactQueryParameters(url, ["device_id"]))
        return json({ ok: false, error: "device_id_invalid" }, 400);
      const result = await (deps.listAuthority ?? listOwnerMcpRemoteAuthority)(env, ownerId, deviceId);
      return json(result, result.ok === false ? 403 : 200);
    }

    if (request.method === "POST" && url.pathname === GROUPS) {
      if (url.search !== "") return json({ ok: false, error: "owner_grant_invalid" }, 400);
      const body = await readBoundedJsonObject(request, 16 * 1024);
      // All scope/expiry fields must be explicitly present. A missing value
      // previously became null and could silently widen a scoped or expiring
      // request into a device-wide/unbounded Owner grant. Explicit JSON null
      // remains the supported way to choose an unscoped or unbounded grant.
      if (!body || Object.keys(body).sort().join(",")
          !== "client_id,device_id,profile_key,project_id,space_id,valid_until")
        return json({ ok: false, error: "owner_grant_invalid" }, 400);
      const clientId = typeof body.client_id === "string" ? body.client_id.toLowerCase() : "";
      const deviceId = typeof body.device_id === "string" ? body.device_id.toLowerCase() : "";
      const profileKey = typeof body.profile_key === "string" ? body.profile_key : "";
      const spaceId = optionalUuid(body.space_id);
      const projectId = optionalUuid(body.project_id);
      const until = validUntil(body.valid_until);
      const profile = ownerMcpGrantProfile(profileKey);
      if (!CLIENT_ID_RE.test(clientId) || !isCanonicalUuid(deviceId) || !PROFILE_KEY_RE.test(profileKey)
          || spaceId === undefined || projectId === undefined || until === undefined || !profile)
        return json({ ok: false, error: "owner_grant_invalid" }, 400);
      const isSpaceScope = spaceId !== null && projectId === null;
      if (profile.scope === "device" && projectId !== null)
        return json({ ok: false, error: "owner_grant_scope_invalid" }, 400);
      if (profile.scope === "project" && (spaceId === null || projectId === null))
        return json({ ok: false, error: "owner_grant_scope_invalid" }, 400);
      if (isSpaceScope && (!deps.allowSpaceScopedGrants
          || !SPACE_SCOPED_OWNER_GRANT_PROFILES.has(profileKey)))
        return json({ ok: false, error: "owner_grant_scope_invalid" }, 400);
      const result = await (deps.replaceGrantGroup ?? replaceOwnerMcpGrantGroup)(env, {
        ownerUserId: ownerId, deviceId, clientId, profileKey,
        spaceId, projectId, capabilities: profile.capabilities, validUntil: until,
      });
      const status = result.ok === true ? 200
        : ["product_mcp_oauth_consent_required", "product_owner_auth_ineligible", "owner_auth_ineligible"].includes(result.error ?? "") ? 403 : 400;
      return json(result, status);
    }

    if (request.method === "DELETE" && url.pathname.startsWith(GROUPS + "/")) {
      const groupId = url.pathname.slice((GROUPS + "/").length).toLowerCase();
      const clientId = (url.searchParams.get("client_id") ?? "").toLowerCase();
      if (!isCanonicalUuid(groupId) || !CLIENT_ID_RE.test(clientId)
          || !hasExactQueryParameters(url, ["client_id"]))
        return json({ ok: false, error: "owner_grant_revoke_invalid" }, 400);
      const result = await (deps.revokeGrantGroup ?? revokeOwnerMcpGrantGroup)(env, ownerId, clientId, groupId);
      const status = result.ok === true ? 200
        : ["product_owner_auth_ineligible", "owner_auth_ineligible"].includes(String(result.error)) ? 403
        : result.error === "remote_grant_group_not_found" ? 404 : 400;
      return json(result, status);
    }

    return json({ ok: false, error: "method_not_allowed" }, 405);
  } catch (error) {
    return failure(error, deps.unavailableError);
  }
}

export const PRODUCT_OWNER_REMOTE_AUTHORITY_PATH = ROOT;
export const PRODUCT_OWNER_REMOTE_GRANT_GROUPS_PATH = GROUPS;
