/**
 * DEV D1 routes for the project workspace resource authority (store #12-#15).
 * Owner approval/revocation and Device confirmation/proof over the D1 store
 * (./project_workspace_resource_d1_store.ts, migration 0011).
 *
 * The canonical handlers in ../src/product_owner_grant_admin.ts and
 * ../src/product_device_transport.ts call the PostgreSQL store directly and
 * are not injectable, so this module implements the same route contracts
 * against D1. The strict parsers are the canonical ones from
 * ../src/project_workspace_issue_contract.ts; the proof query parser and the
 * verifier response below mirror ../src/product_device_transport.ts exactly
 * (that module imports the PostgreSQL store and the device-wake Durable
 * Object graph, which must stay out of the D1 worker bundle).
 *
 * Order (canonical): unknown paths return null so the DEV dispatcher falls
 * through; known paths authenticate first (feature flags are never disclosed
 * to an unauthenticated caller), then the gates, then the body.
 */
import { authenticateProductRequest, authorizeProductOwnerIdentity, type ProductAuthEnv } from "../src/product_auth.ts";
import { canonicalDeviceWorkspaceConfirmation, canonicalOwnerWorkspaceApproval } from "../src/project_workspace_issue_contract.ts";
import { projectWorkspaceGrantProjection } from "../src/project_workspace_grant_contract.ts";
import { isCanonicalUuid } from "../src/product_remote_grant_contract.ts";
import { hasExactQueryParameters } from "../src/request_query.ts";
import { readBoundedJsonObject } from "../src/request_json.ts";
import {
  approveProjectWorkspaceResourceD1,
  commitProjectWorkspaceResourceD1,
  revokeProjectWorkspaceResourceD1,
  verifyProjectWorkspaceResourceD1,
  type WorkspaceResourceDB,
} from "./project_workspace_resource_d1_store.ts";
export type WorkspaceResourceD1Env = ProductAuthEnv & {
  DB: WorkspaceResourceDB;
  WORKSPACE_RESOURCE_VERIFIER_ENABLED?: string;
  WORKSPACE_RESOURCE_ISSUANCE_ENABLED?: string;
};
type Json = Record<string, unknown>;
const WORKSPACE_RESOURCES = "/v3/owner/workspace-resources/";
const WORKSPACE_APPROVALS = `${WORKSPACE_RESOURCES}approvals`;
const DEVICE_TRANSPORT = "/v3/device/transport";
const WORKSPACE_CONFIRM = `${DEVICE_TRANSPORT}/workspace-confirm`;
const WORKSPACE_PROOF = `${DEVICE_TRANSPORT}/workspace-proof`;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: {
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}
const isUuid = (value: unknown): value is string =>
  typeof value === "string" && UUID.test(value);
async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (item) => item.toString(16).padStart(2, "0")).join("");
}
function deviceCredentials(request: Request): { deviceId: string; rawToken: string } | null {
  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const rawToken = request.headers.get("x-ordax-device-token") ?? "";
  if (!isUuid(deviceId) || rawToken.length < 32 || rawToken.length > 512
      || /[\r\n]/.test(rawToken)) return null;
  return { deviceId, rawToken };
}
async function owner(request: Request, env: WorkspaceResourceD1Env): Promise<string | Response> {
  const identity = authorizeProductOwnerIdentity(
    await authenticateProductRequest(request, env),
    env,
  );
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  return identity.ownerUserId;
}
async function authenticateDevice(request: Request, db: WorkspaceResourceDB): Promise<{ ok: true; deviceId: string } | { ok: false; response: Response }> {
  const credentials = deviceCredentials(request);
  if (!credentials) return { ok: false, response: json({ ok: false, error: "device_auth_required" }, 401) };
  const row = await db.prepare(
    "SELECT device_id AS device_id, state AS state, token_sha256 AS token_sha256 FROM product_devices WHERE device_id=? LIMIT 1",
  ).bind(credentials.deviceId).first<{ device_id: string; state: string; token_sha256: string }>();
  if (!row || row.token_sha256 !== (await sha256Hex(credentials.rawToken)))
    return { ok: false, response: json({ ok: false, error: "device_auth_required" }, 401) };
  if (row.state !== "active")
    return { ok: false, response: json({ ok: false, error: "device_not_active" }, 401) };
  return { ok: true, deviceId: credentials.deviceId };
}
const RESOURCE_ID_RE = /^resource_[A-Za-z0-9_-]{8,160}$/;
function parseOwnerWorkspaceResourceRevocation(url: URL): { clientId: string; resourceId: string } | null {
  if (!url.pathname.startsWith(WORKSPACE_RESOURCES)) return null;
  const resourceId = url.pathname.slice(WORKSPACE_RESOURCES.length);
  const clientId = url.searchParams.get("client_id") ?? "";
  if (!RESOURCE_ID_RE.test(resourceId) || !isCanonicalUuid(clientId)
      || !hasExactQueryParameters(url, ["client_id"])) return null;
  return { clientId, resourceId };
}
export type DeviceWorkspaceProofQuery = Readonly<{
  ownerUserId: string;
  actorId: string;
  clientId: string;
  labProjectId: string;
  workspaceSessionId: string;
  deviceId: string;
  resourceId: string;
}>;
const RESOURCE_ID = /^resource_[A-Za-z0-9_-]{8,160}$/;
const LAB_ID = /^[A-Za-z0-9_-]{1,180}$/;
const WORKSPACE_PROOF_KEYS = new Set([
  "owner_user_id", "actor_id", "client_id", "lab_project_id",
  "workspace_session_id", "resource_id",
]);
const VERIFIED_GRANT_KEYS = new Set([
  "grant_id", "owner_user_id", "space_id", "project_id",
  "lab_project_id", "actor_id", "client_id", "workspace_session_id",
  "device_id", "resource_id", "allowed_actions", "issued_by",
  "issued_at", "valid_until", "revoked_at", "active",
]);
export function canonicalDeviceWorkspaceProofQuery(
  body: unknown,
  authenticatedDeviceId: string,
): DeviceWorkspaceProofQuery | null {
  if (!body || typeof body !== "object" || Array.isArray(body)
      || !isCanonicalUuid(authenticatedDeviceId)) return null;
  const raw = body as Json;
  if (Object.keys(raw).length !== WORKSPACE_PROOF_KEYS.size
      || Object.keys(raw).some(key => !WORKSPACE_PROOF_KEYS.has(key))
      || !isCanonicalUuid(raw.owner_user_id)
      || !isCanonicalUuid(raw.actor_id)
      || !isCanonicalUuid(raw.client_id)
      || typeof raw.lab_project_id !== "string" || !LAB_ID.test(raw.lab_project_id)
      || typeof raw.workspace_session_id !== "string" || !LAB_ID.test(raw.workspace_session_id)
      || typeof raw.resource_id !== "string" || !RESOURCE_ID.test(raw.resource_id))
    return null;
  return Object.freeze({
    ownerUserId: raw.owner_user_id, actorId: raw.actor_id, clientId: raw.client_id,
    labProjectId: raw.lab_project_id, workspaceSessionId: raw.workspace_session_id,
    deviceId: authenticatedDeviceId, resourceId: raw.resource_id,
  });
}
export function projectWorkspaceVerifierResponse(
  result: unknown,
  query: DeviceWorkspaceProofQuery,
): Json | null {
  if (!result || typeof result !== "object" || Array.isArray(result)) return null;
  const raw = result as Json;
  if (Object.keys(raw).length !== 3 || raw.ok !== true
      || raw.schema !== "ordax.project-workspace-resource/1"
      || !raw.grant || typeof raw.grant !== "object" || Array.isArray(raw.grant))
    return null;
  const grant = raw.grant as Json;
  if (Object.keys(grant).length !== VERIFIED_GRANT_KEYS.size
      || Object.keys(grant).some(key => !VERIFIED_GRANT_KEYS.has(key))
      || !isCanonicalUuid(grant.space_id) || !isCanonicalUuid(grant.project_id))
    return null;
  const trusted = {
    ownerUserId: query.ownerUserId, spaceId: grant.space_id,
    projectId: grant.project_id, labProjectId: query.labProjectId,
    actorId: query.actorId, clientId: query.clientId,
    workspaceSessionId: query.workspaceSessionId, deviceId: query.deviceId,
    resourceId: query.resourceId,
  };
  if (!projectWorkspaceGrantProjection(grant, trusted, Date.now())) return null;
  return { ok: true, schema: "ordax.project-workspace-resource/1", grant };
}
async function workspaceApproval(request: Request, env: WorkspaceResourceD1Env, ownerId: string, url: URL): Promise<Response> {
  try {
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
    const approved = await approveProjectWorkspaceResourceD1(env, {
      ownerUserId: ownerId, ...input,
    });
    return json({ ok: approved, approved }, approved ? 200 : 403);
  } catch {
    return json({ ok: false, error: "workspace_resource_approval_unavailable" }, 503);
  }
}
async function workspaceRevocation(request: Request, env: WorkspaceResourceD1Env, ownerId: string, url: URL): Promise<Response> {
  try {
    // Disabled until governance-approved SQL migration and real picker
    // attestation. Explicitly signed Owner identity is already verified.
    if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled")
      return json({ ok: false, error: "not_found" }, 404);
    if (request.method !== "DELETE")
      return json({ ok: false, error: "method_not_allowed" }, 405);
    const input = parseOwnerWorkspaceResourceRevocation(url);
    if (!input)
      return json({ ok: false, error: "workspace_resource_invalid" }, 400);
    const revoked = await revokeProjectWorkspaceResourceD1(env, {
      ownerUserId: ownerId, ...input,
    });
    return json({ ok: true, revoked });
  } catch {
    return json({ ok: false, error: "workspace_resource_revocation_unavailable" }, 503);
  }
}
async function workspaceConfirmation(request: Request, env: WorkspaceResourceD1Env, deviceId: string): Promise<Response> {
  try {
    if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled"
        || env.WORKSPACE_RESOURCE_ISSUANCE_ENABLED !== "enabled")
      return json({ ok: false, error: "not_found" }, 404);
    const body = await readBoundedJsonObject(request, 2048);
    const input = canonicalDeviceWorkspaceConfirmation(body);
    if (!input)
      return json({ ok: false, error: "workspace_confirmation_invalid" }, 400);
    const committed = await commitProjectWorkspaceResourceD1(env, {
      deviceId, ...input,
    });
    return json({ ok: committed, committed }, committed ? 200 : 403);
  } catch {
    return json({ ok: false, error: "workspace_resource_confirmation_unavailable" }, 503);
  }
}
async function workspaceProof(request: Request, env: WorkspaceResourceD1Env, deviceId: string): Promise<Response> {
  try {
    if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled")
      return json({ ok: false, error: "not_found" }, 404);
    const body = await readBoundedJsonObject(request, 2048);
    const query = canonicalDeviceWorkspaceProofQuery(body, deviceId);
    if (!query) return json({ ok: false, error: "workspace_proof_invalid" }, 400);
    // The D1 verifier is read-only and re-evaluates live
    // consent/grant/revocation. There is no code path for issuing a grant here.
    const result = await verifyProjectWorkspaceResourceD1(env, query);
    const proof = projectWorkspaceVerifierResponse(result, query);
    return proof ? json(proof)
      : json({ ok: false, error: "workspace_authorization_required" }, 403);
  } catch {
    return json({ ok: false, error: "workspace_resource_verification_unavailable" }, 503);
  }
}
export async function handleProjectWorkspaceResourceD1Routes(
  request: Request,
  env: WorkspaceResourceD1Env,
): Promise<Response | null> {
  const url = new URL(request.url);
  const pathname = url.pathname;
  if (pathname === WORKSPACE_APPROVALS || pathname.startsWith(WORKSPACE_RESOURCES)) {
    const ownerId = await owner(request, env);
    if (ownerId instanceof Response) return ownerId;
    if (pathname === WORKSPACE_APPROVALS) return workspaceApproval(request, env, ownerId, url);
    return workspaceRevocation(request, env, ownerId, url);
  }
  if (pathname === WORKSPACE_CONFIRM || pathname === WORKSPACE_PROOF) {
    if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
    const auth = await authenticateDevice(request, env.DB);
    if (!auth.ok) return auth.response;
    if (pathname === WORKSPACE_CONFIRM) return workspaceConfirmation(request, env, auth.deviceId);
    return workspaceProof(request, env, auth.deviceId);
  }
  return null;
}
