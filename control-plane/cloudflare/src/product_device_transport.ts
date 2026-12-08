/**
 * Canonical Product device transport over PostgreSQL.
 *
 * This is the only device execution transport for the Product MCP path.
 * Durable identity, presence, queue state, leases and results live in PostgreSQL.
 * No D1, global operator bearer, legacy pairing database or business-state DO is used.
 */
import {
  authenticateProductDevice,
  commitProjectWorkspaceResource,
  confirmDeviceProjectBinding,
  claimProductActionAuthenticated,
  progressProductActionAuthenticated,
  recordProductHeartbeatAuthenticated,
  renewProductActionLeaseAuthenticated,
  readDeviceProjectBindingIntents,
  resolveOrchestratorReadAuthorization,
  verifyProjectWorkspaceResource,
  reportProductActionAuthenticated,
  startProductActionAuthenticated,
  ProductPostgresError,
  type ProductPostgresEnv,
  type ProductRemoteJob,
} from "./product_postgres_store.ts";
import { readBoundedJsonObject } from "./request_json.ts";
import { canonicalDesktopSession } from "./product_desktop_session.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";
import { projectWorkspaceGrantProjection } from "./project_workspace_grant_contract.ts";
import { canonicalGithubRepositoryFullName } from "./product_owner_project_scope.ts";
import { canonicalDeviceWorkspaceConfirmation } from "./project_workspace_issue_contract.ts";
import { notifyProductActionCompletion, subscribeProductDeviceWake } from "./product_device_wake.ts";

type Json = Record<string, unknown>;
type RuntimeKind = "ordax-os" | "desktop-agent" | "mobile-client" | "other";
type RuntimeProvenance = { runtimeKind: RuntimeKind; agentVersion: string };
export const PRODUCT_DEVICE_TRANSPORT_PREFIX = "/v3/device/transport";
const HEX64 = /^[0-9a-f]{64}$/;
const RUNTIME_KINDS = new Set<RuntimeKind>(["ordax-os", "desktop-agent", "mobile-client", "other"]);
const LOCAL_PROJECT_REF_RE = /^project-[1-9][0-9]*$/;

function respond(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: {
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

/**
 * PostgreSQL jsonb cannot store the U+0000 character, including when it
 * arrives JSON-escaped. Reject the invalid canonical result before any RPC
 * to avoid misreporting malformed output as a database outage.
 */
export function isProductReportJsonbSafe(value: unknown): boolean {
  if (typeof value === "string") return !value.includes(String.fromCharCode(0));
  if (Array.isArray(value)) return value.every(isProductReportJsonbSafe);
  if (value && typeof value === "object") {
    return Object.entries(value).every(([key, item]) =>
      isProductReportJsonbSafe(key) && isProductReportJsonbSafe(item));
  }
  return true;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (item) => item.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array | null {
  if (!value || value.length > 1024 * 1024 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null;
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    return null;
  }
}

/**
 * Keep unexpected Worker code defects distinguishable from an actual
 * PostgreSQL/Hyperdrive outage. Never log payloads, credentials, exception
 * messages, stacks, request IDs, or arbitrary route strings.
 */
export function unexpectedProductDeviceTransportFailure(
  error: unknown,
  phase: "authentication" | "execution",
  operation: string,
): Response {
  const kind = error instanceof ReferenceError ? "reference_error"
    : error instanceof TypeError ? "type_error"
    : error instanceof SyntaxError ? "syntax_error"
    : error instanceof RangeError ? "range_error"
    : "unexpected_error";
  const safeOperation = /^[a-z][a-z-]{0,47}$/.test(operation) ? operation : "unknown";
  console.error(JSON.stringify({
    event: "product_device_transport_internal_failure",
    phase,
    operation: safeOperation,
    kind,
  }));
  return respond({ ok: false, error: "product_transport_internal_failure" }, 500);
}

function deviceRequestCredentials(request: Request): {deviceId:string;rawToken:string} | null {
  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const rawToken = request.headers.get("x-ordax-device-token") ?? "";
  if (!isCanonicalUuid(deviceId) || rawToken.length < 32 || rawToken.length > 512
      || /[\r\n]/.test(rawToken)) return null;
  return {deviceId,rawToken};
}

async function authenticateDeviceRequest(
  request: Request,
  env: ProductPostgresEnv,
): Promise<{ ok: true; deviceId: string } | { ok: false; response: Response }> {
  const credentials = deviceRequestCredentials(request);
  if (!credentials) {
    return { ok: false, response: respond({ ok: false, error: "device_auth_required" }, 401) };
  }
  const {deviceId,rawToken}=credentials;
  try {
    const accepted = await authenticateProductDevice(env, {
      deviceId,
      tokenSha256: await sha256Hex(rawToken),
    });
    if (!accepted) {
      return { ok: false, response: respond({ ok: false, error: "invalid_device_token" }, 401) };
    }
    return { ok: true, deviceId };
  } catch (error) {
    if (error instanceof ProductPostgresError) {
      return { ok: false, response: respond({ ok: false, error: error.code }, error.status) };
    }
    return { ok: false, response: unexpectedProductDeviceTransportFailure(
      error, "authentication", "device-auth",
    ) };
  }
}

function runtimeIdentity(body: Json): { agentInstanceId: string; bootId: string } | null {
  const agentInstanceId = typeof body.agent_instance_id === "string"
    ? body.agent_instance_id.toLowerCase() : "";
  const bootId = typeof body.boot_id === "string" ? body.boot_id.trim() : "";
  if (!isCanonicalUuid(agentInstanceId) || bootId.length < 8 || bootId.length > 160
      || /[\x00-\x20\x7f]/u.test(bootId)) return null;
  return { agentInstanceId, bootId };
}

function hasRuntimeProvenance(body: Json): boolean {
  return body.runtime_kind !== undefined || body.agent_version !== undefined;
}

function runtimeProvenance(body: Json): RuntimeProvenance | null {
  const runtimeKind = typeof body.runtime_kind === "string" ? body.runtime_kind : "";
  const agentVersion = typeof body.agent_version === "string" ? body.agent_version : "";
  if (!RUNTIME_KINDS.has(runtimeKind as RuntimeKind)
      || agentVersion.length < 1 || agentVersion.length > 80
      || agentVersion !== agentVersion.trim()
      || /[\x00-\x1f\x7f]/u.test(agentVersion)) return null;
  return { runtimeKind: runtimeKind as RuntimeKind, agentVersion };
}

function executionContext(body: Json) {
  const requestId = typeof body.job_id === "string" ? body.job_id.toLowerCase() : "";
  const effectId = typeof body.effect_id === "string" ? body.effect_id.toLowerCase() : "";
  const attemptId = typeof body.attempt_id === "string" ? body.attempt_id.toLowerCase() : "";
  const leaseId = typeof body.lease_id === "string" ? body.lease_id.toLowerCase() : "";
  const identity = runtimeIdentity(body);
  const executionEpoch = Number.isSafeInteger(body.execution_epoch) && Number(body.execution_epoch) > 0
    ? Number(body.execution_epoch) : 0;
  if (!identity || !isCanonicalUuid(requestId) || !isCanonicalUuid(effectId)
      || !isCanonicalUuid(attemptId) || !isCanonicalUuid(leaseId) || executionEpoch < 1) return null;
  return { requestId, effectId, attemptId, leaseId, executionEpoch, ...identity };
}

async function wireJob(job: ProductRemoteJob): Promise<Json> {
  const raw = new TextEncoder().encode(JSON.stringify(job.payload));
  return {
    job_id: job.request_id,
    device_id: job.device_id,
    project_id: job.project_id,
    capability: job.capability,
    payload_canonical_b64: bytesToBase64(raw),
    payload_sha256: await sha256Hex(new TextDecoder().decode(raw)),
    effect_id: job.effect_id,
    attempt_id: job.attempt_id,
    lease_id: job.lease_id,
    execution_epoch: job.execution_epoch,
    agent_instance_id: job.agent_instance_id,
    boot_id: job.boot_id,
    lease_expires_at: job.lease_expires_at,
  };
}

// Native and Desktop Runtimes publish one bounded capability digest.
// Reject old capability lists, unknown authority fields and schema ambiguity.
export function canonicalDeviceHeartbeatDigest(body: Json): string | null {
  if (Object.keys(body).some(key => key !== "status" && key !== "agent_version"
      && key !== "capabilities_digest" && key !== "runtime_kind"
      && key !== "max_concurrent_jobs" && key !== "capabilities"
      && key !== "desktop_session" && key !== "instance_id" && key !== "catalog_digest")) return null;
  const digest = typeof body.capabilities_digest === "string"
    ? body.capabilities_digest.trim().toLowerCase() : "";
  return HEX64.test(digest) ? digest : null;
}
/**
 * Runtime's own sorted ActionRegistry names, never Owner permission names.
 * A malformed or stale snapshot cannot be interpreted as an authorization.
 */
export function canonicalHeartbeatCapabilities(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > 1024) return null;
  const names: string[] = [];
  let previous = "";
  for (const name of value) {
    if (typeof name !== "string" || !/^[a-z][a-z0-9._-]{0,159}$/.test(name)
        || (previous && previous >= name)) return null;
    names.push(name);
    previous = name;
  }
  return names;
}

/**
 * Desktop boot identity is a display/diagnostic binding, never authorization.
 * Both fields must be present and valid together; explicit null/null and
 * legacy absence remain compatible with older Runtime agents.
 */
export function parseDesktopInstance(body: Json): {
  instanceId: string | null;
  catalogDigest: string | null;
} | null {
  const instanceId = body.instance_id;
  const catalogDigest = body.catalog_digest;
  const noInstance = instanceId === undefined || instanceId === null;
  const noCatalog = catalogDigest === undefined || catalogDigest === null;
  if (noInstance && noCatalog) return { instanceId: null, catalogDigest: null };
  if (noInstance || noCatalog
      || typeof instanceId !== "string" || !isCanonicalUuid(instanceId)
      || typeof catalogDigest !== "string" || !HEX64.test(catalogDigest.toLowerCase())) {
    return null;
  }
  return {
    instanceId: instanceId.toLowerCase(),
    catalogDigest: catalogDigest.toLowerCase(),
  };
}

async function heartbeatAuthenticated(request: Request, env: ProductPostgresEnv): Promise<Response> {
  const credentials = deviceRequestCredentials(request);
  if (!credentials) return respond({ ok: false, error: "device_auth_required" }, 401);
  // Authenticate malformed requests before returning 400, preserving the
  // original auth-first contract while avoiding two SQL calls for valid data.
  const invalid = async () => {
    const auth = await authenticateDeviceRequest(request, env);
    return auth.ok ? respond({ ok: false, error: "heartbeat_invalid" }, 400) : auth.response;
  };
  const body = await readBoundedJsonObject(request, 196 * 1024);
  if (!body) return invalid();
  const status = body.status;
  const agentVersion = typeof body.agent_version === "string" ? body.agent_version.trim() : "";
  const capabilityDigest = canonicalDeviceHeartbeatDigest(body);
  const actions = body.capabilities === undefined ? undefined
    : canonicalHeartbeatCapabilities(body.capabilities);
  if (actions === null) return invalid();
  if (actions !== undefined && (capabilityDigest === null
      || await sha256Hex(JSON.stringify(actions)) !== capabilityDigest))
    return invalid();
  // Malformed Desktop login data becomes unknown (NULL), never a login claim.
  const desktopSession = canonicalDesktopSession(body.desktop_session);
  // Instance identity is a strict pair: a half/malformed binding rejects the
  // snapshot rather than silently updating only one half.
  const desktopInstance = parseDesktopInstance(body);
  const rawCapacity = body.max_concurrent_jobs;
  if (rawCapacity !== undefined && (typeof rawCapacity !== "number"
      || !Number.isInteger(rawCapacity) || rawCapacity < 1 || rawCapacity > 32))
    return invalid();
  const maxConcurrentJobs = typeof rawCapacity === "number" ? rawCapacity : 4;
  // Preserve the desktop-agent default and require an attested digest for
  // explicit runtime_kind. Neither value is a grant.
  const runtimeKind = body.runtime_kind === undefined ? "desktop-agent" : body.runtime_kind;
  if ((status !== "online" && status !== "busy" && status !== "offline")
      || agentVersion.length < 1 || agentVersion.length > 80
      || capabilityDigest === null
      || typeof runtimeKind !== "string"
      || !RUNTIME_KINDS.has(runtimeKind as RuntimeKind)
      || (body.runtime_kind !== undefined
          && !Object.prototype.hasOwnProperty.call(body, "capabilities_digest")))
    return invalid();
  if (desktopInstance === null) return invalid();

  const heartbeatResult = await recordProductHeartbeatAuthenticated(env, {
    deviceId: credentials.deviceId,
    tokenSha256: await sha256Hex(credentials.rawToken),
    online: status !== "offline",
    runtimeKind: runtimeKind as RuntimeKind,
    agentVersion,
    capabilityDigest,
    force: status === "offline",
    maxConcurrentJobs,
    instanceId: desktopInstance.instanceId,
    catalogDigest: desktopInstance.catalogDigest,
    desktopSession,
    ...(actions === undefined ? {} : { actions }),
  });
  if (heartbeatResult.ok === false && heartbeatResult.error === "invalid_device_token")
    return respond({ ok: false, error: "invalid_device_token" }, 401);
  if (heartbeatResult.ok !== true || typeof heartbeatResult.recorded !== "boolean")
    return respond({ ok: false, error: "product_capacity_unavailable" }, 503);
  return respond({ ok: true, recorded: heartbeatResult.recorded,
    server_time: new Date().toISOString() });
}

/**
 * Strict JSON number semantics for the existing lease contract. Do not
 * coerce strings, booleans or blank fields into a duration: an absent lease
 * length retains the original 120-second default, while an invalid supplied
 * length fails before touching the durable action queue.
 */
export function canonicalDeviceLeaseSeconds(value: unknown): number | null {
  if (value === undefined) return 120;
  return typeof value === "number" && Number.isSafeInteger(value)
    && value >= 30 && value <= 300 ? value : null;
}

/** Typed progress metadata for the existing PostgreSQL progress authority.
 * Reject malformed telemetry instead of converting non-string messages to
 * "[object Object]" or a blank/boolean percent to zero/one.
 */
export function canonicalDeviceActionProgress(
  body: Json | null,
): { stage: string; message: string | null; percent: number | null } | null {
  if (!body) return null;
  const stage = typeof body.stage === "string" ? body.stage.trim() : "";
  const message = body.message === null || body.message === undefined ? null : body.message;
  const percent = body.progress_percent === null || body.progress_percent === undefined
    ? null : body.progress_percent;
  if (stage.length < 1 || stage.length > 96
      || (message !== null && (typeof message !== "string" || message.length > 512))
      || (percent !== null && (typeof percent !== "number"
        || !Number.isSafeInteger(percent) || percent < 0 || percent > 100))) return null;
  return { stage, message: message as string | null, percent: percent as number | null };
}

async function claimAuthenticated(request: Request, env: ProductPostgresEnv): Promise<Response> {
  const credentials=deviceRequestCredentials(request);
  if(!credentials)return respond({ok:false,error:"device_auth_required"},401);
  const body = await readBoundedJsonObject(request,16*1024);
  const identity = body ? runtimeIdentity(body) : null;
  const provenance = body ? runtimeProvenance(body) : null;
  const leaseSeconds = body ? canonicalDeviceLeaseSeconds(body.lease_seconds) : null;
  if (!body || !identity || (hasRuntimeProvenance(body) && !provenance)
      || leaseSeconds===null) {
    // The previous route authenticated before parsing the request. Preserve
    // 401-over-400 precedence without reintroducing a second query on any
    // valid claim. No lease is attempted for malformed payloads.
    const auth=await authenticateDeviceRequest(request,env);
    if(!auth.ok)return auth.response;
    return respond({ok:false,error:"claim_invalid"},400);
  }
  // PostgreSQL checks the enrolled credential and performs canonical grant,
  // capacity, expiry and lease admission in one SQL statement. No Worker
  // token cache or bypass of the original claim authority is introduced.
  const claimed=await claimProductActionAuthenticated(env,{
    deviceId:credentials.deviceId,
    tokenSha256:await sha256Hex(credentials.rawToken),
    agentInstanceId:identity.agentInstanceId,
    bootId:identity.bootId,
    leaseSeconds,
  });
  if (!claimed.ok && claimed.error==="invalid_device_token")
    return respond({ok:false,error:"invalid_device_token"},401);
  if (!claimed.ok)return respond({ok:false,error:claimed.error??"claim_failed"},409);
  return respond({ok:true,job:claimed.job?await wireJob(claimed.job):null});
}

async function startAuthenticated(request: Request, env: ProductPostgresEnv): Promise<Response> {
  const credentials=deviceRequestCredentials(request);
  if (!credentials)return respond({ok:false,error:"device_auth_required"},401);
  const body=await readBoundedJsonObject(request,16*1024);
  const ctx=body?executionContext(body):null;
  const provenance=body?runtimeProvenance(body):null;
  if (!ctx || (body && hasRuntimeProvenance(body) && !provenance)) {
    // Preserve the auth-before-validation contract for malformed requests.
    // Valid starts authenticate and mutate in one SQL operation.
    const auth=await authenticateDeviceRequest(request,env);
    if(!auth.ok)return auth.response;
    return respond({ok:false,error:"start_invalid"},400);
  }
  const started=await startProductActionAuthenticated(env,{
    deviceId:credentials.deviceId,
    tokenSha256:await sha256Hex(credentials.rawToken),
    ...ctx,
    runtimeKind:provenance?.runtimeKind??null,
    agentVersion:provenance?.agentVersion??null,
  });
  if(started.ok===false && started.error==="invalid_device_token")
    return respond({ok:false,error:"invalid_device_token"},401);
  if(started.ok===true)return respond({ok:true});
  return respond({ok:false,error:started.error==="runtime_provenance_conflict"
    ?"runtime_provenance_conflict":"lease_not_active"},409);
}

async function lease(request: Request, env: ProductPostgresEnv): Promise<Response> {
  const credentials = deviceRequestCredentials(request);
  if (!credentials) return respond({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 16 * 1024);
  const ctx = body ? executionContext(body) : null;
  const leaseSeconds = body ? canonicalDeviceLeaseSeconds(body.lease_seconds) : null;
  if (!ctx || leaseSeconds === null) {
    const auth = await authenticateDeviceRequest(request, env);
    return auth.ok ? respond({ ok: false, error: "lease_invalid" }, 400) : auth.response;
  }
  const result = await renewProductActionLeaseAuthenticated(env, {
    deviceId: credentials.deviceId, tokenSha256: await sha256Hex(credentials.rawToken), ...ctx, leaseSeconds,
  });
  if (result.error === "invalid_device_token") return respond({ ok: false, error: result.error }, 401);
  if (typeof result.ok !== "boolean" || (result.ok && typeof result.lease_expires_at !== "string"))
    return respond({ ok: false, error: "product_postgres_invalid_response" }, 503);
  return respond({ ok: result.ok, lease_expires_at: result.ok ? result.lease_expires_at : null,
    ...(result.ok ? {} : { error: "lease_not_active" }) }, result.ok ? 200 : 409);
}

async function progress(request: Request, env: ProductPostgresEnv): Promise<Response> {
  const credentials = deviceRequestCredentials(request);
  if (!credentials) return respond({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 32 * 1024);
  const ctx = body ? executionContext(body) : null;
  const progress = canonicalDeviceActionProgress(body);
  if (!ctx || !progress) {
    const auth = await authenticateDeviceRequest(request, env);
    return auth.ok ? respond({ ok: false, error: "progress_invalid" }, 400) : auth.response;
  }
  const result = await progressProductActionAuthenticated(env, {
    deviceId: credentials.deviceId, tokenSha256: await sha256Hex(credentials.rawToken), ...ctx,
    stage: progress.stage, message: progress.message, progressPercent: progress.percent,
  });
  if (result.error === "invalid_device_token") return respond({ ok: false, error: result.error }, 401);
  if (typeof result.ok !== "boolean") return respond({ ok: false, error: "product_postgres_invalid_response" }, 503);
  return respond({ ok: result.ok, ...(result.ok ? {} : { error: "lease_not_active" }) }, result.ok ? 200 : 409);
}

/** Product-workspace proof travels exclusively over the existing device-
 * authenticated transport, never through public MCP/LLM/UI inputs. Lab/actor
 * values are lookup keys; the SQL verifier owns their authorization.
 */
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

async function workspaceResourceProof(
  request: Request, env: ProductPostgresEnv, deviceId: string,
): Promise<Response> {
  const body = await readBoundedJsonObject(request, 2048);
  const query = canonicalDeviceWorkspaceProofQuery(body, deviceId);
  if (!query) return respond({ ok: false, error: "workspace_proof_invalid" }, 400);
  // The SQL function is SECURITY DEFINER, read-only, and re-evaluates live
  // consent/grant/revocation. There is no code path for issuing a grant here.
  const result = await verifyProjectWorkspaceResource(env, query);
  const proof = projectWorkspaceVerifierResponse(result, query);
  return proof ? respond(proof)
    : respond({ ok: false, error: "workspace_authorization_required" }, 403);
}

/** The source-only Device confirmation MUST be composed by the already
 * enrolled trusted Runtime host after its native Owner picker and exact
 * in-process opaque resource selection. An arbitrary JSON payload/Device
 * bearer is NOT proof of a GUI event. Both SQL gates remain independent.
 */
async function workspaceResourceConfirmation(
  request: Request, env: ProductPostgresEnv, deviceId: string,
): Promise<Response> {
  const body = await readBoundedJsonObject(request, 2048);
  const input = canonicalDeviceWorkspaceConfirmation(body);
  if (!input)
    return respond({ ok: false, error: "workspace_confirmation_invalid" }, 400);
  const committed = await commitProjectWorkspaceResource(env, {
    deviceId, ...input,
  });
  return respond({ ok: committed, committed }, committed ? 200 : 403);
}

async function orchestratorAuthorization(request: Request, env: ProductPostgresEnv, deviceId: string): Promise<Response> {
  const body = await readBoundedJsonObject(request, 4096);
  const allowed = new Set(["job_id", "effect_id", "attempt_id", "lease_id",
    "execution_epoch", "agent_instance_id", "boot_id"]);
  const ctx = body ? executionContext(body) : null;
  if (!body || !ctx || Object.keys(body).some(key => !allowed.has(key)))
    return respond({ ok: false, error: "orchestrator_authorization_invalid" }, 400);
  const result = await resolveOrchestratorReadAuthorization(env, {deviceId, ...ctx});
  return respond(result, result.ok === true ? 200 : 403);
}

async function report(request: Request, env: ProductPostgresEnv,
  context?: { waitUntil(promise: Promise<unknown>): void }): Promise<Response> {
  const credentials = deviceRequestCredentials(request);
  if (!credentials) return respond({ ok: false, error: "device_auth_required" }, 401);
  const invalid = async (error: string, status = 400) => {
    const auth = await authenticateDeviceRequest(request, env);
    return auth.ok ? respond({ ok: false, error }, status) : auth.response;
  };
  const body = await readBoundedJsonObject(request, 640 * 1024);
  const ctx = body ? executionContext(body) : null;
  const provenance = body ? runtimeProvenance(body) : null;
  const reportId = body && typeof body.report_id === "string" ? body.report_id.toLowerCase() : "";
  const status = body?.status;
  const resultCanonicalB64 = body && typeof body.result_canonical_b64 === "string"
    ? body.result_canonical_b64 : "";
  const resultSha256 = body && typeof body.result_sha256 === "string"
    ? body.result_sha256.toLowerCase() : "";
  const errorCode = body?.error_code == null ? null : String(body.error_code);
  const resultBytes = base64ToBytes(resultCanonicalB64);
  if (!ctx || (body && hasRuntimeProvenance(body) && !provenance) || !isCanonicalUuid(reportId)
      || (status !== "succeeded" && status !== "failed" && status !== "cancelled")
      || !resultBytes || resultBytes.byteLength > 524288
      || !HEX64.test(resultSha256) || (errorCode !== null && errorCode.length > 120)) {
    return invalid("report_invalid");
  }
  const observedDigest = await sha256Hex(new TextDecoder().decode(resultBytes));
  if (observedDigest !== resultSha256) {
    return invalid("result_digest_mismatch");
  }
  let result: Json;
  try {
    const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(resultBytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("shape");
    result = parsed as Json;
  } catch {
    return invalid("report_invalid");
  }
  if (!isProductReportJsonbSafe(result)) {
    return invalid("report_result_invalid_unicode", 422);
  }
  const deviceId = credentials.deviceId;
  const committed = await reportProductActionAuthenticated(env, {
    deviceId, tokenSha256: await sha256Hex(credentials.rawToken),
    ...ctx, reportId, status, result, resultSha256, errorCode,
    runtimeKind: provenance?.runtimeKind ?? null,
    agentVersion: provenance?.agentVersion ?? null,
  });
  if (committed.ok !== true) {
    if (committed.error === "invalid_device_token") return respond(committed, 401);
    const conflict = committed.error === "terminal_report_conflict" || committed.error === "lease_not_active";
    return respond(committed, conflict ? 409 : 400);
  }
  // PostgreSQL committed the terminal receipt before any advisory wake.
  const notification = notifyProductActionCompletion(env, deviceId, ctx.requestId);
  if (context) {
    try { context.waitUntil(notification); }
    catch { await notification; }
  } else await notification;
  return respond(committed);
}


function exactKeys(value: Json, keys: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length
    && actual.every((key, index) => key === expected[index]);
}

export function deviceProjectBindingIntentsResponse(raw: Json, deviceId: string): Json {
  if (raw.ok === false && raw.error === "device_not_active") {
    return { ok: false, error: "device_not_active" };
  }
  if (raw.ok !== true || raw.device_id !== deviceId || !Array.isArray(raw.intents)
      || raw.intents.length > 16) {
    throw new Error("product_postgres_invalid_response");
  }
  const seen = new Set<string>();
  const intents = raw.intents.map((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error("product_postgres_invalid_response");
    }
    const item = entry as Json;
    const repository = canonicalGithubRepositoryFullName(item.repository_full_name);
    if (!isCanonicalUuid(item.intent_id) || seen.has(item.intent_id)
        || !isCanonicalUuid(item.project_id) || !isCanonicalUuid(item.space_id)
        || repository === null || typeof item.expires_at !== "string"
        || !Number.isFinite(Date.parse(item.expires_at))) {
      throw new Error("product_postgres_invalid_response");
    }
    seen.add(item.intent_id);
    return {
      intent_id: item.intent_id,
      project_id: item.project_id,
      space_id: item.space_id,
      repository_full_name: repository,
      expires_at: item.expires_at,
    };
  });
  return {
    ok: true,
    schema: "ordax.device-project-binding-intents/1",
    device_id: deviceId,
    intents,
  };
}

export function deviceProjectBindingConfirmationResponse(
  raw: Json,
  deviceId: string,
  intentId: string,
): Json {
  const errors = new Set([
    "project_device_binding_confirmation_invalid",
    "project_device_binding_intent_not_active",
    "project_device_binding_authority_changed",
    "github_repository_changed",
    "project_device_binding_conflict",
  ]);
  if (raw.ok === false && typeof raw.error === "string" && errors.has(raw.error)) {
    return { ok: false, error: raw.error };
  }
  if (raw.ok !== true || !isCanonicalUuid(raw.binding_id)
      || !isCanonicalUuid(raw.project_id) || !isCanonicalUuid(raw.space_id)
      || raw.device_id !== deviceId || raw.state !== "active"
      || raw.next_state !== "ready_without_grants") {
    throw new Error("product_postgres_invalid_response");
  }
  return {
    ok: true,
    schema: "ordax.device-project-binding-confirmed/1",
    intent_id: intentId,
    binding_id: raw.binding_id,
    project_id: raw.project_id,
    space_id: raw.space_id,
    device_id: deviceId,
    state: "active",
    next_state: "ready_without_grants",
  };
}

async function projectBindingIntents(
  request: Request,
  env: ProductPostgresEnv,
  deviceId: string,
): Promise<Response> {
  const body = await readBoundedJsonObject(request, 128);
  if (!body || Object.keys(body).length !== 0) {
    return respond({ ok: false, error: "project_binding_intents_invalid" }, 400);
  }
  const result = deviceProjectBindingIntentsResponse(
    await readDeviceProjectBindingIntents(env, { deviceId }),
    deviceId,
  );
  return respond(result, result.ok === true ? 200 : 409);
}

async function projectBindingConfirm(
  request: Request,
  env: ProductPostgresEnv,
  deviceId: string,
): Promise<Response> {
  const body = await readBoundedJsonObject(request, 4096);
  if (!body || !exactKeys(body, ["intent_id", "local_project_ref", "confirm"])) {
    return respond({ ok: false, error: "project_device_binding_confirmation_invalid" }, 400);
  }
  const intentId = typeof body.intent_id === "string" ? body.intent_id.toLowerCase() : "";
  const localProjectRef = typeof body.local_project_ref === "string" ? body.local_project_ref : "";
  if (!isCanonicalUuid(intentId) || !LOCAL_PROJECT_REF_RE.test(localProjectRef)
      || body.confirm !== "bind_local_project") {
    return respond({ ok: false, error: "project_device_binding_confirmation_invalid" }, 400);
  }
  const result = deviceProjectBindingConfirmationResponse(
    await confirmDeviceProjectBinding(env, { deviceId, intentId, localProjectRef }),
    deviceId,
    intentId,
  );
  if (result.ok === true) return respond(result);
  return respond(result, result.error === "project_device_binding_confirmation_invalid" ? 400 : 409);
}

export async function handleProductDeviceTransport(
  request: Request,
  env: ProductPostgresEnv,
  context?: { waitUntil(promise: Promise<unknown>): void },
): Promise<Response> {
  const path = new URL(request.url).pathname;
  // Advisory signal subscribes through the same PostgreSQL-authenticated
  // device ingress. No second credential, grant or job queue is introduced.
  if (path === PRODUCT_DEVICE_TRANSPORT_PREFIX + "/wake") {
    if (request.method !== "GET") return respond({ ok: false, error: "method_not_allowed" }, 405);
    const auth = await authenticateDeviceRequest(request, env);
    if (!auth.ok) return auth.response;
    return subscribeProductDeviceWake(env, auth.deviceId, request);
  }
  if (request.method !== "POST") return respond({ ok: false, error: "method_not_allowed" }, 405);

  // High-frequency heartbeat and claim endpoints each authenticate inside
  // a single SQL RPC. Unknown routes still never access PostgreSQL.
  if (path === PRODUCT_DEVICE_TRANSPORT_PREFIX + "/heartbeat") {
    try { return await heartbeatAuthenticated(request, env); }
    catch (error) {
      if (error instanceof ProductPostgresError)
        return respond({ ok: false, error: error.code }, error.status);
      return unexpectedProductDeviceTransportFailure(error, "execution", "heartbeat");
    }
  }
  if(path===PRODUCT_DEVICE_TRANSPORT_PREFIX+"/claim"){
    try{return await claimAuthenticated(request,env);}
    catch(error){
      if(error instanceof ProductPostgresError)
        return respond({ok:false,error:error.code},error.status);
      return unexpectedProductDeviceTransportFailure(error,"execution","claim");
    }
  }
  if(path===PRODUCT_DEVICE_TRANSPORT_PREFIX+"/start"){
    try{return await startAuthenticated(request,env);}
    catch(error){
      if(error instanceof ProductPostgresError)
        return respond({ok:false,error:error.code},error.status);
      return unexpectedProductDeviceTransportFailure(error,"execution","start");
    }
  }

  if (path === PRODUCT_DEVICE_TRANSPORT_PREFIX + "/report"
      || path === PRODUCT_DEVICE_TRANSPORT_PREFIX + "/recover-report") {
    try { return await report(request, env, context); }
    catch (error) {
      if (error instanceof ProductPostgresError)
        return respond({ ok: false, error: error.code }, error.status);
      return unexpectedProductDeviceTransportFailure(error, "execution", "report");
    }
  }

  if (path === PRODUCT_DEVICE_TRANSPORT_PREFIX + "/lease") {
    try { return await lease(request, env); }
    catch (error) {
      if (error instanceof ProductPostgresError) return respond({ok:false,error:error.code},error.status);
      return unexpectedProductDeviceTransportFailure(error, "execution", "lease");
    }
  }
  if (path === PRODUCT_DEVICE_TRANSPORT_PREFIX + "/progress") {
    try { return await progress(request, env); }
    catch (error) {
      if (error instanceof ProductPostgresError) return respond({ok:false,error:error.code},error.status);
      return unexpectedProductDeviceTransportFailure(error, "execution", "progress");
    }
  }

  // Reject unknown routes BEFORE authenticating through SQL: no operation
  // exists to authorize. Known routes (including disabled staged features)
  // preserve the auth-first contract and must not expose feature flags.
  let execute: (deviceId: string) => Promise<Response>;
  switch (path) {
    case PRODUCT_DEVICE_TRANSPORT_PREFIX + "/orchestrator-read-authorization":
      execute = deviceId => orchestratorAuthorization(request, env, deviceId);
      break;
    case PRODUCT_DEVICE_TRANSPORT_PREFIX + "/workspace-confirm":
      execute = async deviceId => {
        // Preserve the existing auth-first contract: disabled feature flags
        // are not disclosed to a client without a valid device credential.
        if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled"
            || env.WORKSPACE_RESOURCE_ISSUANCE_ENABLED !== "enabled")
          return respond({ ok: false, error: "not_found" }, 404);
        return workspaceResourceConfirmation(request, env, deviceId);
      };
      break;
    case PRODUCT_DEVICE_TRANSPORT_PREFIX + "/workspace-proof":
      execute = async deviceId => {
        // The SQL is still a proposal. Deploying this source cannot enable
        // the capability; authenticated clients require an explicit opt-in.
        if (env.WORKSPACE_RESOURCE_VERIFIER_ENABLED !== "enabled")
          return respond({ ok: false, error: "not_found" }, 404);
        return workspaceResourceProof(request, env, deviceId);
      };
      break;
    case PRODUCT_DEVICE_TRANSPORT_PREFIX + "/project-binding-intents":
      execute = async deviceId => {
        if (env.OWNER_PROJECT_DEVICE_BINDING_ENABLED !== "enabled")
          return respond({ ok: false, error: "not_found" }, 404);
        return projectBindingIntents(request, env, deviceId);
      };
      break;
    case PRODUCT_DEVICE_TRANSPORT_PREFIX + "/project-binding-confirm":
      execute = async deviceId => {
        if (env.OWNER_PROJECT_DEVICE_BINDING_ENABLED !== "enabled")
          return respond({ ok: false, error: "not_found" }, 404);
        return projectBindingConfirm(request, env, deviceId);
      };
      break;
    default:
      return respond({ ok: false, error: "not_found" }, 404);
  }

  const auth = await authenticateDeviceRequest(request, env);
  if (!auth.ok) return auth.response;
  try {
    return await execute(auth.deviceId);
  } catch (error) {
    if (error instanceof ProductPostgresError) {
      return respond({ ok: false, error: error.code }, error.status);
    }
    return unexpectedProductDeviceTransportFailure(
      error, "execution", path.slice(PRODUCT_DEVICE_TRANSPORT_PREFIX.length + 1),
    );
  }
}
