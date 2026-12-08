import { runtimeCapabilityAvailability } from "./product_runtime_capability_availability.ts";
/**
 * Least-privilege Product-MCP repository discovery boundary.
 *
 * This capability reads only the Runtime's registered Git repository catalog.
 * It is device-scoped and cannot be upgraded into project, filesystem, Git or
 * terminal authority.
 */
import {
  authenticateProductMcpClientRequest,
  type ProductAuthEnv,
  type VerifiedProductMcpClient,
} from "./product_auth.ts";
import {
  enqueueProductAction,
  listCanonicalProductTargets,
  ProductPostgresError,
  type ProductActionEnqueueResult,
  type ProductPostgresEnv,
} from "./product_postgres_store.ts";
import { productCapabilityAccessMode } from "./product_owner_grant_profiles.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";
import { readBoundedJsonObject } from "./request_json.ts";
import type { AttestedMcpDevice } from "./product_mcp_attested_device_action.ts";

type Env = ProductAuthEnv & ProductPostgresEnv;
type Json = Record<string, unknown>;

type Dependencies = Readonly<{
  authenticate?: (request: Request, env: ProductAuthEnv) => Promise<VerifiedProductMcpClient>;
  listTargets?: typeof listCanonicalProductTargets;
  enqueue?: typeof enqueueProductAction;
  /** Request-owned Worker waitUntil; advisory signal never delays committed SQL receipt. */
  scheduleWake?: (wake: Promise<void>) => void;
  now?: () => number;
  operationId?: () => string;
}>;

const ACTION = "workspace.repository_catalog";
const PROJECTS_LIST_ACTION = "projects.list";
const PROFILE = "full-computer-control";
const QUEUE_TTL_MS = 2 * 60 * 1000;
const ACTIVE_STATUSES = new Set(["queued", "leased", "running", "succeeded", "failed", "cancelled", "expired"]);

function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

function isRecord(value: unknown): value is Json {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validTrusted(value: AttestedMcpDevice | null): value is AttestedMcpDevice {
  return Boolean(value)
    && isCanonicalUuid(value!.ownerUserId)
    && (value!.deviceId === null || isCanonicalUuid(value!.deviceId))
    && /^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/.test(value!.clientId);
}

function validCreateBody(body: Json, action: string): body is Json & { device_id: string } {
  if (Object.keys(body).sort().join(",") !== "action,arguments,device_id,project,space_id") return false;
  return body.action === action
    && isRecord(body.arguments)
    && Object.keys(body.arguments).length === 0
    && isCanonicalUuid(body.device_id)
    && body.project === null
    && body.space_id === null;
}

function grantRequired(requiredProfile: string): Response {
  // The caller has authenticated; this denial is about the exact read grant.
  // The required profile is information only: it never authorizes the call,
  // and the canonical enqueue RPC rechecks the stored grant before dispatch.
  return json({ ok: false, error: "product_grant_not_resolved",
    required_profile: requiredProfile,
    owner_action: "authorize_in_ordax_owner_permissions",
    action_dispatched: false }, 403);
}

/**
 * Device-scoped read preflight shared by the repository catalog and the
 * project list (P0 #3): the exact read capability must be in a device grant
 * group (repository-catalog-read, full-computer-control or the persistent
 * mcp-connected-app grant) or the OAuth client must be connected. The
 * enqueue RPC remains the final authority.
 */
export function catalogAllowsDeviceRead(
  catalog: unknown,
  trustedDeviceId: string,
  action: string,
): boolean {
  if (!isRecord(catalog) || catalog.ok !== true || !Array.isArray(catalog.targets)
    || catalog.targets.length < 1 || catalog.targets.length > 128 || !isCanonicalUuid(trustedDeviceId)) return false;

  const ids = new Set<string>();
  let target: Json | null = null;
  for (const rawTarget of catalog.targets) {
    if (!isRecord(rawTarget) || !isCanonicalUuid(rawTarget.device_id)) return false;
    const id = rawTarget.device_id.toLowerCase();
    if (ids.has(id)) return false;
    ids.add(id);
    if (id === trustedDeviceId.toLowerCase()) target = rawTarget;
  }
  if (!target || !Array.isArray(target.grant_groups)
    || target.grant_groups.length > 128) return false;
  if (target.client_connected === true) return true;
  if (target.grant_groups.length < 1) return false;

  for (const rawGroup of target.grant_groups) {
    if (!isRecord(rawGroup) || !Array.isArray(rawGroup.capabilities)
      || rawGroup.capabilities.length < 1 || rawGroup.capabilities.length > 128) return false;
    if ((rawGroup.profile_key !== PROFILE && rawGroup.profile_key !== "repository-catalog-read" && rawGroup.profile_key !== "mcp-connected-app") || rawGroup.space_id !== null || rawGroup.project_id !== null) continue;
    const expires = rawGroup.valid_until;
    if (expires !== undefined && expires !== null
      && (typeof expires !== "string" || !Number.isFinite(Date.parse(expires)))) return false;
    if (typeof expires === "string" && Date.parse(expires) <= Date.now()) continue;

    const seen = new Set<string>();
    for (const rawCapability of rawGroup.capabilities) {
      if (!isRecord(rawCapability) || typeof rawCapability.capability !== "string"
        || (rawCapability.access_mode !== "read" && rawCapability.access_mode !== "write")
        || seen.has(rawCapability.capability)) return false;
      seen.add(rawCapability.capability);
      if (rawCapability.capability === action && rawCapability.access_mode === "read") return true;
    }
  }
  return false;
}

export function catalogAllowsRepositoryCatalog(catalog: unknown, trustedDeviceId: string): boolean {
  return catalogAllowsDeviceRead(catalog, trustedDeviceId, ACTION);
}

export function catalogAllowsProjectsList(catalog: unknown, trustedDeviceId: string): boolean {
  return catalogAllowsDeviceRead(catalog, trustedDeviceId, PROJECTS_LIST_ACTION);
}

function createAttestedDeviceReadHandler(
  env: Env,
  trusted: AttestedMcpDevice | null,
  action: string,
  invalidError: string,
  deps: Dependencies = {},
) {
  const authenticate = deps.authenticate ?? authenticateProductMcpClientRequest;
  const listTargets = deps.listTargets ?? listCanonicalProductTargets;
  const enqueue = deps.enqueue ?? enqueueProductAction;
  const now = deps.now ?? Date.now;
  const operationId = deps.operationId ?? (() => crypto.randomUUID());

  return async function createAction(request: Request, retryDigest?: string | null): Promise<Response> {
    if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
    if (!validTrusted(trusted)) return json({ ok: false, error: "trusted_operation_required" }, 403);
    // Device reads are read-only. They always use a fresh operation ID
    // and never replays a read receipt, so client retry metadata is optional.

    const identity = await authenticate(request, env);
    if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
    if (identity.ownerUserId.toLowerCase() !== trusted.ownerUserId.toLowerCase()
      || identity.clientId !== trusted.clientId) {
      return json({ ok: false, error: "trusted_operation_required" }, 403);
    }

    const body = await readBoundedJsonObject(request, 16 * 1024);
    if (!body || !validCreateBody(body, action)) {
      return json({ ok: false, error: invalidError }, 400);
    }
    const targetDeviceId = body.device_id.toLowerCase();

    try {
      const catalog = await listTargets(env, {
        ownerUserId: identity.ownerUserId,
        clientKind: identity.clientKind,
        clientId: identity.clientId,
      });
      if (!catalogAllowsDeviceRead(catalog, targetDeviceId, action)) return grantRequired("repository-catalog-read");
      if (runtimeCapabilityAvailability(catalog, targetDeviceId, action) === "unavailable") {
        return json({ ok: false, error: "product_runtime_capability_unavailable",
          action_dispatched: false, owner_action: "choose_device_with_runtime_capability_or_update_runtime" }, 409);
      }

      const accessMode = productCapabilityAccessMode(action);
      // A device read: every invocation must observe a fresh
      // Runtime snapshot, even when the MCP client reuses a JSON-RPC request ID.
      // Only write effects may reuse the signed retry digest for at-most-once
      // delivery. Replaying a read receipt would hide new repository state.
      const stableRetry = accessMode === "write" ? retryDigest : undefined;
      const opId = stableRetry ?? operationId().toLowerCase();
      if (stableRetry === undefined && !isCanonicalUuid(opId))
        return json({ ok: false, error: "product_action_unavailable" }, 503);
      const result: ProductActionEnqueueResult = await enqueue(env, {
        ownerUserId: identity.ownerUserId,
        spaceId: null,
        projectId: null,
        deviceId: targetDeviceId,
        clientKind: identity.clientKind,
        clientId: identity.clientId,
        capability: action,
        accessMode,
        payload: {},
        idempotencyKey: `mcp-${accessMode}-${opId}`,
        expiresAt: new Date(now() + QUEUE_TTL_MS).toISOString(),
        ...(deps.scheduleWake ? { scheduleWake: deps.scheduleWake } : {}),
      });

      if (result.ok === false) {
        if (result.error === "product_grant_not_resolved" || result.error === "product_owner_auth_ineligible") {
          return grantRequired("repository-catalog-read");
        }
        if (result.error === "idempotency_conflict") return json({ ok: false, error: "idempotency_conflict" }, 409);
        return json({ ok: false, error: "product_action_unavailable" }, 503);
      }
      if (result.ok !== true
        || !isCanonicalUuid(result.request_id)
        || !isCanonicalUuid(result.effect_id)
        || typeof result.replayed !== "boolean"
        || !ACTIVE_STATUSES.has(result.status ?? "")) {
        return json({ ok: false, error: "product_action_unavailable" }, 503);
      }
      return json({
        ok: true,
        device_id: targetDeviceId,
        request_id: result.request_id,
        effect_id: result.effect_id,
        status: result.status,
        replayed: result.replayed,
      }, result.replayed ? 200 : 202);
    } catch (error) {
      if (error instanceof ProductPostgresError
        && (error.code === "product_grant_not_resolved" || error.code === "product_owner_auth_ineligible")) {
        return grantRequired("repository-catalog-read");
      }
      return json({ ok: false, error: "product_action_unavailable" }, 503);
    }
  };
}

export function createAttestedRepositoryCatalogHandler(
  env: Env,
  trusted: AttestedMcpDevice | null,
  deps: Dependencies = {},
) {
  return createAttestedDeviceReadHandler(env, trusted, ACTION, "product_repository_catalog_action_invalid", deps);
}

export function createAttestedProjectsListHandler(
  env: Env,
  trusted: AttestedMcpDevice | null,
  deps: Dependencies = {},
) {
  return createAttestedDeviceReadHandler(env, trusted, PROJECTS_LIST_ACTION, "product_projects_list_action_invalid", deps);
}
