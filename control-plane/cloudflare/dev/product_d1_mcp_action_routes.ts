/**
 * Authenticated DEV Product MCP action boundary backed only by D1.
 * Reuses the canonical action policy and response validators; no new MCP tool
 * is exposed on the unauthenticated, read-only diagnostic surface.
 */
import {
  authenticateProductMcpClientRequest,
  type ProductAuthEnv,
} from "../src/product_auth.ts";
import { createAttestedDeviceActionHandler } from "../src/product_mcp_attested_device_action.ts";
import { createCanonicalProductMcpReadHandlers } from "../src/product_mcp_reads.ts";
import {
  enqueueProductActionD1,
  ensureProductMcpTargetDiscoveryD1,
  getProductActionD1,
  listCanonicalProductTargetsD1,
  listRecentProductMcpActionsD1,
  type ProductD1Database,
} from "./product_d1_action_store.ts";

type Env = ProductAuthEnv & {
  DB: ProductD1Database;
  PRODUCT_DESKTOP_LOGIN_REQUIRED?: string;
};

const ACTIONS_PATH = "/v3/mcp/actions";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

async function createAction(request: Request, env: Env): Promise<Response> {
  const identity = await authenticateProductMcpClientRequest(request, env);
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  const handler = createAttestedDeviceActionHandler(env as never, {
    ownerUserId: identity.ownerUserId,
    clientId: identity.clientId,
    deviceId: null,
  }, {
    authenticate: async () => identity,
    listTargets: async (_ignored, input) => listCanonicalProductTargetsD1(env.DB, input),
    enqueue: async (_ignored, input) => enqueueProductActionD1(env.DB, {
      ownerUserId: input.ownerUserId,
      spaceId: input.spaceId,
      projectId: input.projectId,
      deviceId: input.deviceId,
      clientKind: input.clientKind,
      clientId: input.clientId,
      capability: input.capability,
      accessMode: input.accessMode,
      payload: input.payload,
      idempotencyKey: input.idempotencyKey,
      expiresAtMs: Date.parse(input.expiresAt),
    }),
  } as never);
  return handler(request);
}

async function readAction(request: Request, env: Env, requestId: string): Promise<Response> {
  const identity = await authenticateProductMcpClientRequest(request, env);
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  const reads = createCanonicalProductMcpReadHandlers(env as never, {
    authenticate: async () => identity,
    getAction: async (_ignored, input) => getProductActionD1(env.DB, input),
  });
  return reads.getAction(request, requestId);
}

async function readRecentActions(request: Request, env: Env): Promise<Response> {
  const identity = await authenticateProductMcpClientRequest(request, env);
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  const url = new URL(request.url);
  const deviceId = (url.searchParams.get("device_id") ?? "").toLowerCase();
  const pendingRaw = url.searchParams.get("pending_only") ?? "false";
  const limitRaw = url.searchParams.get("limit") ?? "20";
  const limit = Number(limitRaw);
  if (!UUID.test(deviceId) || (pendingRaw !== "true" && pendingRaw !== "false")
      || !/^(?:[1-9]|1\d|20)$/.test(limitRaw) || !Number.isInteger(limit)
      || limit < 1 || limit > 20) {
    return json({ ok: false, error: "product_action_history_invalid" }, 400);
  }
  try {
    const discovery = await ensureProductMcpTargetDiscoveryD1(env.DB, identity.ownerUserId, identity.clientId);
    if (discovery.ok !== true) {
      return json({ ok: false, error: discovery.error ?? "product_target_discovery_grant_failed" }, 403);
    }
    const targets = await listCanonicalProductTargetsD1(env.DB, {
      ownerUserId: identity.ownerUserId,
      clientKind: identity.clientKind,
      clientId: identity.clientId,
    });
    if (targets.ok !== true || !Array.isArray(targets.targets)
        || !targets.targets.some(target => target.device_id === deviceId)) {
      return json({ ok: false, error: "product_action_history_device_unavailable" }, 403);
    }
    const result = await listRecentProductMcpActionsD1(env.DB, {
      ownerUserId: identity.ownerUserId,
      clientId: identity.clientId,
      deviceId,
      pendingOnly: pendingRaw === "true",
      limit,
    });
    if (result.ok !== true) {
      const status = result.error === "product_owner_auth_ineligible" ? 403 : 502;
      return json({ ok: false, error: result.error ?? "product_action_history_invalid_response" }, status);
    }
    return json({ ok: true, device_id: deviceId, actions: result.actions });
  } catch {
    return json({ ok: false, error: "product_action_history_unavailable" }, 503);
  }
}

export async function handleProductD1McpActionRoutes(request: Request, env: Env): Promise<Response | null> {
  const path = new URL(request.url).pathname;
  if (path === ACTIONS_PATH) {
    if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
    try { return await createAction(request, env); }
    catch { return json({ ok: false, error: "product_action_unavailable" }, 503); }
  }
  if (path === ACTIONS_PATH + "/recent") {
    if (request.method !== "GET") return json({ ok: false, error: "method_not_allowed" }, 405);
    return readRecentActions(request, env);
  }
  const match = path.match(new RegExp("^" + ACTIONS_PATH + "/([0-9a-f-]{36})$", "i"));
  if (match) {
    if (request.method !== "GET") return json({ ok: false, error: "method_not_allowed" }, 405);
    if (!UUID.test(match[1])) return json({ ok: false, error: "product_request_id_invalid" }, 400);
    return readAction(request, env, match[1].toLowerCase());
  }
  return null;
}
