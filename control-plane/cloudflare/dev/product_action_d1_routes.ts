/**
 * DEV D1 Owner routes for the product action lifecycle (store #17-#26).
 * Owner enqueue, read and recent-history over the D1 action store
 * (./product_d1_action_store.ts, migrations 0001-0002). The Device side of
 * the cycle (claim, start, lease, progress, report; #18 and #20-#24) already
 * has its routes in ./product_d1_device_transport.ts under
 * /v3/device/transport; the authenticated_* RPC variants (#19-#24) are thin
 * wrappers over the same canonical functions, so they share the same store
 * functions and the same transport routes and need no separate Owner route.
 *
 * Owner identity comes only from the verified Supabase JWT
 * (authenticateProductRequest + authorizeProductOwnerIdentity); the Owner
 * never supplies owner_user_id in a body or query. Eligibility stays
 * fail-closed inside the store (product_owner_auth_eligibility).
 *
 * Order (canonical): unknown paths return null so the DEV dispatcher falls
 * through; known paths authenticate first, then the method, then the shape,
 * then the store. A get that finds nothing returns 404 without saying
 * whether the identity, the eligibility or the request itself failed, so a
 * caller cannot probe arbitrary request IDs. A stored result whose bytes do
 * not parse returns 503 with the store's own error.
 */
import { authenticateProductRequest, authorizeProductOwnerIdentity, type ProductAuthEnv } from "../src/product_auth.ts";
import { hasExactQueryParameters } from "../src/request_query.ts";
import { readBoundedJsonObject } from "../src/request_json.ts";
import {
  enqueueProductActionD1,
  getProductActionD1,
  listRecentProductMcpActionsD1,
  type ProductD1Database,
} from "./product_d1_action_store.ts";

export type ProductOwnerActionD1Env = ProductAuthEnv & {
  DB: ProductD1Database;
};

type Json = Record<string, unknown>;

export const PRODUCT_OWNER_ACTIONS_PATH = "/v3/owner/actions";
export const PRODUCT_OWNER_ACTIONS_RECENT_PATH = "/v3/owner/actions/recent";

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

function isObject(value: unknown): value is Json {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

function exactKeys(value: Json, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length
    && Object.keys(value).every((key) => keys.includes(key));
}

async function owner(request: Request, env: ProductOwnerActionD1Env): Promise<string | Response> {
  const identity = await authenticateProductRequest(request, env);
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  const ownerIdentity = authorizeProductOwnerIdentity(identity, env);
  if (!ownerIdentity.ok) return json({ ok: false, error: ownerIdentity.error }, ownerIdentity.status);
  return ownerIdentity.ownerUserId;
}

type EnqueueBody = {
  spaceId: string | null;
  projectId: string | null;
  deviceId: string;
  clientKind: "ordax-web" | "ordax-mobile" | "product-mcp";
  clientId: string;
  capability: string;
  accessMode: "read" | "write";
  payload: Json;
  idempotencyKey: string;
  expiresAtMs: number;
};

const ENQUEUE_KEYS = [
  "space_id",
  "project_id",
  "device_id",
  "client_kind",
  "client_id",
  "capability",
  "access_mode",
  "payload",
  "idempotency_key",
  "expires_at_ms",
] as const;

function parseEnqueueBody(body: unknown): EnqueueBody | null {
  if (!isObject(body) || !exactKeys(body, ENQUEUE_KEYS)) return null;
  const spaceId = body.space_id;
  const projectId = body.project_id;
  const deviceId = body.device_id;
  const clientKind = body.client_kind;
  const clientId = body.client_id;
  const capability = body.capability;
  const accessMode = body.access_mode;
  const payload = body.payload;
  const idempotencyKey = body.idempotency_key;
  const expiresAtMs = body.expires_at_ms;
  if (spaceId !== null && typeof spaceId !== "string") return null;
  if (projectId !== null && typeof projectId !== "string") return null;
  if (typeof deviceId !== "string" || typeof clientId !== "string"
    || typeof capability !== "string" || typeof idempotencyKey !== "string") return null;
  if (clientKind !== "ordax-web" && clientKind !== "ordax-mobile" && clientKind !== "product-mcp") return null;
  if (accessMode !== "read" && accessMode !== "write") return null;
  if (!isObject(payload)) return null;
  if (typeof expiresAtMs !== "number" || !Number.isFinite(expiresAtMs)) return null;
  return {
    spaceId,
    projectId,
    deviceId,
    clientKind,
    clientId,
    capability,
    accessMode,
    payload,
    idempotencyKey,
    expiresAtMs,
  };
}

function enqueueStatus(error: string): number {
  if (error === "product_action_invalid") return 400;
  if (error === "idempotency_conflict") return 409;
  return 403;
}

async function enqueueAction(
  request: Request,
  env: ProductOwnerActionD1Env,
  ownerUserId: string,
): Promise<Response> {
  if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
  const input = parseEnqueueBody(await readBoundedJsonObject(request, 256 * 1024));
  if (!input) return json({ ok: false, error: "product_action_enqueue_invalid" }, 400);
  try {
    const result = await enqueueProductActionD1(env.DB, {
      ownerUserId,
      spaceId: input.spaceId,
      projectId: input.projectId,
      deviceId: input.deviceId,
      clientKind: input.clientKind,
      clientId: input.clientId,
      capability: input.capability,
      accessMode: input.accessMode,
      payload: input.payload,
      idempotencyKey: input.idempotencyKey,
      expiresAtMs: input.expiresAtMs,
    });
    return json(result, result.ok ? 200 : enqueueStatus(result.error));
  } catch {
    return json({ ok: false, error: "product_action_d1_unavailable" }, 503);
  }
}

async function readAction(
  request: Request,
  env: ProductOwnerActionD1Env,
  ownerUserId: string,
  requestId: string,
  url: URL,
): Promise<Response> {
  if (request.method !== "GET") return json({ ok: false, error: "method_not_allowed" }, 405);
  if (!isUuid(requestId) || !hasExactQueryParameters(url, ["client_kind", "client_id"])) {
    return json({ ok: false, error: "product_action_read_invalid" }, 400);
  }
  const clientKind = url.searchParams.get("client_kind") ?? "";
  const clientId = url.searchParams.get("client_id") ?? "";
  if (clientKind !== "ordax-web" && clientKind !== "ordax-mobile" && clientKind !== "product-mcp") {
    return json({ ok: false, error: "product_action_read_invalid" }, 400);
  }
  if (clientId.length === 0) {
    return json({ ok: false, error: "product_action_read_invalid" }, 400);
  }
  try {
    const result = await getProductActionD1(env.DB, {
      ownerUserId,
      clientKind,
      clientId,
      requestId,
    });
    if (result === null) return json({ ok: false, error: "product_action_not_found" }, 404);
    if (result.ok === false) return json(result, 503);
    return json(result, 200);
  } catch {
    return json({ ok: false, error: "product_action_d1_unavailable" }, 503);
  }
}

async function listRecentActions(
  request: Request,
  env: ProductOwnerActionD1Env,
  ownerUserId: string,
  url: URL,
): Promise<Response> {
  if (request.method !== "GET") return json({ ok: false, error: "method_not_allowed" }, 405);
  if (!hasExactQueryParameters(url, ["client_id", "device_id", "pending_only", "limit"])) {
    return json({ ok: false, error: "product_action_history_invalid" }, 400);
  }
  const clientId = url.searchParams.get("client_id") ?? "";
  const deviceId = url.searchParams.get("device_id") ?? "";
  const pendingOnly = url.searchParams.get("pending_only") ?? "";
  const limit = Number(url.searchParams.get("limit") ?? "");
  if (clientId.length === 0 || !isUuid(deviceId)
    || (pendingOnly !== "true" && pendingOnly !== "false")
    || !Number.isInteger(limit)) {
    return json({ ok: false, error: "product_action_history_invalid" }, 400);
  }
  try {
    const result = await listRecentProductMcpActionsD1(env.DB, {
      ownerUserId,
      clientId,
      deviceId,
      pendingOnly: pendingOnly === "true",
      limit,
    });
    return json(result, result.ok ? 200 : result.error === "product_action_history_invalid" ? 400 : 403);
  } catch {
    return json({ ok: false, error: "product_action_d1_unavailable" }, 503);
  }
}

export async function handleProductOwnerActionD1Routes(
  request: Request,
  env: ProductOwnerActionD1Env,
): Promise<Response | null> {
  const url = new URL(request.url);
  const pathname = url.pathname;
  if (pathname === PRODUCT_OWNER_ACTIONS_RECENT_PATH) {
    const ownerUserId = await owner(request, env);
    if (ownerUserId instanceof Response) return ownerUserId;
    return listRecentActions(request, env, ownerUserId, url);
  }
  if (pathname === PRODUCT_OWNER_ACTIONS_PATH) {
    const ownerUserId = await owner(request, env);
    if (ownerUserId instanceof Response) return ownerUserId;
    return enqueueAction(request, env, ownerUserId);
  }
  if (pathname.startsWith(PRODUCT_OWNER_ACTIONS_PATH + "/")) {
    const ownerUserId = await owner(request, env);
    if (ownerUserId instanceof Response) return ownerUserId;
    return readAction(request, env, ownerUserId, pathname.slice(PRODUCT_OWNER_ACTIONS_PATH.length + 1), url);
  }
  return null;
}
