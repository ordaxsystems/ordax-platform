import { authenticateProductMcpClientRequest, type ProductAuthEnv, type VerifiedProductMcpClient } from "./product_auth.ts";
import { scheduleProductDeviceWake } from "./product_device_wake.ts";
import {
  confirmCentralDeviceSession,
  openCentralDeviceSession,
  pollCentralDeviceSession,
  resolveCentralDeviceSession,
} from "./product_central_device_session_store.ts";
import { ProductPostgresError, type ProductPostgresEnv } from "./product_postgres_store.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";
import { readBoundedJsonObject } from "./request_json.ts";
import { MAX_MCP_REQUEST_BYTES, validMcpToolCallEnvelope } from "./mcp_http.ts";

type Env = ProductAuthEnv & ProductPostgresEnv & {
  // Rollout must be explicitly approved. Missing config fails closed.
  PRODUCT_GENERIC_MCP_SESSION_ENABLED?: string;
};
export const PRODUCT_DEVICE_CENTRAL_SESSION_PATH = "/v3/product/device/central-session";
const TOKEN = /^[\x21-\x7e]{32,512}$/;

function json(value: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return Response.json(value, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff", ...extra },
  });
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * A correlation marker NEVER grants authority. Product OAuth + a fresh
 * PostgreSQL challenge + Runtime confirmation + per-action grants are always
 * required, for every client alike.
 *
 * Session admission is vendor-neutral and has exactly ONE path: ANY signed
 * OAuth Product MCP client (clientKind "product-mcp") is admitted on its own
 * signed OAuth identity alone. The marker is derived only from that client's
 * own signed OAuth claims (its client_id) — no vendor namespace, provider
 * name, or per-AI special case is involved, and no client can present
 * another client's marker. No _meta at all is required.
 *
 * REMOVED 2026-12-07 (owner order; PR #467's compatibility decision
 * superseded): the two legacy correlation namespaces — the ChatGPT
 * conversation marker and the Forge Native nonce (which additionally
 * required a bound Forge instance and its own rollout flag). Both consumers are
 * signed Product MCP OAuth clients, so the generic path admits them
 * unchanged — the ChatGPT client keeps working with no marker, and the
 * Forge Native client (offline at removal time, host stuck at
 * store_create_started) is admitted the same way when it returns, with no
 * nonce and no instance binding required for admission. Any legacy
 * vendor-namespace value a client still sends is IGNORED here: it neither
 * admits nor denies, and it never reaches the session store. The
 * per-conversation sessions those markers used to open
 * are superseded by one per-client session; device binding and Owner
 * selection were already keyed per (owner, client_id), so no Owner action
 * is needed beyond the normal first challenge under the new marker.
 *
 * One vendor-specific correlation remains, deliberately, in
 * verifiedMcpRetryDigest (mcp_http.ts): the ChatGPT per-conversation marker
 * is still accepted there as a retry-correlation input until 2027-03-31,
 * because Forge App writes from the ChatGPT client hard-require a digest
 * and no verified standard-MCP-session-id correlation exists for that
 * client yet. See the dated cut note there. Admission itself no longer
 * reads any vendor namespace.
 */
type VerifiedClientProof = Extract<VerifiedProductMcpClient, { ok: true }>;
type CentralMarkerContext = Readonly<{
  marker: string | null;
  verifiedClientProof: VerifiedClientProof | null;
}>;

/** A verified client identity is reusable only in this request's open/resolve
 * call. Nothing survives the request or substitutes for the fresh SQL check. */
async function centralSessionContext(
  request: Request, env?: Env,
  authenticateMcp: typeof authenticateProductMcpClientRequest = authenticateProductMcpClientRequest,
): Promise<CentralMarkerContext> {
  const denied = { marker: null, verifiedClientProof: null } as const;
  const body = await readBoundedJsonObject(request.clone(), MAX_MCP_REQUEST_BYTES);
  if (!validMcpToolCallEnvelope(body)) return denied;
  // Generic Product MCP admission (any AI, no vendor namespace): admission
  // is decided ONLY by the signed OAuth identity. Any _meta a client sends
  // — including any removed legacy vendor namespace — is ignored: it is not
  // read, not validated and not hashed.
  // This is correlation ONLY: the same PostgreSQL session store, Owner
  // central selection, Runtime confirmation and per-action grants still
  // apply, exactly as for the removed legacy namespaces.
  // Per-client marker is intended: device binding and Owner selection are
  // keyed per (owner, client_id) in the session store, so every session of
  // the same client shares one Central session. A per-conversation marker
  // would split one client's device binding into many sessions with no
  // consumer for them.
  // Rollout is explicitly flag-gated; missing config fails closed. A client
  // without a signed OAuth token, or whose clientKind is not "product-mcp",
  // is denied here, before any session is opened.
  if (!env || env.PRODUCT_GENERIC_MCP_SESSION_ENABLED !== "enabled") return denied;
  const identity = await authenticateMcp(request.clone(), env);
  if (!identity.ok || identity.clientKind !== "product-mcp") return denied;
  return { marker: "product-mcp-v1:" + identity.clientId, verifiedClientProof: identity };
}

export async function centralSessionMarker(
  request: Request, env?: Env,
): Promise<string | null> {
  return (await centralSessionContext(request, env)).marker;
}

export async function openCentralSessionFromMcp(
  request: Request,
  env: Env,
  deps: {
    open?: typeof openCentralDeviceSession;
    authenticate?: typeof authenticateProductMcpClientRequest;
    signalWake?: typeof scheduleProductDeviceWake;
    scheduleWake?: (wake: Promise<void>) => void;
  } = {},
): Promise<Response> {
  const authenticate = deps.authenticate ?? authenticateProductMcpClientRequest;
  const context = await centralSessionContext(request, env, authenticate);
  if (!context.marker) return json({ ok: false, error: "central_session_marker_required" }, 409);
  // centralSessionContext already verified this exact signed OAuth client
  // (the generic Product MCP identity); do not verify
  // the same JWT twice in one request.
  const identity = context.verifiedClientProof ?? await authenticate(request, env);
  if (!identity.ok) return json({ ok: false, error: identity.error }, identity.status);
  try {
    const result = await (deps.open ?? openCentralDeviceSession)(env, {
      ownerUserId: identity.ownerUserId,
      clientId: identity.clientId,
      sessionSha256: await sha256(context.marker),
    });
    if (result.ok !== true) {
      const code = typeof result.error === "string" ? result.error : "central_session_unavailable";
      const status = code === "central_owner_selection_in_progress" ? 409
        : code === "central_device_target_ambiguous" ? 409
        : code === "central_device_offline" || code === "central_device_runtime_not_ready" ? 409
        : code === "central_device_target_missing" ? 403
        : code === "central_session_revoked" ? 403 : 503;
      return json({ ok: false, error: code }, status);
    }
    // SQL alone selects the eligible target. Notify its existing Runtime that
    // a challenge is waiting; the wake contains no challenge ID, grant or token.
    // Confirmation remains mandatory and the heartbeat fallback stays intact.
    if (result.status === "pending" && isCanonicalUuid(result.device_id)) {
      try {
        await (deps.signalWake ?? scheduleProductDeviceWake)(
          env, result.device_id, deps.scheduleWake,
        );
      } catch {
        // Best-effort notification must never invalidate the SQL challenge.
      }
    }
    return json(result, result.status === "pending" || result.status === "awaiting_owner" ? 202 : 200);
  } catch (error) {
    if (error instanceof ProductPostgresError) return json({ ok: false, error: error.code }, error.status);
    return json({ ok: false, error: "central_session_unavailable" }, 503);
  }
}

export async function resolveCentralSessionFromMcp(
  request: Request,
  env: Env,
  deps: {
    resolve?: typeof resolveCentralDeviceSession;
    authenticate?: typeof authenticateProductMcpClientRequest;
  } = {},
) {
  const authenticate = deps.authenticate ?? authenticateProductMcpClientRequest;
  const context = await centralSessionContext(request, env, authenticate);
  if (!context.marker) return { ok: false as const, error: "central_session_marker_required" };
  const identity = context.verifiedClientProof ?? await authenticate(request, env);
  if (!identity.ok) return { ok: false as const, error: identity.error };
  try {
    const result = await (deps.resolve ?? resolveCentralDeviceSession)(env, {
      ownerUserId: identity.ownerUserId,
      clientId: identity.clientId,
      sessionSha256: await sha256(context.marker),
    });
    if (result.ok !== true || !isCanonicalUuid(result.device_id)) {
      // A failed resolve never grants anything, but when the backend names
      // the waiting Owner ticket, carry its challenge_id so the tool error
      // can show it to the Owner for confirmation. The resolve RPC today
      // only reports unbound/revoked, so this is a forward-compatible
      // passthrough, not a new authority.
      return { ok: false as const, error: result.error ?? "central_session_unbound",
        ...(isCanonicalUuid(result.challenge_id) ? { challenge_id: result.challenge_id } : {}),
      };
    }
    return {
      ok: true as const,
      ownerUserId: identity.ownerUserId,
      clientId: identity.clientId,
      deviceId: result.device_id,
      requestId: result.request_id ?? null,
      expiresAt: result.expires_at ?? null,
    };
  } catch (error) {
    return {
      ok: false as const,
      error: error instanceof ProductPostgresError ? error.code : "central_session_unavailable",
    };
  }
}

/**
 * Device-side poll/confirm transport. Raw device tokens are hashed in memory
 * and never returned or stored by this handler. Polling/confirmation creates
 * no capability grant; it only attests which already-authorized PC owns the
 * current Product-MCP session.
 */
export async function handleProductDeviceCentralSession(
  request: Request,
  env: ProductPostgresEnv,
  deps: {
    poll?: typeof pollCentralDeviceSession;
    confirm?: typeof confirmCentralDeviceSession;
  } = {},
): Promise<Response> {
  const deviceId = request.headers.get("X-Ordax-Device-Id") ?? "";
  const token = request.headers.get("X-Ordax-Device-Token") ?? "";
  if (!isCanonicalUuid(deviceId) || !TOKEN.test(token)) {
    return json({ ok: false, error: "product_device_unauthorized" }, 401);
  }
  const tokenSha256 = await sha256(token);
  try {
    if (request.method === "GET") {
      const result = await (deps.poll ?? pollCentralDeviceSession)(env, { deviceId, tokenSha256 });
      if (result.ok !== true && result.error === "product_device_unauthorized") {
        return json({ ok: false, error: result.error }, 401);
      }
      return json(result, result.ok === true ? 200 : 503);
    }
    if (request.method !== "POST") {
      return json({ ok: false, error: "method_not_allowed" }, 405, { allow: "GET, POST" });
    }
    const mime = (request.headers.get("content-type") ?? "").split(";", 1)[0].trim().toLowerCase();
    if (mime !== "application/json") return json({ ok: false, error: "content_type_invalid" }, 415);
    const body = await readBoundedJsonObject(request, 4096);
    const challengeId = body && typeof body.challenge_id === "string" ? body.challenge_id : "";
    if (!isCanonicalUuid(challengeId) || !body || Object.keys(body).length !== 1) {
      return json({ ok: false, error: "central_session_challenge_invalid" }, 400);
    }
    const result = await (deps.confirm ?? confirmCentralDeviceSession)(env, {
      deviceId, tokenSha256, challengeId,
    });
    if (result.ok !== true) {
      const code = result.error ?? "central_session_unavailable";
      const status = code === "product_device_unauthorized" ? 401
        : code === "central_device_grant_revoked" || code === "central_session_revoked" ? 403
        : code === "central_session_challenge_invalid" || code === "central_session_challenge_expired" ? 409
        : 503;
      return json({ ok: false, error: code }, status);
    }
    return json(result);
  } catch (error) {
    if (error instanceof ProductPostgresError) return json({ ok: false, error: error.code }, error.status);
    return json({ ok: false, error: "central_session_unavailable" }, 503);
  }
}

