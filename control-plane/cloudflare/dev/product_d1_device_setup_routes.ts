/**
 * DEV D1 routes for product device setup (POST /v3/device/setup).
 *
 * D1 port of the canonical handler in control-plane/cloudflare/src/
 * product_device_setup.ts, over enrollProductDeviceD1 and
 * identifyProductDeviceD1. The enroll operation authenticates the owner with
 * the verified Supabase JWT (authenticateProductRequest); the identify
 * operation authenticates with the enrolled device token header only, as the
 * canonical handler does (an owner bearer is never a substitute for the
 * device token).
 *
 * D1 adaptations:
 * - The canonical handler does not map product_owner_auth_ineligible (it
 *   would fall through to its default 502). The D1 route maps it to 403,
 *   like the other D1 owner routes: the owner is known and authenticated,
 *   but not eligible.
 *
 * DEV only. No remote D1 migration or Worker redeploy is implied by this
 * file.
 */

import {
  authenticateProductRequest,
  type ProductAuthEnv,
} from "../src/product_auth.ts";
import { readBoundedJsonObject } from "../src/request_json.ts";
import {
  isUuid,
  sha256Hex,
  type ProductD1Database,
} from "./product_d1_action_store.ts";
import {
  enrollProductDeviceD1,
  identifyProductDeviceD1,
} from "./product_d1_device_identity_store.ts";

export const PRODUCT_DEVICE_SETUP_D1_PATH = "/v3/device/setup";
const DEVICE_TOKEN_HEADER = "X-Ordax-Device-Token";
const HEX64 = /^[0-9a-f]{64}$/;
const CONTROL_CHARACTER = /[\x00-\x1f\x7f]/;
const DEVICE_KINDS: ReadonlySet<string> = new Set([
  "desktop",
  "laptop",
  "mobile",
  "server",
  "other",
]);
const DEVICE_CHANNELS: ReadonlySet<string> = new Set([
  "stable",
  "development",
]);

export type ProductDeviceSetupD1Env = ProductAuthEnv & {
  DB: ProductD1Database;
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function error(status: number, code: string): Response {
  return json(status, { ok: false, error: code });
}

function requestInvalid(): Response {
  return error(400, "request_invalid");
}

function operationNotAllowed(): Response {
  return error(400, "operation_not_allowed");
}

function enrollErrorResponse(code: string): Response {
  if (code === "device_enrollment_invalid") return error(400, code);
  if (code === "device_owner_not_found") return error(403, code);
  if (code === "device_owner_mismatch") return error(403, code);
  if (code === "product_owner_auth_ineligible") return error(403, code);
  if (code === "device_credential_conflict") return error(409, code);
  if (code === "device_credential_missing") return error(409, code);
  if (code === "enrollment_rate_limited") return error(429, code);
  return error(502, "product_device_setup_failed");
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export async function handleProductDeviceSetupD1Routes(
  request: Request,
  env: ProductDeviceSetupD1Env,
): Promise<Response | null> {
  const url = new URL(request.url);
  if (url.pathname !== PRODUCT_DEVICE_SETUP_D1_PATH) return null;
  try {
    if (request.method !== "POST") {
      return error(405, "method_not_allowed");
    }
    let body: Awaited<ReturnType<typeof readBoundedJsonObject>>;
    try {
      body = await readBoundedJsonObject(request, 16 * 1024);
    } catch {
      return requestInvalid();
    }
    if (body === null) return requestInvalid();
    const operation = asString(body.operation);
    const machineBindingSha256 = asString(
      body.machine_binding_sha256,
    ).toLowerCase();
    if (!HEX64.test(machineBindingSha256)) return requestInvalid();

    if (operation === "identify") {
      const rawToken = request.headers.get(DEVICE_TOKEN_HEADER) ?? "";
      if (rawToken.length < 32 || rawToken.length > 512) {
        return error(401, "device_auth_required");
      }
      const tokenSha256 = await sha256Hex(rawToken);
      const identified = await identifyProductDeviceD1(env.DB, {
        tokenSha256,
        machineBindingSha256,
      });
      if (!identified.ok || !isUuid(identified.device_id)) {
        return error(401, "device_token_invalid");
      }
      return json(200, {
        ok: true,
        protocol: "cloudflare-v3",
        device_id: identified.device_id,
      });
    }

    if (operation !== "enroll") return operationNotAllowed();
    const tokenSha256 = asString(body.token_sha256).toLowerCase();
    const deviceName = asString(body.device_name).trim();
    const deviceKind = asString(body.device_kind);
    const channel = asString(body.channel);
    if (
      !HEX64.test(tokenSha256) ||
      deviceName.length < 1 ||
      deviceName.length > 120 ||
      CONTROL_CHARACTER.test(deviceName) ||
      !DEVICE_KINDS.has(deviceKind) ||
      !DEVICE_CHANNELS.has(channel)
    ) {
      return requestInvalid();
    }
    const auth = await authenticateProductRequest(request, env);
    if (!auth.ok) return error(auth.status, auth.error);
    const subjectId = auth.claims.sub;
    if (!isUuid(subjectId)) {
      return error(403, "device_owner_invalid");
    }
    const enrolled = await enrollProductDeviceD1(env.DB, {
      ownerUserId: subjectId,
      deviceName,
      deviceKind,
      channel,
      tokenSha256,
      machineBindingSha256,
    });
    if (!enrolled.ok || !isUuid(enrolled.device_id)) {
      return enrollErrorResponse(
        enrolled.ok ? "product_device_setup_failed" : enrolled.error,
      );
    }
    return json(200, {
      ok: true,
      protocol: "cloudflare-v3",
      device_id: enrolled.device_id,
    });
  } catch {
    return error(503, "product_device_setup_unavailable");
  }
}
