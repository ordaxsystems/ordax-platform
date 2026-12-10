/**
 * Authenticated D1 Device transport.
 *
 * These HTTP routes are used only by an enrolled Runtime with its Device
 * credential. They are not MCP tools and do not create grants or enqueue work.
 * Every mutation revalidates the token and the complete execution fence in D1.
 */
import {
  canonicalActionPayload,
  claimProductActionD1,
  startProductActionD1,
  renewProductActionLeaseD1,
  progressProductActionD1,
  reportProductActionD1,
  type ProductD1Database,
  type ProductD1ExecutionContext,
  type ProductD1RuntimeProvenance,
} from "./product_d1_action_store.ts";
import { readBoundedJsonObject } from "../src/request_json.ts";

export const PRODUCT_D1_DEVICE_TRANSPORT_PREFIX = "/v3/device/transport";
const CLAIM_PATH = PRODUCT_D1_DEVICE_TRANSPORT_PREFIX + "/claim";
const START_PATH = PRODUCT_D1_DEVICE_TRANSPORT_PREFIX + "/start";
const LEASE_PATH = PRODUCT_D1_DEVICE_TRANSPORT_PREFIX + "/lease";
const PROGRESS_PATH = PRODUCT_D1_DEVICE_TRANSPORT_PREFIX + "/progress";
const REPORT_PATH = PRODUCT_D1_DEVICE_TRANSPORT_PREFIX + "/report";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;
const RUNTIME_KINDS = new Set(["ordax-os", "desktop-agent", "mobile-client", "other"]);

type Json = Record<string, unknown>;

function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: {
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

function exactAllowedKeys(value: Json, allowed: readonly string[]): boolean {
  const permitted = new Set(allowed);
  return Object.keys(value).every(key => permitted.has(key));
}

function deviceCredentials(request: Request): { deviceId: string; token: string } | null {
  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const token = request.headers.get("x-ordax-device-token") ?? "";
  if (!isUuid(deviceId) || token.length < 32 || token.length > 512 || /[\r\n]/.test(token)) {
    return null;
  }
  return { deviceId, token };
}

async function sha256Hex(value: string | Uint8Array): Promise<string> {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytes(value: unknown): Uint8Array | null {
  if (typeof value !== "string" || value.length < 4 || value.length > 700000
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    return null;
  }
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes.byteLength > 0 && bytes.byteLength <= 524288 && bytesToBase64(bytes) === value
      ? bytes : null;
  } catch {
    return null;
  }
}

function runtimeProvenance(body: Json): ProductD1RuntimeProvenance | null {
  const hasKind = body.runtime_kind !== undefined;
  const hasVersion = body.agent_version !== undefined;
  if (!hasKind && !hasVersion) return { runtimeKind: null, agentVersion: null };
  if (!hasKind || !hasVersion || typeof body.runtime_kind !== "string"
      || !RUNTIME_KINDS.has(body.runtime_kind)
      || typeof body.agent_version !== "string"
      || body.agent_version.length < 1 || body.agent_version.length > 80
      || body.agent_version !== body.agent_version.trim()
      || /[\x00-\x1f\x7f]/u.test(body.agent_version)) return null;
  return { runtimeKind: body.runtime_kind as ProductD1RuntimeProvenance["runtimeKind"],
    agentVersion: body.agent_version };
}

function executionContext(body: Json): ProductD1ExecutionContext | null {
  const requestId = typeof body.job_id === "string" ? body.job_id.toLowerCase() : "";
  const effectId = typeof body.effect_id === "string" ? body.effect_id.toLowerCase() : "";
  const attemptId = typeof body.attempt_id === "string" ? body.attempt_id.toLowerCase() : "";
  const leaseId = typeof body.lease_id === "string" ? body.lease_id.toLowerCase() : "";
  const agentInstanceId = typeof body.agent_instance_id === "string"
    ? body.agent_instance_id.toLowerCase() : "";
  const bootId = typeof body.boot_id === "string" ? body.boot_id.trim() : "";
  const executionEpoch = Number.isSafeInteger(body.execution_epoch) && Number(body.execution_epoch) > 0
    ? Number(body.execution_epoch) : 0;
  if (![requestId, effectId, attemptId, leaseId, agentInstanceId].every(isUuid)
      || executionEpoch < 1 || bootId.length < 8 || bootId.length > 160
      || /[\x00-\x20\x7f]/u.test(bootId)) return null;
  return { requestId, effectId, attemptId, leaseId, executionEpoch, agentInstanceId, bootId };
}

function leaseSeconds(value: unknown): number | null {
  if (value === undefined) return 120;
  return typeof value === "number" && Number.isSafeInteger(value)
    && value >= 30 && value <= 300 ? value : null;
}

function invalidDeviceToken(result: { ok?: boolean; error?: string }): boolean {
  return result.ok === false && result.error === "invalid_device_token";
}

function statusForMutationError(error: string): number {
  if (error === "invalid_device_token") return 401;
  if (error === "lease_not_active" || error === "terminal_report_conflict"
      || error === "runtime_provenance_conflict") return 409;
  if (error === "product_action_payload_corrupt" || error === "product_action_unavailable") return 503;
  if (error === "result_digest_mismatch") return 422;
  return 400;
}

async function claim(request: Request, db: ProductD1Database): Promise<Response> {
  const credentials = deviceCredentials(request);
  if (!credentials) return json({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 16 * 1024);
  const allowed = ["agent_instance_id", "boot_id", "lease_seconds", "runtime_kind", "agent_version"];
  const identity = body ? executionContext({
    job_id: "00000000-0000-4000-8000-000000000000",
    effect_id: "00000000-0000-4000-8000-000000000000",
    attempt_id: "00000000-0000-4000-8000-000000000000",
    lease_id: "00000000-0000-4000-8000-000000000000",
    execution_epoch: 1,
    ...body,
  }) : null;
  const duration = body ? leaseSeconds(body.lease_seconds) : null;
  const provenance = body ? runtimeProvenance(body) : null;
  if (!body || !exactAllowedKeys(body, allowed) || !identity || duration === null || !provenance) {
    return json({ ok: false, error: "claim_invalid" }, 400);
  }

  const result = await claimProductActionD1(db, {
    deviceId: credentials.deviceId,
    tokenSha256: await sha256Hex(credentials.token),
    agentInstanceId: identity.agentInstanceId,
    bootId: identity.bootId,
    leaseSeconds: duration,
  });
  if (!result.ok) return json(result, statusForMutationError(result.error));
  if (!result.job) return json({ ok: true, job: null });

  const payloadJson = canonicalActionPayload(result.job.payload);
  if (payloadJson === null || await sha256Hex(payloadJson) !== String(result.job.payload_sha256).toLowerCase()) {
    return json({ ok: false, error: "product_action_payload_digest_mismatch" }, 503);
  }
  const payloadBytes = new TextEncoder().encode(payloadJson);
  return json({
    ok: true,
    job: {
      job_id: result.job.request_id,
      device_id: result.job.device_id,
      project_id: result.job.project_id,
      capability: result.job.capability,
      payload_canonical_b64: bytesToBase64(payloadBytes),
      payload_sha256: result.job.payload_sha256,
      effect_id: result.job.effect_id,
      attempt_id: result.job.attempt_id,
      lease_id: result.job.lease_id,
      execution_epoch: result.job.execution_epoch,
      agent_instance_id: result.job.agent_instance_id,
      boot_id: result.job.boot_id,
      lease_expires_at: result.job.lease_expires_at,
    },
  });
}

async function start(request: Request, db: ProductD1Database): Promise<Response> {
  const credentials = deviceCredentials(request);
  if (!credentials) return json({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 16 * 1024);
  const allowed = [
    "job_id", "effect_id", "attempt_id", "lease_id", "execution_epoch",
    "agent_instance_id", "boot_id", "runtime_kind", "agent_version",
  ];
  const context = body ? executionContext(body) : null;
  const provenance = body ? runtimeProvenance(body) : null;
  if (!body || !exactAllowedKeys(body, allowed) || !context || !provenance) {
    return json({ ok: false, error: "start_invalid" }, 400);
  }
  const result = await startProductActionD1(db, {
    deviceId: credentials.deviceId,
    tokenSha256: await sha256Hex(credentials.token),
    context,
    ...provenance,
  });
  if (!result.ok) return json(result, statusForMutationError(result.error));
  return json({ ok: true });
}

async function lease(request: Request, db: ProductD1Database): Promise<Response> {
  const credentials = deviceCredentials(request);
  if (!credentials) return json({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 16 * 1024);
  const allowed = [
    "job_id", "effect_id", "attempt_id", "lease_id", "execution_epoch",
    "agent_instance_id", "boot_id", "lease_seconds",
  ];
  const context = body ? executionContext(body) : null;
  const duration = body ? leaseSeconds(body.lease_seconds) : null;
  if (!body || !exactAllowedKeys(body, allowed) || !context || duration === null) {
    return json({ ok: false, error: "lease_invalid" }, 400);
  }
  const result = await renewProductActionLeaseD1(db, {
    deviceId: credentials.deviceId,
    tokenSha256: await sha256Hex(credentials.token),
    context,
    leaseSeconds: duration,
  });
  if (!result.ok) return json({ ok: false, error: result.error,
    lease_expires_at: null }, statusForMutationError(result.error));
  return json({ ok: true, lease_expires_at: result.lease_expires_at ?? null });
}

async function progress(request: Request, db: ProductD1Database): Promise<Response> {
  const credentials = deviceCredentials(request);
  if (!credentials) return json({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 32 * 1024);
  const allowed = [
    "job_id", "effect_id", "attempt_id", "lease_id", "execution_epoch",
    "agent_instance_id", "boot_id", "stage", "message", "progress_percent",
  ];
  const context = body ? executionContext(body) : null;
  const stage = typeof body?.stage === "string" ? body.stage.trim() : "";
  const message = body?.message === undefined || body.message === null ? null : body.message;
  const percent = body?.progress_percent === undefined || body.progress_percent === null
    ? null : body.progress_percent;
  if (!body || !exactAllowedKeys(body, allowed) || !context
      || stage.length < 1 || stage.length > 96
      || (message !== null && (typeof message !== "string" || message.length > 512))
      || (percent !== null && (typeof percent !== "number" || !Number.isSafeInteger(percent)
        || percent < 0 || percent > 100))) {
    return json({ ok: false, error: "progress_invalid" }, 400);
  }
  const result = await progressProductActionD1(db, {
    deviceId: credentials.deviceId,
    tokenSha256: await sha256Hex(credentials.token),
    context,
    stage,
    message: message as string | null,
    progressPercent: percent as number | null,
  });
  if (!result.ok) return json(result, statusForMutationError(result.error));
  return json({ ok: true });
}

async function report(request: Request, db: ProductD1Database): Promise<Response> {
  const credentials = deviceCredentials(request);
  if (!credentials) return json({ ok: false, error: "device_auth_required" }, 401);
  const body = await readBoundedJsonObject(request, 640 * 1024);
  const allowed = [
    "job_id", "effect_id", "attempt_id", "lease_id", "execution_epoch",
    "agent_instance_id", "boot_id", "runtime_kind", "agent_version",
    "report_id", "status", "result_canonical_b64", "result_sha256", "error_code",
  ];
  const context = body ? executionContext(body) : null;
  const provenance = body ? runtimeProvenance(body) : null;
  const reportId = typeof body?.report_id === "string" ? body.report_id.toLowerCase() : "";
  const resultBytes = base64ToBytes(body?.result_canonical_b64);
  const resultSha256 = typeof body?.result_sha256 === "string" ? body.result_sha256.toLowerCase() : "";
  const errorCode = body?.error_code === undefined || body.error_code === null ? null : body.error_code;
  if (!body || !exactAllowedKeys(body, allowed) || !context || !provenance || !isUuid(reportId)
      || !["succeeded", "failed", "cancelled"].includes(String(body.status))
      || !resultBytes || !HEX64.test(resultSha256)
      || (errorCode !== null && (typeof errorCode !== "string" || errorCode.length > 120))) {
    return json({ ok: false, error: "report_invalid" }, 400);
  }
  if (await sha256Hex(resultBytes) !== resultSha256) {
    return json({ ok: false, error: "result_digest_mismatch" }, 422);
  }
  let resultJsonCanonical: string;
  let parsed: unknown;
  try {
    resultJsonCanonical = new TextDecoder("utf-8", { fatal: true }).decode(resultBytes);
    parsed = JSON.parse(resultJsonCanonical);
  } catch {
    return json({ ok: false, error: "report_invalid" }, 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return json({ ok: false, error: "report_invalid" }, 400);
  }
  const result = await reportProductActionD1(db, {
    deviceId: credentials.deviceId,
    tokenSha256: await sha256Hex(credentials.token),
    context,
    ...provenance,
    reportId,
    status: body.status as "succeeded" | "failed" | "cancelled",
    resultJsonCanonical,
    resultSha256,
    errorCode: errorCode as string | null,
  });
  if (!result.ok) return json(result, statusForMutationError(result.error));
  return json(result);
}

export async function handleProductD1DeviceTransport(
  request: Request,
  db: ProductD1Database,
): Promise<Response> {
  const path = new URL(request.url).pathname;
  if (![CLAIM_PATH, START_PATH, LEASE_PATH, PROGRESS_PATH, REPORT_PATH].includes(path)) {
    return json({ ok: false, error: "not_found" }, 404);
  }
  if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
  try {
    switch (path) {
      case CLAIM_PATH: return await claim(request, db);
      case START_PATH: return await start(request, db);
      case LEASE_PATH: return await lease(request, db);
      case PROGRESS_PATH: return await progress(request, db);
      case REPORT_PATH: return await report(request, db);
      default: return json({ ok: false, error: "not_found" }, 404);
    }
  } catch {
    return json({ ok: false, error: "product_action_unavailable" }, 503);
  }
}
