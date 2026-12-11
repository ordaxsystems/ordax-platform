/**
 * Central durable conversation sessions (RPCs #34-#36): the durable
 * request-to-ChatGPT-conversation binding.
 *
 * Trusted-server operations only: bind and verify require the Owner to
 * stay eligible (fail-closed) and a live product-mcp read grant for the
 * exact client, device and scope. Revocation is never blocked by the
 * eligibility gate, so the system can always revoke. Only the SHA-256 of
 * the provider correlation marker is stored, never the marker itself.
 * There is no model-facing route and no public HTTP route for these
 * operations.
 *
 * Storage-only: the public MCP must not mount these methods before Owner
 * authentication, grant issuance/revocation, and enqueue are migrated.
 * D1 batch() is the transaction boundary; never issue BEGIN/COMMIT on D1.
 */

import {
  isUuid,
  ownerEligible,
  resultRows,
  sha256Hex,
  type ProductD1Database,
} from "./product_d1_action_store.ts";

const CENTRAL_BINDING_WINDOW_MS = 30 * 60 * 1000;

export type ProductD1CentralSessionRecord = Readonly<{
  ownerUserId: string;
  clientId: string;
  deviceId: string;
  spaceId: string | null;
  projectId: string | null;
  requestId: string;
  conversationId: string;
  sessionId: string;
}>;

const CENTRAL_CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/;
const CENTRAL_WEB_ID = /^[A-Za-z0-9_-]{8,128}$/;
const CENTRAL_SESSION_CONTROL = /[\x00-\x20\x7f]/u;

function validCentralSessionRecord(record: ProductD1CentralSessionRecord): boolean {
  return (
    typeof record === "object" &&
    record !== null &&
    isUuid(record.ownerUserId) &&
    isUuid(record.deviceId) &&
    isUuid(record.requestId) &&
    ((record.spaceId === null && record.projectId === null) ||
      (typeof record.spaceId === "string" &&
        isUuid(record.spaceId) &&
        typeof record.projectId === "string" &&
        isUuid(record.projectId))) &&
    typeof record.clientId === "string" &&
    CENTRAL_CLIENT_ID.test(record.clientId) &&
    typeof record.conversationId === "string" &&
    CENTRAL_WEB_ID.test(record.conversationId) &&
    typeof record.sessionId === "string" &&
    record.sessionId.length >= 8 &&
    record.sessionId.length <= 256 &&
    !CENTRAL_SESSION_CONTROL.test(record.sessionId)
  );
}

async function centralReadGrantEligibleD1(
  db: ProductD1Database,
  record: ProductD1CentralSessionRecord,
  now: number,
): Promise<boolean> {
  const rows = await db
    .prepare(
      "SELECT 1 AS eligible FROM product_remote_grant_capabilities gc " +
        "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id " +
        "JOIN product_devices d ON d.device_id=gg.device_id AND d.owner_user_id=gg.owner_user_id " +
        "WHERE gg.owner_user_id=? AND gg.client_kind='product-mcp' AND gg.client_id=? " +
        "AND gg.device_id=? AND gg.space_id IS ? AND gg.project_id IS ? AND gg.state='active' " +
        "AND d.state='active' AND (gg.valid_until_ms IS NULL OR gg.valid_until_ms>?) " +
        "AND gc.access_mode='read' " +
        "AND ((? IS NULL AND ? IS NULL AND gg.scope_kind='device' " +
        "AND gc.capability IN ('computer.access_status','computer.active_window','computer.processes','computer.screen_info','computer.windows')) " +
        "OR (? IS NOT NULL AND ? IS NOT NULL AND gg.scope_kind='project' " +
        "AND gc.capability IN ('project.text_read','workspace.directory_list','workspace.file_stat','workspace.text_read'))) " +
        "LIMIT 1",
    )
    .bind(
      record.ownerUserId,
      record.clientId,
      record.deviceId,
      record.spaceId,
      record.projectId,
      now,
      record.spaceId,
      record.projectId,
      record.spaceId,
      record.projectId,
    )
    .all();
  return resultRows(rows).length > 0;
}

export async function bindProductCentralConversationD1(
  db: ProductD1Database,
  record: ProductD1CentralSessionRecord,
  expiresAtMs: number,
): Promise<
  | { ok: true; bound: boolean }
  | { ok: false; error: "central_session_invalid" | "central_expiry_invalid" }
> {
  if (!validCentralSessionRecord(record)) {
    return { ok: false, error: "central_session_invalid" };
  }
  if (!Number.isSafeInteger(expiresAtMs)) {
    return { ok: false, error: "central_expiry_invalid" };
  }
  const now = Date.now();
  if (expiresAtMs <= now || expiresAtMs > now + CENTRAL_BINDING_WINDOW_MS) {
    return { ok: true, bound: false };
  }
  const sessionSha256 = await sha256Hex(record.sessionId);
  if (
    !(await ownerEligible(db, record.ownerUserId, now)) ||
    !(await centralReadGrantEligibleD1(db, record, now))
  ) {
    return { ok: true, bound: false };
  }
  const results = await db.batch([
    db
      .prepare(
        "INSERT OR IGNORE INTO product_central_conversation_bindings(" +
          "request_id,owner_user_id,client_id,device_id,space_id,project_id," +
          "conversation_id,session_sha256,state,expires_at_ms,created_at_ms,revoked_at_ms) " +
          "VALUES(?,?,?,?,?,?,?,?,'active',?,?,NULL)",
      )
      .bind(
        record.requestId,
        record.ownerUserId,
        record.clientId,
        record.deviceId,
        record.spaceId,
        record.projectId,
        record.conversationId,
        sessionSha256,
        expiresAtMs,
        now,
      ),
    db
      .prepare(
        "SELECT 1 AS bound FROM product_central_conversation_bindings " +
          "WHERE request_id=? AND owner_user_id=? AND client_id=? AND device_id=? " +
          "AND space_id IS ? AND project_id IS ? AND conversation_id=? AND session_sha256=? " +
          "AND state='active' AND expires_at_ms>? AND expires_at_ms=?",
      )
      .bind(
        record.requestId,
        record.ownerUserId,
        record.clientId,
        record.deviceId,
        record.spaceId,
        record.projectId,
        record.conversationId,
        sessionSha256,
        now,
        expiresAtMs,
      ),
  ]);
  return { ok: true, bound: resultRows(results[1]).length > 0 };
}

export async function verifyProductCentralConversationD1(
  db: ProductD1Database,
  record: ProductD1CentralSessionRecord,
): Promise<
  | { ok: true; verified: boolean }
  | { ok: false; error: "central_session_invalid" }
> {
  if (!validCentralSessionRecord(record)) {
    return { ok: false, error: "central_session_invalid" };
  }
  const now = Date.now();
  const sessionSha256 = await sha256Hex(record.sessionId);
  if (
    !(await ownerEligible(db, record.ownerUserId, now)) ||
    !(await centralReadGrantEligibleD1(db, record, now))
  ) {
    return { ok: true, verified: false };
  }
  const rows = await db
    .prepare(
      "SELECT 1 AS verified FROM product_central_conversation_bindings " +
        "WHERE request_id=? AND owner_user_id=? AND client_id=? AND device_id=? " +
        "AND space_id IS ? AND project_id IS ? AND conversation_id=? AND session_sha256=? " +
        "AND state='active' AND expires_at_ms>?",
    )
    .bind(
      record.requestId,
      record.ownerUserId,
      record.clientId,
      record.deviceId,
      record.spaceId,
      record.projectId,
      record.conversationId,
      sessionSha256,
      now,
    )
    .all();
  return { ok: true, verified: resultRows(rows).length > 0 };
}

export async function revokeProductCentralConversationD1(
  db: ProductD1Database,
  ownerUserId: string,
  clientId: string,
  requestId: string,
): Promise<
  | { ok: true; revoked: boolean }
  | { ok: false; error: "central_revocation_invalid" }
> {
  if (
    !isUuid(ownerUserId) ||
    !isUuid(requestId) ||
    typeof clientId !== "string" ||
    !CENTRAL_CLIENT_ID.test(clientId)
  ) {
    return { ok: false, error: "central_revocation_invalid" };
  }
  const now = Date.now();
  const result = await db
    .prepare(
      "UPDATE product_central_conversation_bindings " +
        "SET state='revoked',revoked_at_ms=? " +
        "WHERE request_id=? AND owner_user_id=? AND client_id=? AND state='active'",
    )
    .bind(now, requestId, ownerUserId, clientId)
    .run();
  return { ok: true, revoked: Number(result.meta?.changes ?? 0) === 1 };
}
