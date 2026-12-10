/**
 * Product action lifecycle for D1.
 * Storage-only: the public MCP must not mount these methods before Owner
 * authentication, grant issuance/revocation, and enqueue are migrated.
 * D1 batch() is the transaction boundary; never issue BEGIN/COMMIT on D1.
 */
export type ProductD1Database = {
  prepare(sql: string): D1Statement;
  batch<T = Record<string, unknown>>(statements: D1Statement[]): Promise<D1Result<T>[]>;
};
type D1Statement = {
  bind(...values: unknown[]): D1Statement;
  first<T = Record<string, unknown>>(column?: string): Promise<T | null>;
  run(): Promise<D1Result>;
};
type D1Result<T = Record<string, unknown>> = { results?: T[]; meta?: { changes?: number } };

export type ProductD1ExecutionContext = {
  requestId: string; effectId: string; attemptId: string; leaseId: string;
  executionEpoch: number; agentInstanceId: string; bootId: string;
};
export type ProductD1RuntimeProvenance = {
  runtimeKind: "ordax-os" | "desktop-agent" | "mobile-client" | "other" | null;
  agentVersion: string | null;
};
type Fenced = { deviceId: string; tokenSha256: string; context: ProductD1ExecutionContext };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;
const RUNTIMES = new Set(["ordax-os", "desktop-agent", "mobile-client", "other"]);
const TERMINAL = new Set(["succeeded", "failed", "cancelled"]);
const SIX_MINUTES = 360000;

function isUuid(value: unknown): value is string { return typeof value === "string" && UUID.test(value); }
function isDigest(value: unknown): value is string { return typeof value === "string" && HEX64.test(value); }
function validContext(c: ProductD1ExecutionContext): boolean {
  return isUuid(c.requestId) && isUuid(c.effectId) && isUuid(c.attemptId) && isUuid(c.leaseId)
    && Number.isSafeInteger(c.executionEpoch) && c.executionEpoch > 0
    && isUuid(c.agentInstanceId) && typeof c.bootId === "string"
    && c.bootId.length >= 8 && c.bootId.length <= 160 && !/[\x00-\x20\x7f]/u.test(c.bootId);
}
function validProvenance(p: ProductD1RuntimeProvenance): boolean {
  if ((p.runtimeKind === null) !== (p.agentVersion === null)) return false;
  if (p.runtimeKind === null) return true;
  return RUNTIMES.has(p.runtimeKind) && typeof p.agentVersion === "string"
    && p.agentVersion.length > 0 && p.agentVersion.length <= 80
    && p.agentVersion === p.agentVersion.trim() && !/[\x00-\x1f\x7f]/u.test(p.agentVersion);
}
function resultRows<T>(value: D1Result<T> | undefined): T[] {
  return Array.isArray(value?.results) ? value.results : [];
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}
function auth(alias: string): string {
  return "EXISTS (SELECT 1 FROM product_devices ad " +
    "JOIN product_owners ao ON ao.owner_user_id=ad.owner_user_id " +
    "WHERE ad.device_id=" + alias + ".device_id AND ad.token_sha256=? " +
    "AND ad.state='active' AND ao.state='active')";
}
/**
 * Live grant predicate mapped to the D1-owned identity tables.
 * Owner auth eligibility and OAuth client deletion are part of the grant
 * boundary; missing identity/client rows always deny.
 */
/**
 * This check reads D1's Owner-identity status table; device possession alone
 * is not Owner authorization. Grant creation, revocation, and enqueue are
 * still separate operations and are not part of this storage-only module.
 */
function grant(alias: string, now: number): string {
  const sql = [
    "EXISTS (SELECT 1 FROM product_remote_grant_capabilities gc",
    "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id",
    "JOIN product_devices gd ON gd.device_id=gg.device_id AND gd.state='active'",
    "JOIN product_owners go ON go.owner_user_id=gg.owner_user_id AND go.state='active'",
    "JOIN product_owner_auth_eligibility oa ON oa.owner_user_id=go.owner_user_id",
    "LEFT JOIN product_spaces gs ON gs.space_id=gg.space_id",
    "LEFT JOIN product_projects gp ON gp.project_id=gg.project_id AND gp.space_id=gg.space_id",
    "LEFT JOIN product_space_devices sd ON sd.space_id=gg.space_id AND sd.device_id=gg.device_id",
    "LEFT JOIN product_project_device_bindings pb ON pb.project_id=gg.project_id AND pb.device_id=gg.device_id",
    "WHERE gc.grant_id={A}.grant_id AND gg.owner_user_id={A}.owner_user_id",
    "AND gg.device_id={A}.device_id AND gg.client_kind={A}.client_kind AND gg.client_id={A}.client_id",
    "AND gg.space_id IS {A}.space_id AND gg.project_id IS {A}.project_id",
    "AND gc.capability={A}.capability AND gc.access_mode={A}.access_mode AND gg.state='active'",
    "AND (gg.valid_until_ms IS NULL OR gg.valid_until_ms>{N})",
    "AND oa.deleted_at_ms IS NULL AND oa.is_anonymous=0 AND oa.confirmed_at_ms IS NOT NULL",
    "AND (oa.banned_until_ms IS NULL OR oa.banned_until_ms<={N}) AND oa.account_exists=1",
    "AND ({A}.client_kind<>'product-mcp' OR (EXISTS (SELECT 1 FROM product_client_consents cc",
    "WHERE cc.owner_user_id={A}.owner_user_id AND cc.client_kind={A}.client_kind",
    "AND cc.client_id={A}.client_id AND cc.consent_state='active' AND cc.revoked_at_ms IS NULL)",
    "AND EXISTS (SELECT 1 FROM product_oauth_clients oc",
    "WHERE oc.client_id={A}.client_id AND oc.deleted_at_ms IS NULL)))",
    "AND ((gg.scope_kind='device' AND gg.space_id IS NULL AND gg.project_id IS NULL",
    "AND {A}.space_id IS NULL AND {A}.project_id IS NULL AND gd.owner_user_id={A}.owner_user_id)",
    "OR (gg.scope_kind='project' AND gg.space_id={A}.space_id AND gg.project_id={A}.project_id",
    "AND gs.state='active' AND gp.state='active' AND sd.state='active' AND sd.access_mode='execute'",
    "AND pb.state='active' AND EXISTS (SELECT 1 FROM json_each(pb.allowed_capabilities_json) ac",
    "WHERE ac.value={A}.capability))) )"
  ].join("\\n");
  return sql.replaceAll("{A}", alias).replaceAll("{N}", String(now));
}
async function authorized(db: ProductD1Database, deviceId: string, tokenSha256: string): Promise<boolean> {
  if (!isUuid(deviceId) || !isDigest(tokenSha256)) return false;
  const row = await db.prepare(
    "SELECT 1 AS ok FROM product_devices d " +
    "JOIN product_owners o ON o.owner_user_id=d.owner_user_id " +
    "WHERE d.device_id=? AND d.token_sha256=? AND d.state='active' AND o.state='active' LIMIT 1"
  ).bind(deviceId, tokenSha256).first<{ ok: number }>();
  return row?.ok === 1;
}
function fence(alias: string): string {
  return alias + ".request_id=? AND " + alias + ".device_id=? AND " + alias + ".effect_id=? " +
    "AND " + alias + ".attempt_id=? AND " + alias + ".lease_id=? AND " + alias + ".execution_epoch=? " +
    "AND " + alias + ".agent_instance_id=? AND " + alias + ".boot_id=?";
}
function fenceValues(c: ProductD1ExecutionContext, deviceId: string): unknown[] {
  return [c.requestId,deviceId,c.effectId,c.attemptId,c.leaseId,c.executionEpoch,c.agentInstanceId,c.bootId];
}

export type ProductD1ClaimInput = {
  deviceId: string; tokenSha256: string; agentInstanceId: string; bootId: string; leaseSeconds: number;
};
export type ProductD1ClaimResult = { ok: true; job: Record<string, unknown> | null } | { ok: false; error: string };

/** Cleanup, authority revalidation, capacity admission and lease claim are
 * committed as one D1 batch. The final UPDATE repeats the live grant and
 * device-token checks and uses an epoch/attempt/lease fence. */
export async function claimProductActionD1(db: ProductD1Database, input: ProductD1ClaimInput): Promise<ProductD1ClaimResult> {
  if (!isUuid(input.deviceId) || !isDigest(input.tokenSha256) || !isUuid(input.agentInstanceId)
      || typeof input.bootId !== "string" || input.bootId.length < 8 || input.bootId.length > 160
      || /[\x00-\x20\x7f]/u.test(input.bootId) || !Number.isSafeInteger(input.leaseSeconds)
      || input.leaseSeconds < 30 || input.leaseSeconds > 300) return { ok: false, error: "claim_invalid" };
  if (!(await authorized(db, input.deviceId, input.tokenSha256))) return { ok: false, error: "invalid_device_token" };

  const now = Date.now();
  const attemptId = crypto.randomUUID();
  const leaseId = crypto.randomUUID();
  const expires = now + input.leaseSeconds * 1000;
  const deviceAuth = auth("product_action_requests");

  const expire = "UPDATE product_action_requests SET status='expired',error_code='action_expired'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND expires_at_ms<=? " +
    "AND (status='queued' OR (status='leased' AND started_at_ms IS NULL AND report_id IS NULL " +
    "AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<?)) AND " + deviceAuth;

  const revokedAudit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id," +
    "device_id,grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','deny'," +
    "'action_authority_revoked',0,? FROM product_action_requests r WHERE r.device_id=? " +
    "AND r.status='queued' AND r.expires_at_ms>? AND r.attempt_id IS NULL AND r.lease_id IS NULL " +
    "AND r.started_at_ms IS NULL AND r.report_id IS NULL AND NOT (" + grant("r", now) + ") AND " + auth("r");

  const revoke = "UPDATE product_action_requests SET status='cancelled',error_code='action_authority_revoked'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND status='queued' AND expires_at_ms>? " +
    "AND attempt_id IS NULL AND lease_id IS NULL AND started_at_ms IS NULL AND report_id IS NULL " +
    "AND NOT (" + grant("product_action_requests", now) + ") AND " + deviceAuth;

  const orphanAudit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id," +
    "device_id,grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','deny'," +
    "'execution_outcome_unconfirmed',0,? FROM product_action_requests r WHERE r.device_id=? " +
    "AND r.status='running' AND r.report_id IS NULL AND r.lease_expires_at_ms IS NOT NULL " +
    "AND r.lease_expires_at_ms<? AND " + auth("r");

  const orphan = "UPDATE product_action_requests SET status='failed',error_code='execution_outcome_unconfirmed'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND status='running' AND report_id IS NULL " +
    "AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<? AND " + deviceAuth;

  const claim = "UPDATE product_action_requests SET status='leased',attempt_id=?,lease_id=?," +
    "execution_epoch=execution_epoch+1,agent_instance_id=?,boot_id=?,lease_expires_at_ms=? " +
    "WHERE request_id=(SELECT r.request_id FROM product_action_requests r WHERE r.device_id=? " +
    "AND r.expires_at_ms>? AND " + grant("r", now) + " AND (r.status='queued' OR " +
    "(r.status='leased' AND r.lease_expires_at_ms<?)) ORDER BY r.created_at_ms ASC LIMIT 1) " +
    "AND device_id=? AND status IN ('queued','leased') " +
    "AND (SELECT COUNT(*) FROM product_action_requests a WHERE a.device_id=? AND " +
    "(a.status='running' OR (a.status='leased' AND a.lease_expires_at_ms>=?))) " +
    "< COALESCE((SELECT p.max_concurrent_jobs FROM product_device_presence p WHERE p.device_id=? " +
    "AND p.online=1 AND p.last_seen_at_ms<=? AND p.last_seen_at_ms>? " +
    "AND p.max_concurrent_jobs BETWEEN 1 AND 32 " +
    "AND p.remote_capacity_reported_at_ms<=? AND p.remote_capacity_reported_at_ms>? " +
    "),4) AND " + deviceAuth +
    "";

  const readClaim = "SELECT request_id,device_id,project_id,capability,payload_json,payload_sha256,effect_id," +
    "attempt_id,lease_id,execution_epoch,agent_instance_id,boot_id,lease_expires_at_ms " +
    "FROM product_action_requests r WHERE r.device_id=? AND r.attempt_id=? AND r.lease_id=? " +
    "AND r.agent_instance_id=? AND r.boot_id=? AND r.status='leased' AND " + auth("r") + " LIMIT 1";

  const batch = await db.batch([
    db.prepare(expire).bind(now,input.deviceId,now,now,input.tokenSha256),
    db.prepare(revokedAudit).bind(now,input.deviceId,now,input.tokenSha256),
    db.prepare(revoke).bind(now,input.deviceId,now,input.tokenSha256),
    db.prepare(orphanAudit).bind(now,input.deviceId,now,input.tokenSha256),
    db.prepare(orphan).bind(now,input.deviceId,now,input.tokenSha256),
    db.prepare(claim).bind(attemptId,leaseId,input.agentInstanceId,input.bootId,expires,
      input.deviceId,now,now,input.deviceId,input.deviceId,now,input.deviceId,
      now,now-SIX_MINUTES,now,now-SIX_MINUTES,input.tokenSha256),
    db.prepare(readClaim).bind(input.deviceId,attemptId,leaseId,input.agentInstanceId,input.bootId,input.tokenSha256)
  ]);
  const claimed = resultRows(batch[6])[0];
  if (!claimed) return { ok: true, job: null };
  let payload: unknown;
  try { payload = JSON.parse(String(claimed.payload_json)); } catch { return { ok: false, error: "product_action_payload_corrupt" }; }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, error: "product_action_payload_corrupt" };
  }
  return { ok: true, job: {
    request_id: claimed.request_id, device_id: claimed.device_id, project_id: claimed.project_id,
    capability: claimed.capability, payload, payload_sha256: claimed.payload_sha256,
    effect_id: claimed.effect_id, attempt_id: claimed.attempt_id, lease_id: claimed.lease_id,
    execution_epoch: claimed.execution_epoch, agent_instance_id: claimed.agent_instance_id,
    boot_id: claimed.boot_id, lease_expires_at: new Date(Number(claimed.lease_expires_at_ms)).toISOString()
  }};
}

export type ProductD1FencedInput = Fenced;
export type ProductD1MutationResult = {
  ok: true; lease_expires_at?: string; replayed?: boolean; status?: string
} | { ok: false; error: string };

export async function startProductActionD1(
  db: ProductD1Database, input: Fenced & ProductD1RuntimeProvenance
): Promise<ProductD1MutationResult> {
  if (!isUuid(input.deviceId) || !isDigest(input.tokenSha256) || !validContext(input.context) || !validProvenance(input)) {
    return { ok: false, error: "start_invalid" };
  }
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  const now = Date.now();
  const query = "UPDATE product_action_requests SET status='running',started_at_ms=COALESCE(started_at_ms,?)," +
    "execution_runtime_kind=COALESCE(execution_runtime_kind,?),execution_agent_version=COALESCE(execution_agent_version,?) " +
    "WHERE " + fence("product_action_requests") + " AND status IN ('leased','running') AND report_id IS NULL " +
    "AND lease_expires_at_ms>=? AND " + grant("product_action_requests",now) +
    " AND (? IS NULL OR (execution_runtime_kind IS NULL AND execution_agent_version IS NULL) " +
    "OR (execution_runtime_kind=? AND execution_agent_version=?)) AND " + auth("product_action_requests");
  const updated = await db.prepare(query).bind(now,input.runtimeKind,input.agentVersion,...fenceValues(input.context,input.deviceId),
    now,input.runtimeKind,input.runtimeKind,input.agentVersion,input.tokenSha256).run();
  if (Number(updated.meta?.changes ?? 0) === 1) return { ok: true };
  const current = await db.prepare("SELECT execution_runtime_kind,execution_agent_version FROM product_action_requests WHERE " +
    fence("product_action_requests") + " AND status IN ('leased','running') AND report_id IS NULL " +
    "AND lease_expires_at_ms>=? AND " + grant("product_action_requests",now) + " AND " + auth("product_action_requests") + " LIMIT 1")
    .bind(...fenceValues(input.context,input.deviceId),now,input.tokenSha256)
    .first<{execution_runtime_kind:string|null;execution_agent_version:string|null}>();
  if (current && input.runtimeKind !== null && current.execution_runtime_kind !== null &&
      (current.execution_runtime_kind !== input.runtimeKind || current.execution_agent_version !== input.agentVersion)) {
    return { ok: false, error: "runtime_provenance_conflict" };
  }
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  return { ok: false, error: "lease_not_active" };
}

export async function renewProductActionLeaseD1(
  db: ProductD1Database, input: Fenced & { leaseSeconds: number }
): Promise<ProductD1MutationResult> {
  if (!isUuid(input.deviceId) || !isDigest(input.tokenSha256) || !validContext(input.context) ||
      !Number.isSafeInteger(input.leaseSeconds) || input.leaseSeconds < 30 || input.leaseSeconds > 300) {
    return { ok: false, error: "lease_invalid" };
  }
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  const now = Date.now(), expires = now + input.leaseSeconds * 1000;
  const row = await db.prepare("UPDATE product_action_requests SET lease_expires_at_ms=? WHERE " +
    fence("product_action_requests") + " AND status IN ('leased','running') AND report_id IS NULL AND " +
    grant("product_action_requests",now) + " AND " + auth("product_action_requests"))
    .bind(expires,...fenceValues(input.context,input.deviceId),input.tokenSha256).run();
  if (Number(row.meta?.changes ?? 0) === 1) return { ok: true, lease_expires_at: new Date(expires).toISOString() };
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  return { ok: false, error: "lease_not_active" };
}

export async function progressProductActionD1(
  db: ProductD1Database, input: Fenced & { stage:string; message:string|null; progressPercent:number|null }
): Promise<ProductD1MutationResult> {
  if (!isUuid(input.deviceId) || !isDigest(input.tokenSha256) || !validContext(input.context) ||
      typeof input.stage !== "string" || input.stage.trim().length < 1 || input.stage.trim().length > 96 ||
      (input.message !== null && (typeof input.message !== "string" || input.message.length > 512)) ||
      (input.progressPercent !== null && (!Number.isSafeInteger(input.progressPercent) ||
        input.progressPercent < 0 || input.progressPercent > 100))) return { ok: false, error: "progress_invalid" };
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  const result = await db.prepare("INSERT INTO product_action_events(request_id,stage,message,progress_percent,created_at_ms) " +
    "SELECT r.request_id,?,?,?,? FROM product_action_requests r WHERE " + fence("r") +
    " AND r.status IN ('leased','running') AND r.report_id IS NULL AND " + auth("r"))
    .bind(input.stage.trim(),input.message,input.progressPercent,Date.now(),...fenceValues(input.context,input.deviceId),input.tokenSha256).run();
  if (Number(result.meta?.changes ?? 0) === 1) return { ok: true };
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  return { ok: false, error: "lease_not_active" };
}

export function isProductD1ReportJsonSafe(value: unknown): boolean {
  if (typeof value === "string") return !value.includes(String.fromCharCode(0));
  if (Array.isArray(value)) return value.every(isProductD1ReportJsonSafe);
  if (value && typeof value === "object") return Object.entries(value).every(([key,item]) =>
    isProductD1ReportJsonSafe(key) && isProductD1ReportJsonSafe(item));
  return true;
}

export type ProductD1ReportInput = Fenced & ProductD1RuntimeProvenance & {
  reportId: string;
  status: "succeeded"|"failed"|"cancelled";
  resultJsonCanonical: string;
  resultSha256: string;
  errorCode: string|null;
};

/** Atomic terminal receipt + result audit. A late same-fence report remains
 * valid after lease expiry; a reclaimed attempt has a new fence and cannot win. */
export async function reportProductActionD1(
  db: ProductD1Database, input: ProductD1ReportInput
): Promise<ProductD1MutationResult> {
  if (!isUuid(input.deviceId) || !isDigest(input.tokenSha256) || !validContext(input.context) ||
      !isUuid(input.reportId) || !TERMINAL.has(input.status) || !validProvenance(input) ||
      !isDigest(input.resultSha256) || (input.errorCode !== null &&
      (typeof input.errorCode !== "string" || input.errorCode.length > 120)) ||
      typeof input.resultJsonCanonical !== "string" ||
      !input.resultJsonCanonical.length ||
      new TextEncoder().encode(input.resultJsonCanonical).byteLength > 524288) {
    return { ok: false, error: "report_invalid" };
  }
  if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
  const resultJson = input.resultJsonCanonical;
  if (await sha256Hex(resultJson) !== input.resultSha256.toLowerCase()) {
    return { ok: false, error: "result_digest_mismatch" };
  }
  let parsedResult: unknown;
  try { parsedResult = JSON.parse(resultJson); } catch { return { ok: false, error: "report_invalid" }; }
  if (!parsedResult || typeof parsedResult !== "object" || Array.isArray(parsedResult)
      || !isProductD1ReportJsonSafe(parsedResult)) return { ok: false, error: "report_invalid" };

  const now = Date.now();
  const update = "UPDATE product_action_requests SET status=?,report_id=?,result_json=?,result_sha256=?," +
    "error_code=?,finished_at_ms=?,lease_expires_at_ms=NULL," +
    "execution_runtime_kind=COALESCE(execution_runtime_kind,?),execution_agent_version=COALESCE(execution_agent_version,?) " +
    "WHERE " + fence("product_action_requests") + " AND status IN ('leased','running') AND report_id IS NULL " +
    "AND (? IS NULL OR (execution_runtime_kind IS NULL AND execution_agent_version IS NULL) " +
    "OR (execution_runtime_kind=? AND execution_agent_version=?)) AND " + auth("product_action_requests");
  const audit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id,device_id," +
    "grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','allow','terminal_report_committed'," +
    "CASE WHEN r.status='succeeded' THEN 1 ELSE 0 END,? FROM product_action_requests r WHERE " + fence("r") +
    " AND r.report_id=? AND r.status=? AND r.result_sha256=? AND " + auth("r") +
    " AND NOT EXISTS(SELECT 1 FROM product_action_audit a WHERE a.request_id=r.request_id " +
    "AND a.phase='result' AND a.reason='terminal_report_committed')";
  const lookup = "SELECT status,report_id,result_json,result_sha256,error_code,execution_runtime_kind,execution_agent_version " +
    "FROM product_action_requests r WHERE " + fence("r") + " AND " + auth("r") + " LIMIT 1";

  const batch = await db.batch([
    db.prepare(update).bind(input.status,input.reportId,resultJson,input.resultSha256.toLowerCase(),input.errorCode,now,
      input.runtimeKind,input.agentVersion,...fenceValues(input.context,input.deviceId),input.runtimeKind,input.runtimeKind,
      input.agentVersion,input.tokenSha256),
    db.prepare(audit).bind(now,...fenceValues(input.context,input.deviceId),input.reportId,input.status,
      input.resultSha256.toLowerCase(),input.tokenSha256),
    db.prepare(lookup).bind(...fenceValues(input.context,input.deviceId),input.tokenSha256)
  ]);
  if (Number(batch[0]?.meta?.changes ?? 0) === 1) return { ok: true, replayed: false, status: input.status };
  const current = resultRows(batch[2])[0] as Record<string,unknown>|undefined;
  if (!current) {
    if (!(await authorized(db,input.deviceId,input.tokenSha256))) return { ok: false, error: "invalid_device_token" };
    return { ok: false, error: "lease_not_active" };
  }
  if (input.runtimeKind !== null && current.execution_runtime_kind !== null &&
      (current.execution_runtime_kind !== input.runtimeKind || current.execution_agent_version !== input.agentVersion)) {
    return { ok: false, error: "runtime_provenance_conflict" };
  }
  const sameResult = typeof current.result_json === "string" && current.result_json === resultJson;
  if (TERMINAL.has(String(current.status))) {
    if (current.report_id === input.reportId && current.status === input.status &&
        current.result_sha256 === input.resultSha256.toLowerCase() && current.error_code === input.errorCode && sameResult) {
      return { ok: true, replayed: true, status: input.status };
    }
    return { ok: false, error: "terminal_report_conflict" };
  }
  return { ok: false, error: "lease_not_active" };
}
