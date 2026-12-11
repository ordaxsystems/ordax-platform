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
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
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

export function isUuid(value: unknown): value is string { return typeof value === "string" && UUID.test(value); }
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
export function resultRows<T>(value: D1Result<T> | undefined): T[] {
  return Array.isArray(value?.results) ? value.results : [];
}

export async function sha256Hex(value: string): Promise<string> {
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
    "OR (gg.scope_kind='space' AND gg.space_id={A}.space_id AND gg.project_id IS NULL",
    "AND {A}.space_id IS NOT NULL AND {A}.project_id IS NULL",
    "AND gs.state='active' AND sd.state='active' AND sd.access_mode='execute'",
    "AND (gs.owner_user_id=gg.owner_user_id OR EXISTS (SELECT 1 FROM product_space_members sm",
    "WHERE sm.space_id=gs.space_id AND sm.user_id=gg.owner_user_id AND sm.state='active'",
    "AND sm.role IN ('owner','admin'))))",
    "OR (gg.scope_kind='project' AND gg.space_id={A}.space_id AND gg.project_id={A}.project_id",
    "AND gs.state='active' AND gp.state='active' AND sd.state='active' AND sd.access_mode='execute'",
    "AND pb.state='active' AND EXISTS (SELECT 1 FROM json_each(pb.allowed_capabilities) ac",
    "WHERE ac.value={A}.capability))) )"
  ].join("\n");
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


function ownerEligibilitySql(ownerExpression: string, now: number): string {
  return "EXISTS (SELECT 1 FROM product_owners owner_row " +
    "JOIN product_owner_auth_eligibility eligibility " +
    "ON eligibility.owner_user_id=owner_row.owner_user_id " +
    "WHERE owner_row.owner_user_id=" + ownerExpression +
    " AND owner_row.state='active' AND eligibility.deleted_at_ms IS NULL " +
    "AND eligibility.is_anonymous=0 AND eligibility.confirmed_at_ms IS NOT NULL " +
    "AND (eligibility.banned_until_ms IS NULL OR eligibility.banned_until_ms<=" + now + ") " +
    "AND eligibility.account_exists=1)";
}

export async function ownerEligible(db: ProductD1Database, ownerUserId: string, now = Date.now()): Promise<boolean> {
  if (!isUuid(ownerUserId)) return false;
  const row = await db.prepare(
    "SELECT 1 AS accepted WHERE " + ownerEligibilitySql("?", now),
  ).bind(ownerUserId).first<{ accepted: number }>();
  return row?.accepted === 1;
}

async function ownerClientConsentActive(
  db: ProductD1Database,
  ownerUserId: string,
  clientId: string,
): Promise<boolean> {
  const row = await db.prepare(
    "SELECT 1 AS accepted FROM product_client_consents consent " +
    "JOIN product_oauth_clients client ON client.client_id=consent.client_id " +
    "WHERE consent.owner_user_id=? AND consent.client_kind='product-mcp' " +
    "AND consent.client_id=? AND consent.consent_state='active' " +
    "AND consent.revoked_at_ms IS NULL AND client.deleted_at_ms IS NULL LIMIT 1",
  ).bind(ownerUserId, clientId).first<{ accepted: number }>();
  return row?.accepted === 1;
}

export type ProductD1OwnerGrantInput = Readonly<{
  ownerUserId: string;
  spaceId: string | null;
  projectId: string | null;
  deviceId: string;
  clientId: string;
  profileKey: string;
  capabilities: readonly Readonly<{ capability: string; accessMode: "read" | "write" }>[];
  validUntilMs: number | null;
}>;

export type ProductD1OwnerGrantResult =
  | { ok: true; grant_group_id: string; capability_count: number; scope_kind: "device" | "space" | "project" }
  | { ok: false; error: string };

function validOwnerGrantInput(input: ProductD1OwnerGrantInput, now: number): boolean {
  if (!isUuid(input.ownerUserId) || !isUuid(input.deviceId) || !isUuid(input.clientId)
      || (input.spaceId !== null && !isUuid(input.spaceId))
      || (input.projectId !== null && !isUuid(input.projectId))
      || (input.projectId !== null && input.spaceId === null)
      || typeof input.profileKey !== "string"
      || input.profileKey.length < 2 || input.profileKey.length > 80
      || !/^[a-z][a-z0-9._-]+$/.test(input.profileKey)
      || !Array.isArray(input.capabilities)
      || input.capabilities.length < 1 || input.capabilities.length > 128
      || (input.validUntilMs !== null && (!Number.isSafeInteger(input.validUntilMs)
        || input.validUntilMs <= now))) return false;
  const seen = new Set<string>();
  for (const item of input.capabilities) {
    if (!item || typeof item.capability !== "string"
        || item.capability.length < 2 || item.capability.length > 120
        || !/^[a-z][a-z0-9._-]+$/.test(item.capability)
        || (item.accessMode !== "read" && item.accessMode !== "write")
        || seen.has(item.capability)) return false;
    seen.add(item.capability);
  }
  return true;
}

async function validateOwnerGrantScope(
  db: ProductD1Database,
  input: ProductD1OwnerGrantInput,
): Promise<string | null> {
  const device = await db.prepare(
    "SELECT owner_user_id FROM product_devices WHERE device_id=? " +
    "AND state='active' LIMIT 1",
  ).bind(input.deviceId).first<{ owner_user_id: string }>();
  if (!device) return "device_not_found";

  if (input.spaceId === null && input.projectId === null) {
    if (device.owner_user_id !== input.ownerUserId) return "device_not_owned";
    return null;
  }
  if (input.spaceId === null) return "project_grant_space_required";

  const space = await db.prepare(
    "SELECT 1 AS accepted FROM product_spaces s WHERE s.space_id=? AND s.state='active' " +
    "AND (s.owner_user_id=? OR EXISTS (SELECT 1 FROM product_space_members member " +
    "WHERE member.space_id=s.space_id AND member.user_id=? AND member.state='active' " +
    "AND member.role IN ('owner','admin'))) LIMIT 1",
  ).bind(input.spaceId, input.ownerUserId, input.ownerUserId).first<{ accepted: number }>();
  if (!space) return "space_admin_required";

  const spaceDevice = await db.prepare(
    "SELECT 1 AS accepted FROM product_space_devices WHERE space_id=? AND device_id=? " +
    "AND state='active' AND access_mode='execute' LIMIT 1",
  ).bind(input.spaceId, input.deviceId).first<{ accepted: number }>();
  if (!spaceDevice) return "space_device_execute_required";

  if (input.projectId === null) return null;

  const project = await db.prepare(
    "SELECT 1 AS accepted FROM product_projects WHERE project_id=? AND space_id=? " +
    "AND state='active' LIMIT 1",
  ).bind(input.projectId, input.spaceId).first<{ accepted: number }>();
  if (!project) return "project_not_found";

  const binding = await db.prepare(
    "SELECT allowed_capabilities FROM product_project_device_bindings " +
    "WHERE project_id=? AND device_id=? AND state='active' LIMIT 1",
  ).bind(input.projectId, input.deviceId)
    .first<{ allowed_capabilities: string }>();
  if (!binding) return "project_device_binding_required";

  let allowed: unknown;
  try { allowed = JSON.parse(binding.allowed_capabilities); } catch { return "project_device_binding_invalid"; }
  if (!Array.isArray(allowed) || !input.capabilities.every(item => allowed.includes(item.capability))) {
    return "capability_not_bound_to_project";
  }
  return null;
}

/**
 * Owner-authorized replacement of one exact Product MCP grant profile.
 * Creating the new group, revoking the old matching profile, and adding all
 * capabilities are one D1 batch. Missing Owner identity/client consent denies.
 */
export async function replaceOwnerMcpGrantGroupD1(
  db: ProductD1Database,
  input: ProductD1OwnerGrantInput,
): Promise<ProductD1OwnerGrantResult> {
  const now = Date.now();
  if (!validOwnerGrantInput(input, now)) return { ok: false, error: "remote_grant_invalid" };
  if (!(await ownerEligible(db, input.ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  if (!(await ownerClientConsentActive(db, input.ownerUserId, input.clientId))) {
    return { ok: false, error: "product_mcp_oauth_consent_required" };
  }
  const scopeError = await validateOwnerGrantScope(db, input);
  if (scopeError) return { ok: false, error: scopeError };

  const groupId = crypto.randomUUID();
  const scopeKind = input.projectId !== null ? "project" : input.spaceId !== null ? "space" : "device";
  const scopeClause = scopeKind === "device"
    ? "AND ?='device' AND ? IS NULL AND ? IS NULL " +
      "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? " +
      "AND d.owner_user_id=? AND d.state='active')"
    : scopeKind === "space"
      ? "AND ?='space' " +
        "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.state='active') " +
        "AND EXISTS (SELECT 1 FROM product_spaces s WHERE s.space_id=? AND s.state='active' " +
        "AND (s.owner_user_id=? OR EXISTS (SELECT 1 FROM product_space_members member " +
        "WHERE member.space_id=s.space_id AND member.user_id=? AND member.state='active' " +
        "AND member.role IN ('owner','admin')))) " +
        "AND EXISTS (SELECT 1 FROM product_space_devices sd WHERE sd.space_id=? AND sd.device_id=? " +
        "AND sd.state='active' AND sd.access_mode='execute')"
      : "AND ?='project' " +
        "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.state='active') " +
        "AND EXISTS (SELECT 1 FROM product_spaces s WHERE s.space_id=? AND s.state='active' " +
        "AND (s.owner_user_id=? OR EXISTS (SELECT 1 FROM product_space_members member " +
        "WHERE member.space_id=s.space_id AND member.user_id=? AND member.state='active' " +
        "AND member.role IN ('owner','admin')))) " +
        "AND EXISTS (SELECT 1 FROM product_projects p WHERE p.project_id=? AND p.space_id=? AND p.state='active') " +
        "AND EXISTS (SELECT 1 FROM product_space_devices sd WHERE sd.space_id=? AND sd.device_id=? " +
        "AND sd.state='active' AND sd.access_mode='execute') " +
        "AND EXISTS (SELECT 1 FROM product_project_device_bindings b WHERE b.project_id=? " +
        "AND b.device_id=? AND b.state='active' AND NOT EXISTS (SELECT 1 FROM json_each(?) requested " +
        "WHERE NOT EXISTS (SELECT 1 FROM json_each(b.allowed_capabilities) allowed " +
        "WHERE allowed.value=requested.value)))";

  const insertGroupSql =
    "INSERT INTO product_remote_grant_groups(" +
    "grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id," +
    "scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,updated_at_ms) " +
    "SELECT ?,?,?,?,?, 'product-mcp',?,?,?,'active',?,?,?,? " +
    "WHERE " + ownerEligibilitySql("?", now) +
    " AND EXISTS (SELECT 1 FROM product_client_consents cc " +
    "JOIN product_oauth_clients oc ON oc.client_id=cc.client_id " +
    "WHERE cc.owner_user_id=? AND cc.client_kind='product-mcp' AND cc.client_id=? " +
    "AND cc.consent_state='active' AND cc.revoked_at_ms IS NULL AND oc.deleted_at_ms IS NULL) " +
    scopeClause;

  const baseValues: unknown[] = [
    groupId, input.ownerUserId, input.spaceId, input.projectId, input.deviceId,
    input.clientId, scopeKind, input.profileKey, input.ownerUserId,
    input.validUntilMs, now, now,
    input.ownerUserId,
    input.ownerUserId, input.clientId,
  ];
  const scopeValues: unknown[] = scopeKind === "device"
    ? [scopeKind, input.spaceId, input.projectId, input.deviceId, input.ownerUserId]
    : scopeKind === "space"
      ? [scopeKind, input.deviceId, input.spaceId, input.ownerUserId, input.ownerUserId, input.spaceId, input.deviceId]
      : [
        scopeKind, input.deviceId,
        input.spaceId, input.ownerUserId, input.ownerUserId,
        input.projectId, input.spaceId, input.spaceId, input.deviceId,
        input.projectId, input.deviceId,
        JSON.stringify(input.capabilities.map(item => item.capability)),
      ];

  const revokePreviousSql =
    "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? " +
    "WHERE owner_user_id=? AND device_id=? AND client_kind='product-mcp' AND client_id=? " +
    "AND profile_key=? AND space_id IS ? AND project_id IS ? AND state='active' " +
    "AND grant_group_id<>? " +
    "AND EXISTS (SELECT 1 FROM product_remote_grant_groups created " +
    "WHERE created.grant_group_id=? AND created.owner_user_id=? AND created.state='active')";

  const statements = [
    db.prepare(insertGroupSql).bind(...baseValues, ...scopeValues),
    db.prepare(revokePreviousSql).bind(
      now, input.ownerUserId, input.deviceId, input.clientId, input.profileKey,
      input.spaceId, input.projectId, groupId, groupId, input.ownerUserId,
    ),
    ...input.capabilities.map(item => db.prepare(
      "INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) " +
      "SELECT ?,grant_group_id,?,? FROM product_remote_grant_groups " +
      "WHERE grant_group_id=? AND owner_user_id=? AND state='active'",
    ).bind(crypto.randomUUID(), item.capability, item.accessMode, groupId, input.ownerUserId)),
  ];

  const results = await db.batch(statements);
  if (Number(results[0]?.meta?.changes ?? 0) !== 1) {
    if (!(await ownerEligible(db, input.ownerUserId))) return { ok: false, error: "product_owner_auth_ineligible" };
    if (!(await ownerClientConsentActive(db, input.ownerUserId, input.clientId))) {
      return { ok: false, error: "product_mcp_oauth_consent_required" };
    }
    const latestScopeError = await validateOwnerGrantScope(db, input);
    return { ok: false, error: latestScopeError ?? "remote_grant_invalid" };
  }
  if (results.slice(2).some(result => Number(result?.meta?.changes ?? 0) !== 1)) {
    throw new Error("product_d1_grant_capability_batch_incomplete");
  }
  return {
    ok: true,
    grant_group_id: groupId,
    capability_count: input.capabilities.length,
    scope_kind: scopeKind,
  };
}

export async function revokeOwnerMcpGrantGroupD1(
  db: ProductD1Database,
  ownerUserId: string,
  clientId: string,
  grantGroupId: string,
): Promise<Record<string, unknown>> {
  if (!isUuid(ownerUserId) || !isUuid(clientId) || !isUuid(grantGroupId)) {
    return { ok: false, error: "owner_mcp_grant_revoke_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const results = await db.batch([
    db.prepare(
      "SELECT COUNT(*) AS count FROM product_remote_grant_capabilities gc " +
      "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id " +
      "WHERE gg.owner_user_id=? AND gg.client_kind='product-mcp' AND gg.client_id=? " +
      "AND gg.grant_group_id=? AND gg.state='active'",
    ).bind(ownerUserId, clientId, grantGroupId),
    db.prepare(
      "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? " +
      "WHERE owner_user_id=? AND client_kind='product-mcp' AND client_id=? " +
      "AND grant_group_id=? AND state='active' AND " + ownerEligibilitySql("product_remote_grant_groups.owner_user_id", now),
    ).bind(now, ownerUserId, clientId, grantGroupId),
  ]);
  if (Number(results[1]?.meta?.changes ?? 0) !== 1) {
    if (!(await ownerEligible(db, ownerUserId))) return { ok: false, error: "product_owner_auth_ineligible" };
    return { ok: false, error: "remote_grant_group_not_found" };
  }
  const count = resultRows(results[0] as D1Result<{ count: number }>)[0]?.count ?? 0;
  return { ok: true, grant_group_id: grantGroupId, revoked_capabilities: Number(count) };
}

export async function listOwnerMcpDevicesD1(
  db: ProductD1Database,
  ownerUserId: string,
): Promise<Record<string, unknown>> {
  if (!isUuid(ownerUserId)) return { ok: false, error: "owner_devices_invalid" };
  const now = Date.now();
  if (!(await ownerEligible(db, ownerUserId, now))) {
    return { ok: false, error: "owner_auth_ineligible" };
  }
  const count = await db.prepare(
    "SELECT COUNT(*) AS count FROM (SELECT 1 FROM product_devices WHERE owner_user_id=? LIMIT 201)",
  ).bind(ownerUserId).first<{ count: number }>();
  if (Number(count?.count ?? 0) > 200) {
    return { ok: false, error: "owner_devices_limit_exceeded" };
  }
  const result = await db.prepare(
    "SELECT d.device_id,d.display_name,d.device_kind,d.channel,d.state," +
    "CASE WHEN p.online=1 AND p.last_seen_at_ms<=? AND p.last_seen_at_ms>? THEN 1 ELSE 0 END AS online," +
    "p.last_seen_at_ms,p.agent_version,p.capability_digest " +
    "FROM product_devices d LEFT JOIN product_device_presence p ON p.device_id=d.device_id " +
    "WHERE d.owner_user_id=? ORDER BY d.display_name,d.device_id",
  ).bind(now, now - SIX_MINUTES, ownerUserId).all<Record<string, unknown>>();
  const devices = (result.results ?? []).map(item => ({
    device_id: item.device_id,
    name: item.display_name,
    kind: item.device_kind,
    channel: item.channel,
    state: item.state,
    online: Number(item.online) === 1,
    last_seen_at: item.last_seen_at_ms == null ? null : new Date(Number(item.last_seen_at_ms)).toISOString(),
    runtime_ready: Number(item.online) === 1 && typeof item.agent_version === "string"
      && typeof item.capability_digest === "string" && isDigest(item.capability_digest),
  }));
  return { ok: true, schema: "ordax.owner-mcp-devices/1", devices, count: devices.length };
}

export async function listOwnerMcpRemoteAuthorityD1(
  db: ProductD1Database,
  ownerUserId: string,
  deviceId: string,
): Promise<Record<string, unknown>> {
  if (!isUuid(ownerUserId) || !isUuid(deviceId)) {
    return { ok: false, error: "owner_remote_authority_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const device = await db.prepare(
    "SELECT 1 AS accepted FROM product_devices WHERE device_id=? AND owner_user_id=? AND state='active' LIMIT 1",
  ).bind(deviceId, ownerUserId).first<{ accepted: number }>();
  if (!device) return { ok: false, error: "device_not_owned" };

  const clientRows = await db.prepare(
    "SELECT client.client_id,client.client_name,client.client_uri,consent.scopes_json,consent.granted_at_ms " +
    "FROM product_client_consents consent JOIN product_oauth_clients client ON client.client_id=consent.client_id " +
    "WHERE consent.owner_user_id=? AND consent.client_kind='product-mcp' " +
    "AND consent.consent_state='active' AND consent.revoked_at_ms IS NULL AND client.deleted_at_ms IS NULL " +
    "ORDER BY consent.granted_at_ms DESC",
  ).bind(ownerUserId).all<Record<string, unknown>>();

  const groupRows = await db.prepare(
    "SELECT gg.grant_group_id,gg.client_id,client.client_name," +
    "CASE WHEN client.deleted_at_ms IS NULL AND EXISTS (SELECT 1 FROM product_client_consents consent " +
    "WHERE consent.owner_user_id=gg.owner_user_id AND consent.client_kind='product-mcp' " +
    "AND consent.client_id=gg.client_id AND consent.consent_state='active' AND consent.revoked_at_ms IS NULL) " +
    "THEN 1 ELSE 0 END AS client_consent_active," +
    "gg.profile_key,gg.scope_kind,gg.space_id,gg.project_id,gg.device_id,MAX(gg.valid_until_ms) AS valid_until_ms," +
    "json_group_array(json_object('capability',gc.capability,'access_mode',gc.access_mode)) AS capabilities_json " +
    "FROM product_remote_grant_groups gg JOIN product_remote_grant_capabilities gc " +
    "ON gc.grant_group_id=gg.grant_group_id " +
    "LEFT JOIN product_oauth_clients client ON client.client_id=gg.client_id " +
    "WHERE gg.owner_user_id=? AND gg.device_id=? AND gg.client_kind='product-mcp' " +
    "AND gg.state='active' AND (gg.valid_until_ms IS NULL OR gg.valid_until_ms>?) " +
    "GROUP BY gg.grant_group_id,gg.client_id,client.client_name,client.deleted_at_ms,gg.profile_key," +
    "gg.scope_kind,gg.space_id,gg.project_id,gg.device_id ORDER BY MIN(gg.created_at_ms) DESC",
  ).bind(ownerUserId, deviceId, now).all<Record<string, unknown>>();

  const clients = (clientRows.results ?? []).map(item => {
    let scopes: unknown = [];
    try { scopes = JSON.parse(String(item.scopes_json)); } catch {}
    return {
      client_id: item.client_id,
      client_name: item.client_name ?? null,
      client_uri: item.client_uri ?? null,
      scopes,
      granted_at: item.granted_at_ms == null ? null : new Date(Number(item.granted_at_ms)).toISOString(),
    };
  });
  const grantGroups = (groupRows.results ?? []).map(item => {
    let capabilities: unknown = [];
    try { capabilities = JSON.parse(String(item.capabilities_json)); } catch {}
    return {
      grant_group_id: item.grant_group_id,
      client_id: item.client_id,
      client_name: item.client_name ?? null,
      client_consent_active: Number(item.client_consent_active) === 1,
      profile_key: item.profile_key,
      scope_kind: item.scope_kind,
      space_id: item.space_id,
      project_id: item.project_id,
      device_id: item.device_id,
      valid_until: item.valid_until_ms == null ? null : new Date(Number(item.valid_until_ms)).toISOString(),
      capabilities,
    };
  });
  return { ok: true, device_id: deviceId, clients, grant_groups: grantGroups };
}

export function canonicalActionPayload(value: unknown): string | null {
  const visit = (item: unknown, depth: number): string | null => {
    if (depth > 64) return null;
    if (typeof item === "string") return item.includes(String.fromCharCode(0)) ? null : JSON.stringify(item);
    if (item === null || typeof item === "boolean") return JSON.stringify(item);
    if (typeof item === "number") {
      if (!Number.isFinite(item)) return null;
      return JSON.stringify(Object.is(item, -0) ? 0 : item);
    }
    if (Array.isArray(item)) {
      const values = item.map(child => visit(child, depth + 1));
      return values.some(child => child === null) ? null : "[" + (values as string[]).join(",") + "]";
    }
    if (item && typeof item === "object") {
      const object = item as Record<string, unknown>;
      const keys = Object.keys(object).sort();
      if (keys.some(key => key.includes(String.fromCharCode(0)))) return null;
      const values: string[] = [];
      for (const key of keys) {
        const child = visit(object[key], depth + 1);
        if (child === null) return null;
        values.push(JSON.stringify(key) + ":" + child);
      }
      return "{" + values.join(",") + "}";
    }
    return null;
  };
  return value && typeof value === "object" && !Array.isArray(value) ? visit(value, 0) : null;
}

export type ProductD1EnqueueInput = Readonly<{
  ownerUserId: string;
  spaceId: string | null;
  projectId: string | null;
  deviceId: string;
  clientKind: "ordax-web" | "ordax-mobile" | "product-mcp";
  clientId: string;
  capability: string;
  accessMode: "read" | "write";
  payload: Record<string, unknown>;
  idempotencyKey: string;
  expiresAtMs: number;
}>;

export type ProductD1EnqueueResult =
  | { ok: true; replayed: boolean; request_id: string; effect_id: string; status: string }
  | { ok: false; error: string };

async function resolveProductD1GrantId(
  db: ProductD1Database,
  input: ProductD1EnqueueInput,
  now: number,
): Promise<string | null> {
  const sql =
    "WITH request_input(owner_user_id,space_id,project_id,device_id,client_kind,client_id,capability,access_mode) " +
    "AS (VALUES(?,?,?,?,?,?,?,?)), candidates AS (" +
    "SELECT i.*,gc.grant_id,gg.valid_until_ms,gg.created_at_ms " +
    "FROM request_input i JOIN product_remote_grant_capabilities gc " +
    "ON gc.capability=i.capability AND gc.access_mode=i.access_mode " +
    "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id " +
    "WHERE gg.owner_user_id=i.owner_user_id AND gg.space_id IS i.space_id AND gg.project_id IS i.project_id " +
    "AND gg.device_id=i.device_id AND gg.client_kind=i.client_kind AND gg.client_id=i.client_id " +
    "AND gg.state='active' AND (gg.valid_until_ms IS NULL OR gg.valid_until_ms>?)" +
    ") SELECT r.grant_id FROM candidates r WHERE " + grant("r", now) +
    " ORDER BY r.valid_until_ms IS NULL DESC,r.valid_until_ms DESC,r.created_at_ms DESC LIMIT 1";
  const row = await db.prepare(sql).bind(
    input.ownerUserId,input.spaceId,input.projectId,input.deviceId,
    input.clientKind,input.clientId,input.capability,input.accessMode,now,
  ).first<{ grant_id: string }>();
  return row?.grant_id ?? null;
}

async function logProductActionDecision(
  db: ProductD1Database,
  input: ProductD1EnqueueInput,
  grantId: string | null,
  reason: string,
  now: number,
  requestId: string | null = null,
): Promise<void> {
  await db.prepare(
    "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id,device_id," +
    "grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,created_at_ms) " +
    "VALUES(lower(hex(randomblob(16))),?,?,?,?,?,?,?,?,?,?,'decision','deny',?,?)",
  ).bind(
    requestId,input.ownerUserId,input.spaceId,input.projectId,input.deviceId,grantId,
    input.clientKind,input.clientId,input.capability,input.accessMode,reason,now,
  ).run();
}

function enqueueCleanupStatements(
  db: ProductD1Database,
  deviceId: string,
  now: number,
): D1Statement[] {
  const expire = "UPDATE product_action_requests SET status='expired',error_code='action_expired'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND expires_at_ms<=? " +
    "AND (status='queued' OR (status='leased' AND started_at_ms IS NULL AND report_id IS NULL " +
    "AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<?))";
  const revokedAudit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id," +
    "device_id,grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','deny'," +
    "'action_authority_revoked',0,? FROM product_action_requests r WHERE r.device_id=? AND r.status='queued' " +
    "AND r.expires_at_ms>? AND r.attempt_id IS NULL AND r.lease_id IS NULL AND r.started_at_ms IS NULL " +
    "AND r.report_id IS NULL AND NOT (" + grant("r", now) + ")";
  const revoke = "UPDATE product_action_requests SET status='cancelled',error_code='action_authority_revoked'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND status='queued' AND expires_at_ms>? " +
    "AND attempt_id IS NULL AND lease_id IS NULL AND started_at_ms IS NULL AND report_id IS NULL " +
    "AND NOT (" + grant("product_action_requests", now) + ")";
  const orphanAudit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id," +
    "device_id,grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','deny'," +
    "'execution_outcome_unconfirmed',0,? FROM product_action_requests r WHERE r.device_id=? " +
    "AND r.status='running' AND r.report_id IS NULL AND r.lease_expires_at_ms IS NOT NULL " +
    "AND r.lease_expires_at_ms<?";
  const orphan = "UPDATE product_action_requests SET status='failed',error_code='execution_outcome_unconfirmed'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND status='running' AND report_id IS NULL " +
    "AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<?";
  return [
    db.prepare(expire).bind(now,deviceId,now,now),
    db.prepare(revokedAudit).bind(now,deviceId,now),
    db.prepare(revoke).bind(now,deviceId,now),
    db.prepare(orphanAudit).bind(now,deviceId,now),
    db.prepare(orphan).bind(now,deviceId,now),
  ];
}

async function productDeviceOnline(db: ProductD1Database, deviceId: string, now: number): Promise<boolean> {
  const row = await db.prepare(
    "SELECT 1 AS online FROM product_device_presence p WHERE p.device_id=? AND p.online=1 " +
    "AND p.last_seen_at_ms<=? AND p.last_seen_at_ms>? LIMIT 1",
  ).bind(deviceId,now,now-SIX_MINUTES).first<{ online: number }>();
  return row?.online === 1;
}

async function productActionCapacity(db: ProductD1Database, deviceId: string, now: number): Promise<number> {
  const row = await db.prepare(
    "SELECT max_concurrent_jobs FROM product_device_presence p WHERE p.device_id=? AND p.online=1 " +
    "AND p.last_seen_at_ms<=? AND p.last_seen_at_ms>? " +
    "AND p.remote_capacity_reported_at_ms<=? AND p.remote_capacity_reported_at_ms>? " +
    "AND p.max_concurrent_jobs BETWEEN 1 AND 32 LIMIT 1",
  ).bind(deviceId,now,now-SIX_MINUTES,now,now-SIX_MINUTES).first<{ max_concurrent_jobs: number }>();
  return row ? Number(row.max_concurrent_jobs) : 4;
}

async function pendingProductActionCount(db: ProductD1Database, deviceId: string, now: number): Promise<number> {
  const row = await db.prepare(
    "SELECT COUNT(*) AS count FROM product_action_requests r WHERE r.device_id=? AND (" +
    "(r.status='queued' AND r.expires_at_ms>?) OR " +
    "(r.status='leased' AND (r.expires_at_ms>? OR r.lease_expires_at_ms>=?)) OR " +
    "(r.status='running' AND r.lease_expires_at_ms>=?))",
  ).bind(deviceId,now,now,now,now).first<{ count: number }>();
  return Number(row?.count ?? 0);
}

async function replayProductEnqueue(
  db: ProductD1Database,
  input: ProductD1EnqueueInput,
  payloadSha256: string,
  existing: Record<string, unknown>,
  now: number,
): Promise<ProductD1EnqueueResult> {
  const same = existing.space_id === input.spaceId
    && existing.project_id === input.projectId
    && existing.device_id === input.deviceId
    && existing.client_kind === input.clientKind
    && existing.client_id === input.clientId
    && existing.capability === input.capability
    && existing.access_mode === input.accessMode
    && existing.payload_sha256 === payloadSha256;
  if (same) {
    return {
      ok: true,
      replayed: true,
      request_id: String(existing.request_id),
      effect_id: String(existing.effect_id),
      status: String(existing.status),
    };
  }
  await logProductActionDecision(
    db,input,existing.grant_id === null ? null : String(existing.grant_id),
    "idempotency_conflict",now,String(existing.request_id),
  );
  return { ok: false, error: "idempotency_conflict" };
}

/**
 * Owner-side D1 enqueue. Idempotency is resolved before grant/device/capacity
 * admission, then the final INSERT rechecks the live grant and capacity inside
 * the same atomic D1 batch that performs cleanup and writes the audit receipt.
 */
export async function enqueueProductActionD1(
  db: ProductD1Database,
  input: ProductD1EnqueueInput,
): Promise<ProductD1EnqueueResult> {
  const now = Date.now();
  if (!isUuid(input.ownerUserId) || !isUuid(input.deviceId)
      || (input.spaceId !== null && !isUuid(input.spaceId))
      || (input.projectId !== null && !isUuid(input.projectId))
      || (input.projectId !== null && input.spaceId === null)
      || !["ordax-web","ordax-mobile","product-mcp"].includes(input.clientKind)
      || typeof input.clientId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/.test(input.clientId)
      || typeof input.capability !== "string" || input.capability.length < 2
      || input.capability.length > 120 || !/^[a-z][a-z0-9._-]+$/.test(input.capability)
      || (input.accessMode !== "read" && input.accessMode !== "write")
      || typeof input.idempotencyKey !== "string" || input.idempotencyKey.length < 8
      || input.idempotencyKey.length > 128 || !/^[A-Za-z0-9][A-Za-z0-9._:-]+$/.test(input.idempotencyKey)
      || !Number.isSafeInteger(input.expiresAtMs) || input.expiresAtMs <= now
      || input.expiresAtMs > now + 24 * 60 * 60 * 1000) {
    return { ok: false, error: "product_action_invalid" };
  }

  if (!(await ownerEligible(db,input.ownerUserId,now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const payloadJson = canonicalActionPayload(input.payload);
  if (payloadJson === null || new TextEncoder().encode(payloadJson).byteLength > 131072) {
    return { ok: false, error: "product_action_invalid" };
  }
  const payloadSha256 = await sha256Hex(payloadJson);

  const existing = await db.prepare(
    "SELECT request_id,space_id,project_id,device_id,client_kind,client_id,capability,access_mode," +
    "payload_sha256,effect_id,status,grant_id FROM product_action_requests " +
    "WHERE owner_user_id=? AND idempotency_key=? LIMIT 1",
  ).bind(input.ownerUserId,input.idempotencyKey).first<Record<string, unknown>>();
  if (existing) return replayProductEnqueue(db,input,payloadSha256,existing,now);

  const grantId = await resolveProductD1GrantId(db,input,now);
  if (!grantId) {
    await logProductActionDecision(db,input,null,"product_grant_not_resolved",now);
    return { ok: false, error: "product_grant_not_resolved" };
  }

  if (!(await productDeviceOnline(db,input.deviceId,now))) {
    await logProductActionDecision(db,input,grantId,"product_device_offline",now);
    return { ok: false, error: "product_device_offline" };
  }

  const requestId = crypto.randomUUID();
  const effectId = crypto.randomUUID();

  const inputCte =
    "WITH request_input(request_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id," +
    "capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,expires_at_ms,created_at_ms) " +
    "AS (VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)), resolved AS (" +
    "SELECT r.*,(SELECT gc.grant_id FROM product_remote_grant_capabilities gc " +
    "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id " +
    "WHERE gg.owner_user_id=r.owner_user_id AND gg.space_id IS r.space_id AND gg.project_id IS r.project_id " +
    "AND gg.device_id=r.device_id AND gg.client_kind=r.client_kind AND gg.client_id=r.client_id " +
    "AND gc.capability=r.capability AND gc.access_mode=r.access_mode AND gg.state='active' " +
    "AND (gg.valid_until_ms IS NULL OR gg.valid_until_ms> " + now + ") " +
    "ORDER BY gg.valid_until_ms IS NULL DESC,gg.valid_until_ms DESC,gg.created_at_ms DESC LIMIT 1) AS grant_id " +
    "FROM request_input r) ";
  const insertSql = inputCte +
    "INSERT INTO product_action_requests(request_id,owner_user_id,space_id,project_id,device_id,grant_id," +
    "client_kind,client_id,capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,expires_at_ms,created_at_ms) " +
    "SELECT r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id,r.grant_id,r.client_kind,r.client_id," +
    "r.capability,r.access_mode,r.payload_json,r.payload_sha256,r.idempotency_key,r.effect_id,'queued',r.expires_at_ms,r.created_at_ms " +
    "FROM resolved r WHERE r.grant_id IS NOT NULL AND " + grant("r",now) +
    " AND EXISTS (SELECT 1 FROM product_device_presence p WHERE p.device_id=r.device_id AND p.online=1 " +
    "AND p.last_seen_at_ms<=" + now + " AND p.last_seen_at_ms>" + (now-SIX_MINUTES) + ") " +
    " AND (SELECT COUNT(*) FROM product_action_requests active WHERE active.device_id=r.device_id AND (" +
    "(active.status='queued' AND active.expires_at_ms>" + now + ") OR " +
    "(active.status='leased' AND (active.expires_at_ms>" + now + " OR active.lease_expires_at_ms>=" + now + ")) OR " +
    "(active.status='running' AND active.lease_expires_at_ms>=" + now + "))) " +
    " < COALESCE((SELECT p.max_concurrent_jobs FROM product_device_presence p WHERE p.device_id=r.device_id " +
    "AND p.online=1 AND p.last_seen_at_ms<=" + now + " AND p.last_seen_at_ms>" + (now-SIX_MINUTES) +
    " AND p.max_concurrent_jobs BETWEEN 1 AND 32 AND p.remote_capacity_reported_at_ms<=" + now +
    " AND p.remote_capacity_reported_at_ms>" + (now-SIX_MINUTES) + "),4) " +
    "RETURNING request_id,effect_id,status";

  const auditSuccessSql =
    "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id,device_id," +
    "grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),request_id,owner_user_id,space_id,project_id,device_id,grant_id," +
    "client_kind,client_id,capability,access_mode,'decision','allow','grant_resolved'," + now +
    " FROM product_action_requests WHERE request_id=? AND owner_user_id=? AND status='queued'";

  const statements = [
    ...enqueueCleanupStatements(db,input.deviceId,now),
    db.prepare(insertSql).bind(
      requestId,input.ownerUserId,input.spaceId,input.projectId,input.deviceId,input.clientKind,input.clientId,
      input.capability,input.accessMode,payloadJson,payloadSha256,input.idempotencyKey,effectId,input.expiresAtMs,now,
    ),
    db.prepare(auditSuccessSql).bind(requestId,input.ownerUserId),
  ];

  let batch: D1Result<Record<string, unknown>>[];
  try {
    batch = await db.batch(statements);
  } catch (error) {
    const raced = await db.prepare(
      "SELECT request_id,space_id,project_id,device_id,client_kind,client_id,capability,access_mode," +
      "payload_sha256,effect_id,status,grant_id FROM product_action_requests " +
      "WHERE owner_user_id=? AND idempotency_key=? LIMIT 1",
    ).bind(input.ownerUserId,input.idempotencyKey).first<Record<string, unknown>>();
    if (raced) return replayProductEnqueue(db,input,payloadSha256,raced,Date.now());
    if (String(error).includes("UNIQUE constraint failed")) {
      return { ok: false, error: "product_action_enqueue_unique_race" };
    }
    return { ok: false, error: "product_action_unavailable" };
  }

  const inserted = resultRows(batch[5] as D1Result<Record<string, unknown>>)[0];
  if (inserted) {
    return {
      ok: true, replayed: false,
      request_id: String(inserted.request_id),
      effect_id: String(inserted.effect_id),
      status: String(inserted.status),
    };
  }

  const raced = await db.prepare(
    "SELECT request_id,space_id,project_id,device_id,client_kind,client_id,capability,access_mode," +
    "payload_sha256,effect_id,status,grant_id FROM product_action_requests " +
    "WHERE owner_user_id=? AND idempotency_key=? LIMIT 1",
  ).bind(input.ownerUserId,input.idempotencyKey).first<Record<string, unknown>>();
  if (raced) return replayProductEnqueue(db,input,payloadSha256,raced,Date.now());

  const latestGrantId = await resolveProductD1GrantId(db,input,Date.now());
  if (!latestGrantId) {
    await logProductActionDecision(db,input,null,"product_grant_not_resolved",Date.now());
    return { ok: false, error: "product_grant_not_resolved" };
  }
  if (!(await productDeviceOnline(db,input.deviceId,Date.now()))) {
    await logProductActionDecision(db,input,latestGrantId,"product_device_offline",Date.now());
    return { ok: false, error: "product_device_offline" };
  }
  const currentNow = Date.now();
  const pending = await pendingProductActionCount(db,input.deviceId,currentNow);
  const capacity = await productActionCapacity(db,input.deviceId,currentNow);
  if (pending >= capacity) {
    await logProductActionDecision(db,input,latestGrantId,"product_device_busy",currentNow);
    return { ok: false, error: "product_device_busy" };
  }
  return { ok: false, error: "product_action_unavailable" };
}


export async function revokeOwnerProductDeviceD1(
  db: ProductD1Database,
  ownerUserId: string,
  deviceId: string,
): Promise<Record<string, unknown>> {
  if (!isUuid(ownerUserId) || !isUuid(deviceId)) {
    return { ok: false, error: "owner_device_revoke_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, ownerUserId, now))) {
    return { ok: false, error: "owner_auth_ineligible" };
  }
  const device = await db.prepare(
    "SELECT state FROM product_devices WHERE device_id=? AND owner_user_id=? LIMIT 1",
  ).bind(deviceId, ownerUserId).first<{ state: string }>();
  if (!device) return { ok: false, error: "owner_device_not_found" };
  if (device.state === "revoked") {
    return {
      ok: true,
      revoked: true,
      already_revoked: true,
      device_id: deviceId,
    };
  }
  if (device.state !== "active") {
    return { ok: false, error: "owner_device_not_active" };
  }

  const results = await db.batch([
    db.prepare(
      "SELECT COUNT(*) AS count FROM product_remote_grant_capabilities gc " +
      "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id " +
      "WHERE gg.owner_user_id=? AND gg.device_id=? AND gg.state='active'",
    ).bind(ownerUserId, deviceId),
    db.prepare(
      "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? " +
      "WHERE owner_user_id=? AND device_id=? AND state='active' AND " +
      ownerEligibilitySql("product_remote_grant_groups.owner_user_id", now),
    ).bind(now, ownerUserId, deviceId),
    db.prepare(
      "UPDATE product_devices SET state='revoked',updated_at_ms=? " +
      "WHERE device_id=? AND owner_user_id=? AND state='active' AND " +
      ownerEligibilitySql("product_devices.owner_user_id", now),
    ).bind(now, deviceId, ownerUserId),
    db.prepare(
      "UPDATE product_device_presence SET online=0,updated_at_ms=? WHERE device_id=? " +
      "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? " +
      "AND d.owner_user_id=? AND d.state='revoked')",
    ).bind(now, deviceId, deviceId, ownerUserId),
  ]);

  if (Number(results[2]?.meta?.changes ?? 0) !== 1) {
    if (!(await ownerEligible(db, ownerUserId))) {
      return { ok: false, error: "owner_auth_ineligible" };
    }
    return { ok: false, error: "owner_device_not_active" };
  }
  const count = resultRows(results[0] as D1Result<{ count: number }>)[0]?.count ?? 0;
  return {
    ok: true,
    revoked: true,
    already_revoked: false,
    device_id: deviceId,
    grants_revoked: Number(count),
  };
}


export type ProductD1ActionReadIdentity = Readonly<{
  ownerUserId: string;
  clientKind: "ordax-web" | "ordax-mobile" | "product-mcp";
  clientId: string;
  requestId: string;
}>;

/** Exact Owner/client-scoped action read with the same terminal cleanup
 * rules as the PostgreSQL receipt RPC. No arbitrary request-ID side channel. */
export async function getProductActionD1(
  db: ProductD1Database,
  input: ProductD1ActionReadIdentity,
): Promise<Record<string, unknown> | null> {
  if (!isUuid(input.ownerUserId) || !isUuid(input.requestId)
      || !["ordax-web", "ordax-mobile", "product-mcp"].includes(input.clientKind)
      || typeof input.clientId !== "string"
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/.test(input.clientId)) {
    return null;
  }
  const now = Date.now();
  if (!(await ownerEligible(db, input.ownerUserId, now))) return null;

  const initial = await db.prepare(
    "SELECT device_id FROM product_action_requests WHERE owner_user_id=? " +
    "AND client_kind=? AND client_id=? AND request_id=? AND " +
    ownerEligibilitySql("product_action_requests.owner_user_id", now) + " LIMIT 1",
  ).bind(input.ownerUserId, input.clientKind, input.clientId, input.requestId)
    .first<{ device_id: string }>();
  if (!initial) return null;
  const deviceId = String(initial.device_id);

  const expire = "UPDATE product_action_requests SET status='expired',error_code='action_expired'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND request_id=? AND expires_at_ms<=? " +
    "AND (status='queued' OR (status='leased' AND started_at_ms IS NULL AND report_id IS NULL " +
    "AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<?))";

  const revokedAudit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id," +
    "device_id,grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','deny'," +
    "'action_authority_revoked',0,? FROM product_action_requests r WHERE r.device_id=? AND r.request_id=? " +
    "AND r.status='queued' AND r.expires_at_ms>? AND r.attempt_id IS NULL AND r.lease_id IS NULL " +
    "AND r.started_at_ms IS NULL AND r.report_id IS NULL AND NOT (" + grant("r", now) + ")";

  const revoke = "UPDATE product_action_requests SET status='cancelled',error_code='action_authority_revoked'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND request_id=? AND status='queued' " +
    "AND expires_at_ms>? AND attempt_id IS NULL AND lease_id IS NULL AND started_at_ms IS NULL " +
    "AND report_id IS NULL AND NOT (" + grant("product_action_requests", now) + ")";

  const orphanAudit = "INSERT INTO product_action_audit(audit_id,request_id,owner_user_id,space_id,project_id," +
    "device_id,grant_id,client_kind,client_id,capability,access_mode,phase,decision,reason,result_ok,created_at_ms) " +
    "SELECT lower(hex(randomblob(16))),r.request_id,r.owner_user_id,r.space_id,r.project_id,r.device_id," +
    "r.grant_id,r.client_kind,r.client_id,r.capability,r.access_mode,'result','deny'," +
    "'execution_outcome_unconfirmed',0,? FROM product_action_requests r WHERE r.device_id=? AND r.request_id=? " +
    "AND r.status='running' AND r.report_id IS NULL AND r.lease_expires_at_ms IS NOT NULL " +
    "AND r.lease_expires_at_ms<?";

  const orphan = "UPDATE product_action_requests SET status='failed',error_code='execution_outcome_unconfirmed'," +
    "finished_at_ms=?,lease_expires_at_ms=NULL WHERE device_id=? AND request_id=? AND status='running' " +
    "AND report_id IS NULL AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms<?";

  const read = "SELECT request_id,device_id,space_id,project_id,capability,status,effect_id,result_json," +
    "error_code,execution_runtime_kind,execution_agent_version,created_at_ms,started_at_ms,finished_at_ms " +
    "FROM product_action_requests r WHERE r.owner_user_id=? AND r.client_kind=? AND r.client_id=? " +
    "AND r.request_id=? AND " + ownerEligibilitySql("r.owner_user_id", now) + " LIMIT 1";

  const batch = await db.batch([
    db.prepare(expire).bind(now,deviceId,input.requestId,now,now),
    db.prepare(revokedAudit).bind(now,deviceId,input.requestId,now),
    db.prepare(revoke).bind(now,deviceId,input.requestId,now),
    db.prepare(orphanAudit).bind(now,deviceId,input.requestId,now),
    db.prepare(orphan).bind(now,deviceId,input.requestId,now),
    db.prepare(read).bind(input.ownerUserId,input.clientKind,input.clientId,input.requestId),
  ]);
  const row = resultRows(batch[5] as D1Result<Record<string, unknown>>)[0];
  if (!row) return null;

  let result: unknown = null;
  if (row.result_json !== null && row.result_json !== undefined) {
    try { result = JSON.parse(String(row.result_json)); }
    catch { return { ok: false, error: "product_action_result_corrupt" }; }
  }
  const iso = (value: unknown) => value === null || value === undefined
    ? null : new Date(Number(value)).toISOString();
  return {
    ok: true,
    request_id: row.request_id,
    device_id: row.device_id,
    space_id: row.space_id,
    project_id: row.project_id,
    capability: row.capability,
    status: row.status,
    effect_id: row.effect_id,
    result,
    error_code: row.error_code,
    execution_runtime_kind: row.execution_runtime_kind,
    execution_agent_version: row.execution_agent_version,
    created_at: iso(row.created_at_ms),
    started_at: iso(row.started_at_ms),
    finished_at: iso(row.finished_at_ms),
  };
}

export async function listRecentProductMcpActionsD1(
  db: ProductD1Database,
  input: Readonly<{
    ownerUserId: string;
    clientId: string;
    deviceId: string;
    pendingOnly: boolean;
    limit: number;
  }>,
): Promise<Record<string, unknown>> {
  if (![input.ownerUserId,input.clientId,input.deviceId].every(isUuid)
      || typeof input.pendingOnly !== "boolean" || !Number.isInteger(input.limit)
      || input.limit < 1 || input.limit > 20) {
    return { ok: false, error: "product_action_history_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, input.ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const pending = input.pendingOnly
    ? "AND r.status IN ('queued','leased','running') "
    : "";
  const rows = await db.prepare(
    "SELECT r.request_id,r.device_id,r.project_id,r.capability AS name,r.status,r.error_code,r.created_at_ms " +
    "FROM product_action_requests r WHERE r.owner_user_id=? AND r.client_kind='product-mcp' " +
    "AND r.client_id=? AND r.device_id=? AND r.created_at_ms>=? " +
    pending +
    "AND " + grant("r", now) +
    " ORDER BY r.created_at_ms DESC,r.request_id DESC LIMIT ?",
  ).bind(
    input.ownerUserId,input.clientId,input.deviceId,now-7*24*60*60*1000,input.limit,
  ).all<Record<string, unknown>>();
  const actions = (rows.results ?? []).map(row => ({
    request_id: row.request_id,
    device_id: row.device_id,
    project_id: row.project_id,
    name: row.name,
    status: row.status,
    error_code: row.error_code,
    created_at: new Date(Number(row.created_at_ms)).toISOString(),
  }));
  return { ok: true, actions };
}

function canonicalDiscoveryGrantSql(ownerExpr: string, deviceExpr: string, clientExpr: string): string {
  return "((SELECT COUNT(*) FROM product_remote_grant_groups active_discovery " +
    "WHERE active_discovery.owner_user_id=" + ownerExpr +
    " AND active_discovery.device_id=" + deviceExpr +
    " AND active_discovery.client_kind='product-mcp' " +
    "AND active_discovery.client_id=" + clientExpr +
    " AND active_discovery.profile_key='mcp-discovery' AND active_discovery.state='active')=1 " +
    "AND EXISTS (SELECT 1 FROM product_remote_grant_groups exact_discovery " +
    "WHERE exact_discovery.owner_user_id=" + ownerExpr +
    " AND exact_discovery.device_id=" + deviceExpr +
    " AND exact_discovery.client_kind='product-mcp' " +
    "AND exact_discovery.client_id=" + clientExpr +
    " AND exact_discovery.profile_key='mcp-discovery' " +
    "AND exact_discovery.state='active' AND exact_discovery.scope_kind='device' " +
    "AND exact_discovery.space_id IS NULL AND exact_discovery.project_id IS NULL " +
    "AND exact_discovery.valid_until_ms IS NULL " +
    "AND exact_discovery.approved_by_user_id=" + ownerExpr +
    " AND (SELECT COUNT(*) FROM product_remote_grant_capabilities exact_cap " +
    "WHERE exact_cap.grant_group_id=exact_discovery.grant_group_id " +
    "AND exact_cap.capability='product.target.read' AND exact_cap.access_mode='read')=1 " +
    "AND (SELECT COUNT(*) FROM product_remote_grant_capabilities all_cap " +
    "WHERE all_cap.grant_group_id=exact_discovery.grant_group_id)=1))";
}

export async function ensureProductMcpTargetDiscoveryD1(
  db: ProductD1Database,
  ownerUserId: string,
  oauthClientId: string,
): Promise<Record<string, unknown>> {
  if (!isUuid(ownerUserId) || !isUuid(oauthClientId)) {
    return { ok: false, error: "product_mcp_target_grant_invalid" };
  }
  const now = Date.now();
  if (!(await ownerEligible(db, ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const publicConsent = await db.prepare(
    "SELECT 1 AS accepted FROM product_client_consents consent " +
    "JOIN product_oauth_clients client ON client.client_id=consent.client_id " +
    "WHERE consent.owner_user_id=? AND consent.client_kind='product-mcp' " +
    "AND consent.client_id=? AND consent.consent_state='active' " +
    "AND consent.revoked_at_ms IS NULL AND client.deleted_at_ms IS NULL " +
    "AND client.client_type='public' LIMIT 1",
  ).bind(ownerUserId, oauthClientId).first<{ accepted: number }>();
  if (!publicConsent) {
    return { ok: false, error: "product_mcp_oauth_consent_required" };
  }

  const deviceResult = await db.prepare(
    "SELECT device_id FROM product_devices WHERE owner_user_id=? " +
    "AND state='active' ORDER BY device_id LIMIT 201",
  ).bind(ownerUserId).all<{ device_id: string }>();
  const devices = deviceResult.results ?? [];
  if (devices.length > 200) return { ok: false, error: "owner_devices_limit_exceeded" };

  const repair: Array<{ deviceId: string; groupId: string; grantId: string }> = [];
  for (const device of devices) {
    const activeGroups = await db.prepare(
      "SELECT gg.grant_group_id,gg.scope_kind,gg.space_id,gg.project_id," +
      "gg.valid_until_ms,gg.approved_by_user_id," +
      "(SELECT COUNT(*) FROM product_remote_grant_capabilities c " +
      "WHERE c.grant_group_id=gg.grant_group_id) AS capability_count," +
      "(SELECT COUNT(*) FROM product_remote_grant_capabilities c " +
      "WHERE c.grant_group_id=gg.grant_group_id AND c.capability='product.target.read' " +
      "AND c.access_mode='read') AS exact_capability_count " +
      "FROM product_remote_grant_groups gg WHERE gg.owner_user_id=? " +
      "AND gg.device_id=? AND gg.client_kind='product-mcp' AND gg.client_id=? " +
      "AND gg.profile_key='mcp-discovery' AND gg.state='active'",
    ).bind(ownerUserId, device.device_id, oauthClientId)
      .all<Record<string, unknown>>();
    const list = activeGroups.results ?? [];
    const only = list[0];
    const exact = list.length === 1 && only
      && only.scope_kind === "device" && only.space_id === null && only.project_id === null
      && only.valid_until_ms === null && only.approved_by_user_id === ownerUserId
      && Number(only.capability_count) === 1
      && Number(only.exact_capability_count) === 1;
    if (!exact) {
      repair.push({
        deviceId: String(device.device_id),
        groupId: crypto.randomUUID(),
        grantId: crypto.randomUUID(),
      });
    }
  }

  if (repair.length > 0) {
    const placeholders = repair.map(() => "?").join(",");
    const requestedRows = repair.map(() => "(?,?,?)").join(",");
    const requestedValues: unknown[] = [];
    for (const item of repair) requestedValues.push(item.deviceId, item.groupId, item.grantId);

    const canonical = canonicalDiscoveryGrantSql(
      "product_remote_grant_groups.owner_user_id",
      "product_remote_grant_groups.device_id",
      "product_remote_grant_groups.client_id",
    );
    const revokeSql =
      "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? " +
      "WHERE owner_user_id=? AND client_kind='product-mcp' AND client_id=? " +
      "AND profile_key='mcp-discovery' AND state='active' AND device_id IN (" + placeholders + ") " +
      "AND NOT " + canonical + " AND " +
      ownerEligibilitySql("product_remote_grant_groups.owner_user_id", now) +
      " AND EXISTS (SELECT 1 FROM product_client_consents cc " +
      "JOIN product_oauth_clients oc ON oc.client_id=cc.client_id " +
      "WHERE cc.owner_user_id=? AND cc.client_kind='product-mcp' AND cc.client_id=? " +
      "AND cc.consent_state='active' AND cc.revoked_at_ms IS NULL " +
      "AND oc.deleted_at_ms IS NULL AND oc.client_type='public')";

    const groupInsertSql =
      "WITH requested(device_id,grant_group_id,grant_id) AS (VALUES " + requestedRows + ") " +
      "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id," +
      "device_id,client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id," +
      "valid_until_ms,created_at_ms,updated_at_ms) " +
      "SELECT r.grant_group_id,d.owner_user_id,NULL,NULL,d.device_id,'product-mcp',?," +
      "'device','mcp-discovery','active',d.owner_user_id,NULL,?,? " +
      "FROM requested r JOIN product_devices d ON d.device_id=r.device_id " +
      "WHERE d.owner_user_id=? AND d.state='active' " +
      "AND " + ownerEligibilitySql("d.owner_user_id", now) +
      " AND EXISTS (SELECT 1 FROM product_client_consents cc " +
      "JOIN product_oauth_clients oc ON oc.client_id=cc.client_id " +
      "WHERE cc.owner_user_id=d.owner_user_id AND cc.client_kind='product-mcp' " +
      "AND cc.client_id=? AND cc.consent_state='active' AND cc.revoked_at_ms IS NULL " +
      "AND oc.deleted_at_ms IS NULL AND oc.client_type='public') " +
      "AND NOT " + canonicalDiscoveryGrantSql("d.owner_user_id","d.device_id","?");

    const capabilityInsertSql =
      "WITH requested(device_id,grant_group_id,grant_id) AS (VALUES " + requestedRows + ") " +
      "INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) " +
      "SELECT r.grant_id,r.grant_group_id,'product.target.read','read' FROM requested r " +
      "JOIN product_remote_grant_groups gg ON gg.grant_group_id=r.grant_group_id " +
      "AND gg.owner_user_id=? AND gg.client_kind='product-mcp' AND gg.client_id=? " +
      "AND gg.profile_key='mcp-discovery' AND gg.state='active'";

    const statements = [
      db.prepare(revokeSql).bind(
        now, ownerUserId, oauthClientId, ...repair.map(item => item.deviceId),
        ownerUserId, oauthClientId,
      ),
      db.prepare(groupInsertSql).bind(
        ...requestedValues, oauthClientId, now, now, ownerUserId, oauthClientId,
        oauthClientId, oauthClientId,
      ),
      db.prepare(capabilityInsertSql).bind(...requestedValues, ownerUserId, oauthClientId),
    ];
    await db.batch(statements);
  }

  const verification = await db.prepare(
    "SELECT d.device_id FROM product_devices d WHERE d.owner_user_id=? AND d.state='active' " +
    "AND NOT " + canonicalDiscoveryGrantSql("d.owner_user_id","d.device_id","?") +
    " LIMIT 1",
  ).bind(ownerUserId, oauthClientId, oauthClientId).first<{ device_id: string }>();
  if (verification) {
    return { ok: false, error: "product_mcp_target_grant_reconciliation_failed" };
  }
  return {
    ok: true,
    client_kind: "product-mcp",
    client_id: oauthClientId,
    capability: "product.target.read",
    access_mode: "read",
    devices_granted: devices.length,
    grants_created: repair.length,
  };
}

function validTargetRuntimeCapabilities(value: unknown): value is string[] {
  return Array.isArray(value) && value.length >= 1 && value.length <= 1024
    && value.every((name,index) => typeof name === "string"
      && /^[a-z][a-z0-9._-]{0,159}$/.test(name)
      && (index === 0 || value[index - 1] < name));
}

function targetDesktopSession(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const item = value as Record<string, unknown>;
  if (typeof item.accountAuthenticated !== "boolean"
      || typeof item.pinUnlocked !== "boolean"
      || !(item.subjectFingerprint === null
        || (typeof item.subjectFingerprint === "string" && /^[0-9a-f]{64}$/.test(item.subjectFingerprint)))
      || typeof item.attestedAt !== "string" || !Number.isFinite(Date.parse(item.attestedAt))) return null;
  return {
    account_authenticated: item.accountAuthenticated,
    pin_unlocked: item.pinUnlocked,
    subject_fingerprint: item.subjectFingerprint,
    attested_at: new Date(item.attestedAt).toISOString(),
  };
}

/** D1 projection matching the current Product target contract. Runtime
 * capability inventory is visible only when its own digest equals the latest
 * heartbeat digest and presence is fresh. The manifest never grants access. */
export async function listCanonicalProductTargetsD1(
  db: ProductD1Database,
  input: Readonly<{
    ownerUserId: string;
    clientKind: "ordax-web" | "ordax-mobile" | "product-mcp";
    clientId: string;
  }>,
): Promise<Record<string, unknown>> {
  if (!isUuid(input.ownerUserId)
      || !["ordax-web","ordax-mobile","product-mcp"].includes(input.clientKind)
      || typeof input.clientId !== "string"
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/.test(input.clientId)) {
    return { ok: false, error: "product_target_identity_invalid", targets: [] };
  }
  const now = Date.now();
  if (!(await ownerEligible(db,input.ownerUserId,now))) {
    return { ok: false, error: "product_owner_auth_ineligible", targets: [] };
  }

  let connected = false;
  if (input.clientKind === "product-mcp") {
    const consent = await db.prepare(
      "SELECT 1 AS active FROM product_client_consents cc " +
      "JOIN product_oauth_clients client ON client.client_id=cc.client_id " +
      "WHERE cc.owner_user_id=? AND cc.client_kind='product-mcp' AND cc.client_id=? " +
      "AND cc.consent_state='active' AND cc.revoked_at_ms IS NULL " +
      "AND client.deleted_at_ms IS NULL AND client.client_type='public' LIMIT 1",
    ).bind(input.ownerUserId,input.clientId).first<{ active: number }>();
    connected = consent?.active === 1;
  }

  const grantRows = await db.prepare(
    "SELECT gg.grant_group_id,gg.profile_key,gg.device_id,gg.scope_kind,gg.space_id,gg.project_id," +
    "gg.valid_until_ms,gc.capability,gc.access_mode " +
    "FROM product_remote_grant_groups gg " +
    "JOIN product_remote_grant_capabilities gc ON gc.grant_group_id=gg.grant_group_id " +
    "JOIN product_devices d ON d.device_id=gg.device_id AND d.state='active' " +
    "WHERE gg.owner_user_id=? AND gg.client_kind=? AND gg.client_id=? " +
    "AND gg.state='active' AND (gg.valid_until_ms IS NULL OR gg.valid_until_ms>?) " +
    "ORDER BY gg.device_id,gg.profile_key,gg.grant_group_id,gc.capability",
  ).bind(input.ownerUserId,input.clientKind,input.clientId,now).all<Record<string,unknown>>();

  type GrantGroupProjection = {
    grant_group_id: string;
    profile_key: string;
    scope_kind: "device" | "space" | "project";
    space_id: string | null;
    project_id: string | null;
    valid_until: string | null;
    capabilities: Array<{ capability: string; access_mode: string }>;
  };
  const groupsByDevice = new Map<string,Map<string,GrantGroupProjection>>();
  for (const item of grantRows.results ?? []) {
    const deviceId = String(item.device_id);
    let groups = groupsByDevice.get(deviceId);
    if (!groups) { groups = new Map(); groupsByDevice.set(deviceId,groups); }
    const groupId = String(item.grant_group_id);
    let group = groups.get(groupId);
    if (!group) {
      group = {
        grant_group_id: groupId,
        profile_key: String(item.profile_key),
        scope_kind: String(item.scope_kind) as GrantGroupProjection["scope_kind"],
        space_id: item.space_id === null ? null : String(item.space_id),
        project_id: item.project_id === null ? null : String(item.project_id),
        valid_until: item.valid_until_ms == null
          ? null : new Date(Number(item.valid_until_ms)).toISOString(),
        capabilities: [],
      };
      groups.set(groupId,group);
    }
    group.capabilities.push({
      capability: String(item.capability),
      access_mode: String(item.access_mode),
    });
  }

  const deviceRows = await db.prepare(
    "SELECT d.device_id,d.display_name,d.device_kind,d.channel," +
    "p.runtime_kind,p.agent_version,p.instance_id,p.catalog_digest,p.desktop_session_json," +
    "p.online,p.last_seen_at_ms,p.capabilities_json,p.capability_digest,p.capability_manifest_digest," +
    "EXISTS (SELECT 1 FROM product_remote_grant_groups revoked " +
    "WHERE revoked.owner_user_id=? AND revoked.device_id=d.device_id " +
    "AND revoked.client_kind=? AND revoked.client_id=? AND revoked.scope_kind='device' " +
    "AND revoked.space_id IS NULL AND revoked.project_id IS NULL AND revoked.state='revoked') " +
    "AS discovery_revoked " +
    "FROM product_devices d LEFT JOIN product_device_presence p ON p.device_id=d.device_id " +
    "WHERE d.state='active' AND (d.owner_user_id=? OR EXISTS (" +
    "SELECT 1 FROM product_remote_grant_groups granted WHERE granted.owner_user_id=? " +
    "AND granted.device_id=d.device_id AND granted.client_kind=? AND granted.client_id=? " +
    "AND granted.state='active' AND (granted.valid_until_ms IS NULL OR granted.valid_until_ms>?))) " +
    "ORDER BY d.display_name,d.device_id LIMIT 201",
  ).bind(
    input.ownerUserId,input.clientKind,input.clientId,
    input.ownerUserId,input.ownerUserId,input.clientKind,input.clientId,now,
  ).all<Record<string,unknown>>();
  if ((deviceRows.results ?? []).length > 200) {
    return { ok: false, error: "product_target_limit_exceeded", targets: [] };
  }

  const targets: Array<Record<string,unknown>> = [];
  for (const row of deviceRows.results ?? []) {
    const deviceId = String(row.device_id);
    const groups = [...(groupsByDevice.get(deviceId)?.values() ?? [])]
      .sort((a,b) => a.profile_key.localeCompare(b.profile_key)
        || a.grant_group_id.localeCompare(b.grant_group_id));
    const discoveryRevoked = Number(row.discovery_revoked) === 1;
    const eligible = groups.length > 0 || (connected && !discoveryRevoked);
    if (!eligible) continue;

    const lastSeenMs = row.last_seen_at_ms == null ? null : Number(row.last_seen_at_ms);
    const online = Number(row.online) === 1 && lastSeenMs !== null
      && lastSeenMs <= now && lastSeenMs > now-SIX_MINUTES;

    let runtimeCapabilities: string[] | null = null;
    if (online && row.capabilities_json !== null
        && row.capability_manifest_digest === row.capability_digest) {
      try {
        const parsed = JSON.parse(String(row.capabilities_json));
        if (validTargetRuntimeCapabilities(parsed)) runtimeCapabilities = [...parsed];
      } catch { runtimeCapabilities = null; }
    }

    let desktopSession: Record<string,unknown> | null = null;
    if (row.desktop_session_json !== null) {
      try { desktopSession = targetDesktopSession(JSON.parse(String(row.desktop_session_json))); }
      catch { desktopSession = null; }
    }

    const runtimeKind = typeof row.runtime_kind === "string"
      && ["ordax-os","desktop-agent","mobile-client","other"].includes(row.runtime_kind)
      ? row.runtime_kind : null;
    const agentVersion = typeof row.agent_version === "string"
      && row.agent_version.length >= 1 && row.agent_version.length <= 80
      && row.agent_version.trim() === row.agent_version ? row.agent_version : null;
    const instanceId = isUuid(row.instance_id) ? row.instance_id.toLowerCase() : null;
    const catalogDigest = isDigest(row.catalog_digest) ? row.catalog_digest : null;
    const name = typeof row.display_name === "string" && row.display_name.length >= 1
      ? row.display_name : "ORDAX device";

    targets.push({
      device_id: deviceId,
      device_name: name,
      device_kind: row.device_kind,
      channel: row.channel,
      runtime_kind: runtimeKind,
      agent_version: agentVersion,
      instance_id: instanceId,
      catalog_digest: catalogDigest,
      desktop_session: desktopSession,
      online,
      last_seen_at: lastSeenMs === null ? null : new Date(lastSeenMs).toISOString(),
      grant_groups: groups,
      runtime_capabilities: runtimeCapabilities,
      client_connected: connected && (groups.length > 0 || !discoveryRevoked),
      link_id: null,
    });
  }
  return { ok: true, targets };
}

/**
 * The canonical RPC permits a NULL client_id. The DEV D1 baseline predates
 * that contract and stores client_id as NOT NULL, so use one reserved internal
 * sentinel. It cannot collide with accepted client IDs (which must start with
 * an alphanumeric character) and is never exposed as a public client ID.
 */
const NULL_REMOTE_CLIENT_ID = "__ordax_null_client_id__";
const REMOTE_CLIENT_KINDS = new Set(["ordax-web", "ordax-mobile", "product-mcp"]);

export type ProductD1RemoteGrantGroupInput = Readonly<{
  ownerUserId: string;
  spaceId: string | null;
  projectId: string | null;
  deviceId: string;
  clientKind: "ordax-web" | "ordax-mobile" | "product-mcp";
  clientId: string | null;
  profileKey: string;
  capabilities: readonly Readonly<{ capability: string; accessMode: "read" | "write" }>[];
  validUntilMs: number | null;
}>;

export type ProductD1RemoteGrantGroupResult =
  | { ok: true; grant_group_id: string; capability_count: number; scope_kind: "device" | "project" }
  | { ok: false; error: string };

function validRemoteGrantGroupInput(input: ProductD1RemoteGrantGroupInput, now: number): boolean {
  if (!isUuid(input.ownerUserId) || !isUuid(input.deviceId)
      || !REMOTE_CLIENT_KINDS.has(input.clientKind)
      || (input.clientId !== null && (typeof input.clientId !== "string"
        || input.clientId.length < 8 || input.clientId.length > 160
        || !/^[A-Za-z0-9][A-Za-z0-9._:-]+$/.test(input.clientId)))
      || (input.spaceId !== null && !isUuid(input.spaceId))
      || (input.projectId !== null && !isUuid(input.projectId))
      || ((input.projectId === null) !== (input.spaceId === null))
      || typeof input.profileKey !== "string"
      || input.profileKey.length < 2 || input.profileKey.length > 80
      || !/^[a-z][a-z0-9._-]+$/.test(input.profileKey)
      || !Array.isArray(input.capabilities)
      || input.capabilities.length < 1 || input.capabilities.length > 128
      || (input.validUntilMs !== null && (!Number.isSafeInteger(input.validUntilMs)
        || input.validUntilMs <= now))) return false;
  const seen = new Set<string>();
  for (const item of input.capabilities) {
    if (!item || typeof item.capability !== "string"
        || item.capability.length < 2 || item.capability.length > 120
        || !/^[a-z][a-z0-9._-]+$/.test(item.capability)
        || (item.accessMode !== "read" && item.accessMode !== "write")
        || seen.has(item.capability)) return false;
    seen.add(item.capability);
  }
  return true;
}

/** Generic equivalent of ordax_replace_remote_grant_group_v1 (#27).
 * Owner eligibility, scope checks, replacement and capability writes fail
 * closed; D1 batch commits the new group and revokes its prior sibling atomically.
 */
export async function replaceRemoteGrantGroupD1(
  db: ProductD1Database,
  input: ProductD1RemoteGrantGroupInput,
): Promise<ProductD1RemoteGrantGroupResult> {
  const now = Date.now();
  if (!validRemoteGrantGroupInput(input, now)) return { ok: false, error: "remote_grant_invalid" };
  if (!(await ownerEligible(db, input.ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }
  const scopeInput: ProductD1OwnerGrantInput = {
    ownerUserId: input.ownerUserId, spaceId: input.spaceId, projectId: input.projectId,
    deviceId: input.deviceId, clientId: NULL_REMOTE_CLIENT_ID, profileKey: input.profileKey,
    capabilities: input.capabilities, validUntilMs: input.validUntilMs,
  };
  const scopeError = await validateOwnerGrantScope(db, scopeInput);
  if (scopeError) return { ok: false, error: scopeError };

  const groupId = crypto.randomUUID();
  const scopeKind = input.projectId === null ? "device" : "project";
  const storedClientId = input.clientId ?? NULL_REMOTE_CLIENT_ID;
  const scopeClause = scopeKind === "device"
    ? "AND ?='device' AND ? IS NULL AND ? IS NULL " +
      "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? " +
      "AND d.owner_user_id=? AND d.state='active')"
    : "AND ?='project' " +
      "AND EXISTS (SELECT 1 FROM product_devices d WHERE d.device_id=? AND d.state='active') " +
      "AND EXISTS (SELECT 1 FROM product_spaces s WHERE s.space_id=? AND s.state='active' " +
      "AND (s.owner_user_id=? OR EXISTS (SELECT 1 FROM product_space_members member " +
      "WHERE member.space_id=s.space_id AND member.user_id=? AND member.state='active' " +
      "AND member.role IN ('owner','admin')))) " +
      "AND EXISTS (SELECT 1 FROM product_projects p WHERE p.project_id=? AND p.space_id=? AND p.state='active') " +
      "AND EXISTS (SELECT 1 FROM product_space_devices sd WHERE sd.space_id=? AND sd.device_id=? " +
      "AND sd.state='active' AND sd.access_mode='execute') " +
      "AND EXISTS (SELECT 1 FROM product_project_device_bindings b WHERE b.project_id=? " +
      "AND b.device_id=? AND b.state='active' AND NOT EXISTS (SELECT 1 FROM json_each(?) requested " +
      "WHERE NOT EXISTS (SELECT 1 FROM json_each(b.allowed_capabilities) allowed " +
      "WHERE allowed.value=requested.value)))";
  const insertGroupSql =
    "INSERT INTO product_remote_grant_groups(" +
    "grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id," +
    "scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,updated_at_ms) " +
    "SELECT ?,?,?,?,?,?,?,?,?, 'active',?,?,?,? " +
    "WHERE " + ownerEligibilitySql("?", now) + " " + scopeClause;
  const baseValues: unknown[] = [
    groupId, input.ownerUserId, input.spaceId, input.projectId, input.deviceId,
    input.clientKind, storedClientId, scopeKind, input.profileKey,
    input.ownerUserId, input.validUntilMs, now, now, input.ownerUserId,
  ];
  const scopeValues: unknown[] = scopeKind === "device"
    ? [scopeKind, input.spaceId, input.projectId, input.deviceId, input.ownerUserId]
    : [
      scopeKind, input.deviceId, input.spaceId, input.ownerUserId, input.ownerUserId,
      input.projectId, input.spaceId, input.spaceId, input.deviceId,
      input.projectId, input.deviceId,
      JSON.stringify(input.capabilities.map(item => item.capability)),
    ];
  const revokePreviousSql =
    "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? " +
    "WHERE owner_user_id=? AND device_id=? AND client_kind=? AND client_id=? " +
    "AND profile_key=? AND space_id IS ? AND project_id IS ? AND state='active' " +
    "AND grant_group_id<>? AND EXISTS (SELECT 1 FROM product_remote_grant_groups created " +
    "WHERE created.grant_group_id=? AND created.owner_user_id=? AND created.state='active')";
  const statements = [
    db.prepare(insertGroupSql).bind(...baseValues, ...scopeValues),
    db.prepare(revokePreviousSql).bind(
      now, input.ownerUserId, input.deviceId, input.clientKind, storedClientId,
      input.profileKey, input.spaceId, input.projectId, groupId, groupId, input.ownerUserId,
    ),
    ...input.capabilities.map(item => db.prepare(
      "INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) " +
      "SELECT ?,grant_group_id,?,? FROM product_remote_grant_groups " +
      "WHERE grant_group_id=? AND owner_user_id=? AND state='active'",
    ).bind(crypto.randomUUID(), item.capability, item.accessMode, groupId, input.ownerUserId)),
  ];
  const results = await db.batch(statements);
  if (Number(results[0]?.meta?.changes ?? 0) !== 1) {
    if (!(await ownerEligible(db, input.ownerUserId))) {
      return { ok: false, error: "product_owner_auth_ineligible" };
    }
    const latestScopeError = await validateOwnerGrantScope(db, scopeInput);
    return { ok: false, error: latestScopeError ?? "remote_grant_invalid" };
  }
  if (results.slice(2).some(result => Number(result?.meta?.changes ?? 0) !== 1)) {
    throw new Error("product_d1_remote_grant_capability_batch_incomplete");
  }
  return {
    ok: true, grant_group_id: groupId, capability_count: input.capabilities.length, scope_kind: scopeKind,
  };
}

/** Generic equivalent of ordax_revoke_remote_grant_group_v1 (#28).
 * No client-kind narrowing: the canonical RPC revokes the exact Owner/group
 * pair, including groups created for web, mobile, or Product MCP clients.
 */
export async function revokeRemoteGrantGroupD1(
  db: ProductD1Database,
  ownerUserId: string,
  grantGroupId: string,
): Promise<Record<string, unknown>> {
  if (!isUuid(ownerUserId) || !isUuid(grantGroupId)) {
    return { ok: false, error: "remote_grant_revoke_invalid" };
  }
  const now = Date.now();
  const results = await db.batch([
    db.prepare(
      "SELECT COUNT(*) AS count FROM product_remote_grant_capabilities gc " +
      "JOIN product_remote_grant_groups gg ON gg.grant_group_id=gc.grant_group_id " +
      "WHERE gg.owner_user_id=? AND gg.grant_group_id=? AND gg.state='active'",
    ).bind(ownerUserId, grantGroupId),
    db.prepare(
      "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? " +
      "WHERE owner_user_id=? AND grant_group_id=? AND state='active'",
    ).bind(now, ownerUserId, grantGroupId),
  ]);
  if (Number(results[1]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, error: "remote_grant_group_not_found" };
  }
  const count = resultRows(results[0] as D1Result<{ count: number }>)[0]?.count ?? 0;
  return { ok: true, grant_group_id: grantGroupId, revoked_capabilities: Number(count) };
}
