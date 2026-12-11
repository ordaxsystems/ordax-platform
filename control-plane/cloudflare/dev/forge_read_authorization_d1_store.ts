/**
 * DEV D1 port of ordax_forge_read_authorization_v1.
 * All subject/client/grant identity is resolved from the active, fully fenced
 * action row. The only caller identity is the authenticated Device token.
 */
export type ForgeReadStatement = {
  bind(...values: unknown[]): ForgeReadStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
};
export type ForgeReadDB = { prepare(sql: string): ForgeReadStatement };
export type ForgeReadEnv = { DB: ForgeReadDB };
export type ForgeReadInput = {
  deviceId: string;
  tokenSha256: string;
  requestId: string;
  effectId: string;
  attemptId: string;
  leaseId: string;
  executionEpoch: number;
  agentInstanceId: string;
  bootId: string;
};
type Json = Record<string, unknown>;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;
const deny = (): Json => ({ ok: false, error: "orchestrator_authorization_required" });
export async function forgeReadAuthorizationD1(env: ForgeReadEnv, input: ForgeReadInput): Promise<Json> {
  if (![input.deviceId,input.requestId,input.effectId,input.attemptId,input.leaseId,input.agentInstanceId].every(v => typeof v === "string" && UUID.test(v)) ||
      typeof input.tokenSha256 !== "string" || !HEX64.test(input.tokenSha256) ||
      !Number.isSafeInteger(input.executionEpoch) || input.executionEpoch < 1 ||
      typeof input.bootId !== "string" || input.bootId.length < 8 || input.bootId.length > 160 ||
      /[\x00-\x20\x7f]/u.test(input.bootId)) return deny();
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT r.owner_user_id,r.client_id,r.grant_id,r.lease_expires_at_ms,r.expires_at_ms," +
    "g.valid_until_ms FROM product_action_requests r " +
    "JOIN product_devices d ON d.device_id=r.device_id AND d.owner_user_id=r.owner_user_id " +
    "JOIN product_owners o ON o.owner_user_id=r.owner_user_id AND o.state='active' " +
    "JOIN product_remote_grant_capabilities gc ON gc.grant_id=r.grant_id " +
    "JOIN product_remote_grant_groups g ON g.grant_group_id=gc.grant_group_id " +
    "JOIN product_owner_auth_eligibility e ON e.owner_user_id=r.owner_user_id " +
    "JOIN product_client_consents c ON c.owner_user_id=r.owner_user_id " +
      "AND c.client_kind='product-mcp' AND c.client_id=r.client_id " +
    "JOIN product_oauth_clients oc ON oc.client_id=r.client_id " +
    "WHERE r.request_id=? AND r.device_id=? AND r.effect_id=? AND r.attempt_id=? " +
      "AND r.lease_id=? AND r.execution_epoch=? AND r.agent_instance_id=? AND r.boot_id=? " +
      "AND r.status='running' AND r.lease_expires_at_ms>? AND r.expires_at_ms>? " +
      "AND r.capability='forge.app_read' AND r.access_mode='read' " +
      "AND r.client_kind='product-mcp' AND r.client_id IS NOT NULL " +
      "AND r.space_id IS NULL AND r.project_id IS NULL " +
      "AND d.token_sha256=? AND d.state='active' " +
      "AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL " +
      "AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1 " +
      "AND c.consent_state='active' AND c.revoked_at_ms IS NULL AND oc.deleted_at_ms IS NULL " +
      "AND gc.capability='forge.app_read' AND gc.access_mode='read' " +
      "AND gc.grant_id=r.grant_id AND g.owner_user_id=r.owner_user_id " +
      "AND g.device_id=r.device_id AND g.client_kind='product-mcp' AND g.client_id=r.client_id " +
      "AND g.scope_kind='device' AND g.space_id IS NULL AND g.project_id IS NULL " +
      "AND g.profile_key='forge-app-read' AND g.state='active' " +
      "AND g.approved_by_user_id=r.owner_user_id " +
      "AND (g.valid_until_ms IS NULL OR g.valid_until_ms>?) " +
      "LIMIT 1",
  ).bind(input.requestId,input.deviceId,input.effectId,input.attemptId,input.leaseId,
    input.executionEpoch,input.agentInstanceId,input.bootId,now,now,input.tokenSha256,now,now)
    .first<{owner_user_id:string;client_id:string;grant_id:string;lease_expires_at_ms:number;expires_at_ms:number;valid_until_ms:number|null}>();
  if (!row) return deny();
  const validUntil = Math.min(
    Number(row.lease_expires_at_ms),
    Number(row.expires_at_ms),
    row.valid_until_ms == null ? Number.MAX_SAFE_INTEGER : Number(row.valid_until_ms),
    now + 300000,
  );
  if (!Number.isSafeInteger(validUntil) || validUntil <= Date.now()) return deny();
  return {
    ok: true,
    authorization: {
      schema: "ordax.forge-read-authorization/1",
      subject_id: row.owner_user_id,
      client_id: row.client_id,
      device_id: input.deviceId,
      grant_id: row.grant_id,
      app_id: "br.com.ordax.forge",
      capability: "forge.app_read",
      expires_at_ms: validUntil,
    },
  };
}
