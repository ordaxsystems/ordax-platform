/**
 * DEV-only D1 port of:
 * - ordax_owner_project_onboarding_state_v1
 * - ordax_create_project_v1
 *
 * Supabase Auth JWT verification happens before this module is called.
 * product_owners is only a projection of the verified (issuer, subject).
 * The existing eligibility projection remains an additional fail-closed
 * account-status predicate until all Product eligibility RPCs are ported.
 */
export type ProjectD1Statement = {
  bind(...values: unknown[]): ProjectD1Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results?: T[] }>;
  run(): Promise<{ meta?: { changes?: number } }>;
};
export type ProjectD1Database = {
  prepare(sql: string): ProjectD1Statement;
  batch(statements: ProjectD1Statement[]): Promise<Array<{ meta?: { changes?: number } }>>;
};
export type ProjectD1Env = { DB: ProjectD1Database };
export type ProjectOwnerPrincipal = { issuer: string; ownerUserId: string };
type Row = Record<string, any>;
type Json = Record<string, unknown>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PROJECT_KINDS = new Set(["general", "development", "creative", "legal", "business", "research"]);
const now = () => Date.now();
const changed = (r: { meta?: { changes?: number } } | null | undefined) => Number(r?.meta?.changes ?? 0);
const invalid = (error: string): Json => ({ ok: false, error });

async function projectOwnerEligible(db: ProjectD1Database, principal: ProjectOwnerPrincipal): Promise<boolean> {
  if (!UUID.test(principal.ownerUserId) || typeof principal.issuer !== "string" ||
      principal.issuer.length < 8 || principal.issuer.length > 512) return false;
  const t = now();
  // This is a relational projection only. It cannot authenticate a caller.
  await db.prepare(
    "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
    "VALUES(?,?,?,'active',?,?) ON CONFLICT(issuer,subject_id) DO NOTHING",
  ).bind(principal.ownerUserId, principal.issuer, principal.ownerUserId, t, t).run();
  const owner = await db.prepare(
    "SELECT owner_user_id FROM product_owners WHERE owner_user_id=? AND issuer=? AND subject_id=? AND state='active'",
  ).bind(principal.ownerUserId, principal.issuer, principal.ownerUserId).first();
  if (!owner) return false;

  // Preserve the canonical trusted-actor account predicates while their
  // upstream Supabase Auth projection is still required by other Store calls.
  const eligibility = await db.prepare(
    "SELECT 1 AS eligible FROM product_owner_auth_eligibility " +
    "WHERE owner_user_id=? AND deleted_at_ms IS NULL AND is_anonymous=0 " +
    "AND confirmed_at_ms IS NOT NULL AND (banned_until_ms IS NULL OR banned_until_ms<=?) " +
    "AND account_exists=1",
  ).bind(principal.ownerUserId, t).first();
  return !!eligibility;
}

async function canAdminSpace(db: ProjectD1Database, ownerUserId: string, spaceId: string): Promise<boolean> {
  const row = await db.prepare(
    "SELECT 1 AS allowed FROM product_spaces s WHERE s.space_id=? AND s.state='active' AND (" +
    "s.owner_user_id=? OR EXISTS (SELECT 1 FROM product_space_members m " +
    "WHERE m.space_id=s.space_id AND m.user_id=? AND m.state='active' AND m.role='admin'))",
  ).bind(spaceId, ownerUserId, ownerUserId).first();
  return !!row;
}

export async function createOwnerProjectD1(
  env: ProjectD1Env,
  principal: ProjectOwnerPrincipal,
  input: { spaceId: string; name: string; kind: string },
): Promise<Json> {
  if (!UUID.test(input.spaceId)) return invalid("project_identity_invalid");
  if (!await projectOwnerEligible(env.DB, principal)) return invalid("trusted_actor_auth_ineligible");
  const space = await env.DB.prepare("SELECT state FROM product_spaces WHERE space_id=?")
    .bind(input.spaceId).first<{ state: string }>();
  if (!space) return invalid("space_not_found");
  if (space.state !== "active") return invalid("space_inactive");
  if (!await canAdminSpace(env.DB, principal.ownerUserId, input.spaceId))
    return invalid("space_admin_required");
  if (typeof input.name !== "string" || input.name.trim().length < 1 ||
      input.name.trim().length > 120 || input.name !== input.name.trim() ||
      /[\x00-\x1f\x7f]/.test(input.name)) return invalid("project_name_invalid");
  if (!PROJECT_KINDS.has(input.kind)) return invalid("project_kind_invalid");

  const projectId = crypto.randomUUID();
  const t = now();
  // Both writes execute in one D1 transaction. The INSERT..SELECT repeats the
  // authorization predicate at the write boundary to close the precheck race.
  const results = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "SELECT ?,s.space_id,?,?,'active',?,? FROM product_spaces s " +
      "WHERE s.space_id=? AND s.state='active' " +
      "AND EXISTS (SELECT 1 FROM product_owners o WHERE o.owner_user_id=? AND o.issuer=? " +
      "AND o.subject_id=? AND o.state='active') " +
      "AND EXISTS (SELECT 1 FROM product_owner_auth_eligibility e WHERE e.owner_user_id=? " +
      "AND e.deleted_at_ms IS NULL AND e.is_anonymous=0 AND e.confirmed_at_ms IS NOT NULL " +
      "AND (e.banned_until_ms IS NULL OR e.banned_until_ms<=?) AND e.account_exists=1) " +
      "AND (s.owner_user_id=? OR EXISTS (SELECT 1 FROM product_space_members m " +
      "WHERE m.space_id=s.space_id AND m.user_id=? AND m.state='active' AND m.role='admin'))",
    ).bind(projectId, principal.ownerUserId, input.name, t, t, input.spaceId,
      principal.ownerUserId, principal.issuer, principal.ownerUserId, principal.ownerUserId,
      t, principal.ownerUserId, principal.ownerUserId),
    env.DB.prepare(
      "INSERT INTO product_project_details(project_id,created_by_user_id,kind,metadata_json,created_at_ms) " +
      "SELECT project_id,? ,?,'{}',? FROM product_projects WHERE project_id=? AND owner_user_id=?",
    ).bind(principal.ownerUserId, input.kind, t, projectId, principal.ownerUserId),
  ]);
  if (changed(results[0]) !== 1) {
    if (!await projectOwnerEligible(env.DB, principal))
      return invalid("trusted_actor_auth_ineligible");
    const latestSpace = await env.DB.prepare("SELECT state FROM product_spaces WHERE space_id=?")
      .bind(input.spaceId).first<{ state: string }>();
    if (!latestSpace) return invalid("space_not_found");
    if (latestSpace.state !== "active") return invalid("space_inactive");
    return invalid("space_admin_required");
  }
  if (changed(results[1]) !== 1) throw new Error("project_detail_write_invariant_failed");
  return { ok: true, project_id: projectId, space_id: input.spaceId,
    created_by_user_id: principal.ownerUserId, state: "active" };
}

export async function readOwnerProjectOnboardingStateD1(
  env: ProjectD1Env,
  principal: ProjectOwnerPrincipal,
  input: { deviceId: string },
): Promise<Json> {
  if (!UUID.test(input.deviceId)) return invalid("owner_project_onboarding_invalid");
  if (!await projectOwnerEligible(env.DB, principal)) return invalid("product_owner_auth_ineligible");
  const device = await env.DB.prepare(
    "SELECT 1 AS owned FROM product_devices WHERE device_id=? AND owner_user_id=? AND state='active'",
  ).bind(input.deviceId, principal.ownerUserId).first();
  if (!device) return invalid("device_not_owned");

  const spacesResult = await env.DB.prepare(
    "SELECT s.space_id,s.name,s.kind,s.state FROM product_spaces s " +
    "WHERE s.state='active' AND (s.owner_user_id=? OR EXISTS (" +
    "SELECT 1 FROM product_space_members m WHERE m.space_id=s.space_id AND m.user_id=? " +
    "AND m.state='active' AND m.role='admin')) ORDER BY s.created_at_ms,s.space_id",
  ).bind(principal.ownerUserId, principal.ownerUserId).all<Row>();

  const projectsResult = await env.DB.prepare(
    "SELECT p.project_id,p.space_id,p.name,COALESCE(d.kind,'general') AS kind,p.state," +
    "(SELECT COUNT(*) FROM product_project_connections c WHERE c.project_id=p.project_id " +
    "AND c.space_id=p.space_id AND c.provider='github' AND c.state='active') AS github_connection_count," +
    "(SELECT CASE WHEN COUNT(*)=1 THEN MIN(lower(c.repository_full_name)) ELSE NULL END " +
    "FROM product_project_connections c WHERE c.project_id=p.project_id AND c.space_id=p.space_id " +
    "AND c.provider='github' AND c.state='active') AS repository_full_name," +
    "EXISTS(SELECT 1 FROM product_space_devices sd WHERE sd.space_id=p.space_id AND sd.device_id=? " +
    "AND sd.state='active' AND sd.access_mode='execute') AS space_device_execute," +
    "EXISTS(SELECT 1 FROM product_project_device_bindings b WHERE b.project_id=p.project_id " +
    "AND b.device_id=? AND b.state='active') AS project_device_bound " +
    "FROM product_projects p LEFT JOIN product_project_details d ON d.project_id=p.project_id " +
    "WHERE p.state='active' AND (EXISTS(SELECT 1 FROM product_spaces s WHERE s.space_id=p.space_id " +
    "AND s.owner_user_id=?) OR EXISTS(SELECT 1 FROM product_space_members m WHERE m.space_id=p.space_id " +
    "AND m.user_id=? AND m.state='active' AND m.role='admin')) " +
    "ORDER BY p.created_at_ms,p.project_id",
  ).bind(input.deviceId, input.deviceId, principal.ownerUserId, principal.ownerUserId).all<Row>();

  const spaces = (spacesResult.results ?? []).map((row) => ({
    space_id: row.space_id, name: row.name, kind: row.kind, state: row.state,
  }));
  const projects = (projectsResult.results ?? []).map((row) => {
    const count = Number(row.github_connection_count ?? 0);
    const execute = Number(row.space_device_execute ?? 0) === 1;
    const bound = Number(row.project_device_bound ?? 0) === 1;
    return {
      project_id: row.project_id, space_id: row.space_id, name: row.name,
      kind: row.kind, state: row.state, github_connection_count: count,
      repository_full_name: count === 1 ? row.repository_full_name : null,
      space_device_execute: execute, project_device_bound: bound,
      next_state: count === 0 ? "needs_github_installation" :
        count > 1 ? "needs_repository_selection" :
        (!execute || !bound) ? "needs_device_binding" : "ready_without_grants",
    };
  });
  return { ok: true, device_id: input.deviceId, spaces, projects,
    next_state: spaces.length === 0 ? "needs_space" : projects.length === 0 ? "needs_project" : null };
}
