import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomUUID } from "node:crypto";
import {
  approveProjectWorkspaceResourceD1,
  commitProjectWorkspaceResourceD1,
  revokeProjectWorkspaceResourceD1,
  verifyProjectWorkspaceResourceD1,
} from "../cloudflare/dev/project_workspace_resource_d1_store.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../cloudflare/d1-dev/migrations");
class Statement {
  db: DatabaseSync; sql: string; values: any[] = [];
  constructor(db: DatabaseSync, sql: string) { this.db = db; this.sql = sql; }
  bind(...values: any[]) { this.values = values; return this; }
  async first() { return this.db.prepare(this.sql).get(...this.values) ?? null; }
  async all() { return { results: this.db.prepare(this.sql).all(...this.values) }; }
  async run() {
    const result = this.db.prepare(this.sql).run(...this.values);
    return { success: true, meta: { changes: result.changes } };
  }
}
class D1 {
  db: DatabaseSync;
  constructor() {
    this.db = new DatabaseSync(":memory:");
    this.db.exec("PRAGMA foreign_keys=ON");
    for (const name of ["0001_product_state.sql", "0002_product_action_capacity_attestation.sql",
      "0003_product_owner_auth_eligibility.sql", "0004_owner_grant_and_client_projection.sql",
      "0005_product_target_discovery_projection.sql", "0006_forge_gateway.sql",
      "0007_project_onboarding.sql", "0008_project_device_binding.sql", "0009_forge_read_authorization.sql",
      "0010_github_authority.sql", "0011_project_workspace_resource_authority.sql"])
      this.db.exec(fs.readFileSync(path.join(root, name), "utf8"));
  }
  prepare(sql: string) { return new Statement(this.db, sql); }
  async batch(statements: Statement[]) {
    const results = [];
    for (const statement of statements) results.push(await statement.run());
    return results;
  }
  close() { this.db.close(); }
}
function digest(s: string) { return createHash("sha256").update(s).digest("hex"); }
function fixture() {
  const d1 = new D1(), db = d1.db, now = Date.now();
  const owner = randomUUID(), device = randomUUID(), client = randomUUID();
  const space = randomUUID(), project = randomUUID();
  const group = randomUUID(), grant = randomUUID(), intent = randomUUID();
  const lab = "lab-project-1", session = "workspace-session-1";
  const resource = "resource_0123456789abcdef";
  const token = "device-token-credential-0123456789abcdef", tokenSha = digest(token);
  db.prepare("INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'active',?,?)")
    .run(owner, "https://issuer.example/auth/v1", owner, now, now);
  db.prepare("INSERT INTO product_owner_auth_eligibility(owner_user_id,deleted_at_ms,is_anonymous,confirmed_at_ms,banned_until_ms,account_exists,verified_at_ms) VALUES(?,NULL,0,?,NULL,1,?)")
    .run(owner, now, now);
  db.prepare("INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state,token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development','active',?,?,?)")
    .run(device, owner, "DEV", tokenSha, now, now);
  db.prepare("INSERT INTO product_oauth_clients(client_id,deleted_at_ms,created_at_ms,updated_at_ms) VALUES(?,NULL,?,?)")
    .run(client, now, now);
  db.prepare("INSERT INTO product_client_consents(owner_user_id,client_kind,client_id,consent_state,granted_at_ms) VALUES(?,'product-mcp',?,'active',?)")
    .run(owner, client, now);
  db.prepare("INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) VALUES(?,?,'Test Space','active',?,?)")
    .run(space, owner, now, now);
  db.prepare("INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) VALUES(?,?,?,'Test Project','active',?,?)")
    .run(project, space, owner, now, now);
  db.prepare("INSERT INTO product_space_members(space_id,user_id,role,state) VALUES(?,?,'owner','active')")
    .run(space, owner);
  db.prepare("INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms,updated_at_ms,granted_by_user_id) VALUES(?,?,'active','execute',?,?,?)")
    .run(space, device, now, now, owner);
  db.prepare("INSERT INTO product_project_device_bindings(project_id,device_id,state,allowed_capabilities,created_at_ms,updated_at_ms) VALUES(?,?,'active','[\"workspace.project_snapshot\"]',?,?)")
    .run(project, device, now, now);
  db.prepare("INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id,device_id,client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,updated_at_ms) VALUES(?,?,?, ?,?,'product-mcp',?,'project','project-workspace-read','active',?,?,?,?)")
    .run(group, owner, space, project, device, client, owner, now + 3600000, now, now);
  db.prepare("INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) VALUES(?,?,'workspace.project_snapshot','read')")
    .run(grant, group);
  return { d1, db, now, owner, device, client, space, project, group, grant, intent, lab, session, resource };
}
function approveInput(f, overrides = {}) {
  return { ownerUserId: f.owner, actorId: f.owner, clientId: f.client, labProjectId: f.lab, workspaceSessionId: f.session, deviceId: f.device, intentId: f.intent, spaceId: f.space, projectId: f.project, resourceId: f.resource, ...overrides };
}
function commitInput(f, overrides = {}) {
  return { deviceId: f.device, intentId: f.intent, actorId: f.owner, clientId: f.client, workspaceSessionId: f.session, resourceId: f.resource, ...overrides };
}
function verifyInput(f, overrides = {}) {
  return { ownerUserId: f.owner, actorId: f.owner, clientId: f.client, labProjectId: f.lab, workspaceSessionId: f.session, deviceId: f.device, resourceId: f.resource, ...overrides };
}
function revokeInput(f) {
  return { ownerUserId: f.owner, clientId: f.client, resourceId: f.resource };
}
async function approveAndCommit(f) {
  assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), true);
  assert.equal(await commitProjectWorkspaceResourceD1({ DB: f.d1 }, commitInput(f)), true);
}
test("approve, commit and verify issue a read-only workspace resource grant", async () => {
  const f = fixture();
  try {
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), true);
    const intentRow = f.db.prepare("SELECT approved_at_ms AS approved_at_ms, expires_at_ms AS expires_at_ms, consumed_at_ms AS consumed_at_ms FROM ordax_workspace_owner_intents WHERE intent_id=?").get(f.intent) as { approved_at_ms: number; expires_at_ms: number; consumed_at_ms: number | null };
    assert.equal(intentRow.expires_at_ms - intentRow.approved_at_ms, 300000);
    assert.equal(intentRow.consumed_at_ms, null);
    const authorityRow = f.db.prepare("SELECT binding_id AS binding_id FROM ordax_lab_project_authorities WHERE owner_user_id=? AND client_id=? AND lab_project_id=?").get(f.owner, f.client, f.lab) as { binding_id: string };
    assert.equal(authorityRow.binding_id, f.intent);
    assert.equal(await commitProjectWorkspaceResourceD1({ DB: f.d1 }, commitInput(f)), true);
    const bindingRow = f.db.prepare("SELECT expires_at_ms AS expires_at_ms, grant_id AS grant_id FROM ordax_workspace_resource_bindings WHERE resource_id=?").get(f.resource) as { expires_at_ms: number; grant_id: string };
    assert.equal(bindingRow.grant_id, f.grant);
    assert.equal(bindingRow.expires_at_ms, f.now + 3600000);
    const consumedRow = f.db.prepare("SELECT consumed_at_ms AS consumed_at_ms FROM ordax_workspace_owner_intents WHERE intent_id=?").get(f.intent) as { consumed_at_ms: number | null };
    assert.notEqual(consumedRow.consumed_at_ms, null);
    const result = await verifyProjectWorkspaceResourceD1({ DB: f.d1 }, verifyInput(f));
    assert.equal(result.ok, true);
    assert.equal(result.schema, "ordax.project-workspace-resource/1");
    const grant = result.grant as Record<string, unknown>;
    assert.deepEqual(Object.keys(grant).sort(), ["active", "actor_id", "allowed_actions", "client_id", "device_id", "grant_id", "issued_at", "issued_by", "lab_project_id", "owner_user_id", "project_id", "resource_id", "revoked_at", "space_id", "valid_until", "workspace_session_id"]);
    assert.equal(grant.grant_id, f.grant);
    assert.equal(grant.resource_id, f.resource);
    assert.equal(grant.valid_until, new Date(f.now + 3600000).toISOString());
    assert.deepEqual(grant.allowed_actions, ["read"]);
    assert.equal(grant.active, true);
    assert.equal(grant.revoked_at, null);
    assert.equal(grant.issued_by, "trusted-runtime-picker");
  } finally { f.d1.close(); }
});
test("approve is idempotent per intent and reuses the lab authority", async () => {
  const f = fixture();
  try {
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), true);
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), false);
    const secondIntent = randomUUID();
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f, { intentId: secondIntent })), true);
    const countRow = f.db.prepare("SELECT COUNT(*) AS total FROM ordax_lab_project_authorities WHERE owner_user_id=? AND client_id=? AND lab_project_id=?").get(f.owner, f.client, f.lab) as { total: number };
    assert.equal(countRow.total, 1);
  } finally { f.d1.close(); }
});
test("commit consumes the intent exactly once", async () => {
  const f = fixture();
  try {
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), true);
    assert.equal(await commitProjectWorkspaceResourceD1({ DB: f.d1 }, commitInput(f)), true);
    assert.equal(await commitProjectWorkspaceResourceD1({ DB: f.d1 }, commitInput(f)), false);
    const result = await verifyProjectWorkspaceResourceD1({ DB: f.d1 }, verifyInput(f));
    assert.equal(result.ok, true);
  } finally { f.d1.close(); }
});
test("commit fails for an expired intent and leaves it unconsumed", async () => {
  const f = fixture();
  try {
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), true);
    f.db.prepare("UPDATE ordax_workspace_owner_intents SET approved_at_ms=?,expires_at_ms=? WHERE intent_id=?").run(f.now - 300000, f.now - 1, f.intent);
    assert.equal(await commitProjectWorkspaceResourceD1({ DB: f.d1 }, commitInput(f)), false);
    const row = f.db.prepare("SELECT consumed_at_ms AS consumed_at_ms FROM ordax_workspace_owner_intents WHERE intent_id=?").get(f.intent) as { consumed_at_ms: number | null };
    assert.equal(row.consumed_at_ms, null);
  } finally { f.d1.close(); }
});
test("commit caps the binding expiry at the parent grant valid_until", async () => {
  const f = fixture();
  try {
    f.db.prepare("UPDATE product_remote_grant_groups SET valid_until_ms=? WHERE grant_group_id=?").run(f.now + 600000, f.group);
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f)), true);
    assert.equal(await commitProjectWorkspaceResourceD1({ DB: f.d1 }, commitInput(f)), true);
    const bindingRow = f.db.prepare("SELECT expires_at_ms AS expires_at_ms FROM ordax_workspace_resource_bindings WHERE resource_id=?").get(f.resource) as { expires_at_ms: number };
    assert.equal(bindingRow.expires_at_ms, f.now + 600000);
  } finally { f.d1.close(); }
});
test("verify denies before commit and after revoke", async () => {
  const f = fixture();
  try {
    assert.deepEqual(await verifyProjectWorkspaceResourceD1({ DB: f.d1 }, verifyInput(f)), { ok: false, error: "workspace_authorization_required" });
    await approveAndCommit(f);
    assert.equal(await revokeProjectWorkspaceResourceD1({ DB: f.d1 }, revokeInput(f)), true);
    assert.deepEqual(await verifyProjectWorkspaceResourceD1({ DB: f.d1 }, verifyInput(f)), { ok: false, error: "workspace_authorization_required" });
  } finally { f.d1.close(); }
});
test("revoke is idempotent and needs no live grant", async () => {
  const f = fixture();
  try {
    await approveAndCommit(f);
    f.db.prepare("UPDATE product_remote_grant_groups SET state='revoked' WHERE grant_group_id=?").run(f.group);
    assert.equal(await revokeProjectWorkspaceResourceD1({ DB: f.d1 }, revokeInput(f)), true);
    assert.equal(await revokeProjectWorkspaceResourceD1({ DB: f.d1 }, revokeInput(f)), false);
    const bindingRow = f.db.prepare("SELECT revoked_at_ms AS revoked_at_ms FROM ordax_workspace_resource_bindings WHERE resource_id=?").get(f.resource) as { revoked_at_ms: number | null };
    assert.notEqual(bindingRow.revoked_at_ms, null);
  } finally { f.d1.close(); }
});
test("approve fails without an eligible parent grant or owner eligibility", async () => {
  const revoked = fixture();
  try {
    revoked.db.prepare("UPDATE product_remote_grant_groups SET state='revoked' WHERE grant_group_id=?").run(revoked.group);
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: revoked.d1 }, approveInput(revoked)), false);
  } finally { revoked.d1.close(); }
  const ineligible = fixture();
  try {
    ineligible.db.prepare("DELETE FROM product_owner_auth_eligibility WHERE owner_user_id=?").run(ineligible.owner);
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: ineligible.d1 }, approveInput(ineligible)), false);
  } finally { ineligible.d1.close(); }
});
test("verify denies when consent is revoked, and invalid shapes are rejected", async () => {
  const f = fixture();
  try {
    await approveAndCommit(f);
    f.db.prepare("UPDATE product_client_consents SET consent_state='revoked', revoked_at_ms=? WHERE owner_user_id=? AND client_id=?").run(Date.now(), f.owner, f.client);
    assert.deepEqual(await verifyProjectWorkspaceResourceD1({ DB: f.d1 }, verifyInput(f)), { ok: false, error: "workspace_authorization_required" });
    assert.equal(await approveProjectWorkspaceResourceD1({ DB: f.d1 }, approveInput(f, { resourceId: "not-a-resource" })), false);
    assert.deepEqual(await verifyProjectWorkspaceResourceD1({ DB: f.d1 }, verifyInput(f, { labProjectId: "bad lab!" })), { ok: false, error: "workspace_authorization_required" });
  } finally { f.d1.close(); }
});
