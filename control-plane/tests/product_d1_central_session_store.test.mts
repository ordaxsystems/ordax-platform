import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  bindProductCentralConversationD1,
  revokeProductCentralConversationD1,
  verifyProductCentralConversationD1,
  type ProductD1CentralSessionRecord,
} from "../cloudflare/dev/product_d1_central_session_store.ts";
import {
  replaceRemoteGrantGroupD1,
  revokeRemoteGrantGroupD1,
} from "../cloudflare/dev/product_d1_action_store.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS = path.resolve(HERE, "../cloudflare/d1-dev/migrations");

class SqliteStatement {
  constructor(database, sql) {
    this.database = database;
    this.sql = sql;
    this.values = [];
  }
  bind(...values) {
    this.values = values;
    return this;
  }
  async first() {
    return this.database.prepare(this.sql).get(...this.values) ?? null;
  }
  async all() {
    return { results: this.database.prepare(this.sql).all(...this.values) };
  }
  async run() {
    const statement = this.database.prepare(this.sql);
    if (statement.columns().length > 0) return { results: statement.all(...this.values) };
    const result = statement.run(...this.values);
    return { meta: { changes: Number(result.changes) } };
  }
}

/** A local SQLite adapter for the exact D1 prepare/batch interface. */
class SqliteD1 {
  constructor() {
    this.database = new DatabaseSync(":memory:");
    this.database.exec("PRAGMA foreign_keys=ON");
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0001_product_state.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0002_product_action_capacity_attestation.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0003_product_owner_auth_eligibility.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0004_owner_grant_and_client_projection.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0005_product_target_discovery_projection.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0007_project_onboarding.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0008_project_device_binding.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0012_central_conversation_bindings.sql"), "utf8"));
  }
  prepare(sql) {
    return new SqliteStatement(this.database, sql);
  }
  async batch(statements) {
    this.database.exec("BEGIN");
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      this.database.exec("COMMIT");
      return results;
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }
  close() {
    this.database.close();
  }
}

function fixture(ownerUserId = randomUUID(), clientId = randomUUID()) {
  const database = new SqliteD1();
  const now = Date.now();
  const ownerId = ownerUserId;
  const deviceId = randomUUID();
  const grantGroupId = randomUUID();
  const grantId = randomUUID();
  const tokenSha256 = "ab".repeat(32);
  database.database.prepare(
    "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
    "VALUES(?,?,?,'active',?,?)",
  ).run(ownerId, "https://ordax.example", "owner-subject", now, now);
  database.database.prepare(
    "INSERT INTO product_owner_auth_eligibility(owner_user_id,deleted_at_ms,is_anonymous," +
    "confirmed_at_ms,banned_until_ms,account_exists,verified_at_ms) VALUES(?,NULL,0,?,NULL,1,?)",
  ).run(ownerId, now, now);
  database.database.prepare(
    "INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state," +
    "token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development','active',?,?,?)",
  ).run(deviceId, ownerId, "Test Desktop", tokenSha256, now, now);
  database.database.prepare(
    "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id,device_id," +
    "client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms," +
    "updated_at_ms) VALUES(?,?,NULL,NULL,?,'product-mcp',?,'device','default','active',?,NULL,?,?)",
  ).run(grantGroupId, ownerId, deviceId, clientId, ownerId, now, now);
  database.database.prepare(
    "INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) " +
    "VALUES(?,?,?,'write')",
  ).run(grantId, grantGroupId, "computer.terminal");
  database.database.prepare(
    "INSERT INTO product_client_consents(owner_user_id,client_kind,client_id,consent_state,granted_at_ms) " +
    "VALUES(?,'product-mcp',?,'active',?)",
  ).run(ownerId, clientId, now);
  database.database.prepare(
    "INSERT INTO product_oauth_clients(client_id,deleted_at_ms,created_at_ms,updated_at_ms,client_type) " +
    "VALUES(?,NULL,?,?,'public')",
  ).run(clientId, now, now);
  return { database, ownerId, deviceId, grantGroupId, grantId, clientId, tokenSha256 };
}

function centralRecord(f, options = {}): ProductD1CentralSessionRecord {
  return {
    ownerUserId: f.ownerId,
    clientId: f.clientId,
    deviceId: f.deviceId,
    spaceId: options.spaceId ?? null,
    projectId: options.projectId ?? null,
    requestId: options.requestId ?? randomUUID(),
    conversationId: options.conversationId ?? "chat-conversation-00000001",
    sessionId: options.sessionId ?? "provider-session-marker-00000001",
  };
}

async function grantCentralRead(f, options = {}) {
  return replaceRemoteGrantGroupD1(f.database, {
    ownerUserId: f.ownerId,
    spaceId: options.spaceId ?? null,
    projectId: options.projectId ?? null,
    deviceId: f.deviceId,
    clientKind: "product-mcp",
    clientId: f.clientId,
    profileKey: options.profileKey ?? "central.read",
    capabilities: [{ capability: options.capability ?? "computer.active_window", accessMode: "read" }],
    validUntilMs: null,
  });
}

test("central conversation binding is exact, idempotent and verifies only the live read grant", async () => {
  const f = fixture();
  try {
    const grant = await grantCentralRead(f);
    assert.equal(grant.ok, true);
    const record = centralRecord(f);
    const expiresAtMs = Date.now() + 600000;
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, expiresAtMs), { ok: true, bound: true });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, expiresAtMs), { ok: true, bound: true });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, record), { ok: true, verified: true });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, { ...record, sessionId: "provider-session-marker-00000002" }), { ok: true, verified: false });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, { ...record, conversationId: "chat-conversation-00000002" }), { ok: true, verified: false });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, { ...record, deviceId: randomUUID() }), { ok: true, verified: false });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, expiresAtMs + 60000), { ok: true, bound: false });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, { ...record, conversationId: "chat-conversation-00000002" }, expiresAtMs), { ok: true, bound: false });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, { ...record, requestId: randomUUID() }, expiresAtMs), { ok: true, bound: false });
    const revoked = await revokeRemoteGrantGroupD1(f.database, f.ownerId, grant.grant_group_id);
    assert.equal(revoked.ok, true);
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, record), { ok: true, verified: false });
  } finally {
    f.database.close();
  }
});

test("central conversation binding refuses expiry outside the 30-minute window, missing read grants and ineligible Owners", async () => {
  const f = fixture();
  try {
    const record = centralRecord(f);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 600000), { ok: true, bound: false });
    const writeGrant = await replaceRemoteGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId: null, projectId: null, deviceId: f.deviceId,
      clientKind: "product-mcp", clientId: f.clientId, profileKey: "central.write",
      capabilities: [{ capability: "computer.active_window", accessMode: "write" }],
      validUntilMs: null,
    });
    assert.equal(writeGrant.ok, true);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 600000), { ok: true, bound: false });
    const grant = await grantCentralRead(f);
    assert.equal(grant.ok, true);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() - 1000), { ok: true, bound: false });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 30 * 60 * 1000 + 1000), { ok: true, bound: false });
    f.database.database.prepare("UPDATE product_owner_auth_eligibility SET confirmed_at_ms=NULL WHERE owner_user_id=?").run(f.ownerId);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 600000), { ok: true, bound: false });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, record), { ok: true, verified: false });
  } finally {
    f.database.close();
  }
});

test("central conversation revocation is never blocked by the eligibility gate", async () => {
  const f = fixture();
  try {
    const grant = await grantCentralRead(f);
    assert.equal(grant.ok, true);
    const record = centralRecord(f);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 600000), { ok: true, bound: true });
    f.database.database.prepare("UPDATE product_owner_auth_eligibility SET confirmed_at_ms=NULL WHERE owner_user_id=?").run(f.ownerId);
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, record), { ok: true, verified: false });
    assert.deepEqual(await revokeProductCentralConversationD1(f.database, f.ownerId, f.clientId, record.requestId), { ok: true, revoked: true });
    assert.deepEqual(await revokeProductCentralConversationD1(f.database, f.ownerId, f.clientId, record.requestId), { ok: true, revoked: false });
    const row = f.database.database.prepare("SELECT state,revoked_at_ms FROM product_central_conversation_bindings WHERE request_id=?").get(record.requestId);
    assert.equal(row.state, "revoked");
    assert.notEqual(row.revoked_at_ms, null);
    assert.deepEqual(await revokeProductCentralConversationD1(f.database, f.ownerId, "short", record.requestId), { ok: false, error: "central_revocation_invalid" });
  } finally {
    f.database.close();
  }
});

test("central conversation binding rejects malformed records and expiry", async () => {
  const f = fixture();
  try {
    const record = centralRecord(f);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, { ...record, clientId: "short" }, Date.now() + 600000), { ok: false, error: "central_session_invalid" });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, { ...record, conversationId: "chat!" }, Date.now() + 600000), { ok: false, error: "central_session_invalid" });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, { ...record, sessionId: "bad marker" }, Date.now() + 600000), { ok: false, error: "central_session_invalid" });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, { ...record, spaceId: randomUUID(), projectId: null }, Date.now() + 600000), { ok: false, error: "central_session_invalid" });
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Number.NaN), { ok: false, error: "central_expiry_invalid" });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, { ...record, requestId: "not-a-uuid" }), { ok: false, error: "central_session_invalid" });
  } finally {
    f.database.close();
  }
});

test("central conversation binding requires the exact Project read grant for Project scope", async () => {
  const f = fixture();
  try {
    const now = Date.now();
    const spaceId = randomUUID();
    const projectId = randomUUID();
    f.database.database.prepare(
      "INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'active',?,?)",
    ).run(spaceId, f.ownerId, "Work", now, now);
    f.database.database.prepare(
      "INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,?,'active',?,?)",
    ).run(projectId, spaceId, f.ownerId, "Project", now, now);
    f.database.database.prepare(
      "INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms,granted_by_user_id,updated_at_ms) " +
      "VALUES(?,?,'active','execute',?,?,?)",
    ).run(spaceId, f.deviceId, now, f.ownerId, now);
    f.database.database.prepare(
      "INSERT INTO product_project_device_bindings(binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,NULL,'active',?,?,?)",
    ).run(randomUUID(), projectId, f.deviceId, JSON.stringify(["workspace.text_read"]), now, now);
    const record = centralRecord(f, { spaceId, projectId });
    const deviceGrant = await grantCentralRead(f);
    assert.equal(deviceGrant.ok, true);
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 600000), { ok: true, bound: false });
    const projectGrant = await replaceRemoteGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId, deviceId: f.deviceId,
      clientKind: "product-mcp", clientId: f.clientId, profileKey: "central.project-read",
      capabilities: [{ capability: "workspace.text_read", accessMode: "read" }],
      validUntilMs: null,
    });
    assert.equal(projectGrant.ok, true);
    assert.equal(projectGrant.scope_kind, "project");
    assert.deepEqual(await bindProductCentralConversationD1(f.database, record, Date.now() + 600000), { ok: true, bound: true });
    assert.deepEqual(await verifyProductCentralConversationD1(f.database, record), { ok: true, verified: true });
  } finally {
    f.database.close();
  }
});

test("central attestation writes stay unmounted from the shared public D1 Worker", () => {
  const worker = fs.readFileSync(
    path.resolve(HERE, "../cloudflare/dev/forge-mcp-d1-dev.mjs"), "utf8",
  );
  assert.doesNotMatch(worker, /product_d1_central_session_store|central-session-binding/);
});
