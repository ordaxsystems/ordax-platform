// Product MCP usage meter (#43-45) on DEV D1: record, self-read and prune,
// plus the DEV worker self-read route. The meter is observational only:
// it grants no signing right, quota or charge.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import worker from "../cloudflare/dev/forge-mcp-d1-dev.mjs";
import {
  PRODUCT_MCP_USAGE_SCHEMA,
  productMcpUsageMeterEnabledD1,
  pruneProductMcpUsageD1,
  readProductMcpUsageD1,
  recordProductMcpUsageD1,
} from "../cloudflare/dev/product_d1_mcp_usage_store.ts";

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
    this.database.exec("PRAGMA foreign_keys=ON;");
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0001_product_state.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0002_product_action_capacity_attestation.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0003_product_owner_auth_eligibility.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0005_product_target_discovery_projection.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0013_product_mcp_usage_meter.sql"), "utf8"));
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

const OWNER = "11111111-1111-4111-8111-111111111111";
const CLIENT = "22222222-2222-4222-8222-222222222222";
const OTHER_CLIENT = "33333333-3333-4333-8333-333333333333";
const UNKNOWN_OWNER = "44444444-4444-4444-8444-444444444444";
const BANNED_OWNER = "55555555-5555-4555-8555-555555555555";
const DELETED_OWNER = "66666666-6666-4666-8666-666666666666";
const FINGERPRINT_A = "a".repeat(64);
const FINGERPRINT_B = "b".repeat(64);
const FINGERPRINT_C = "c".repeat(64);
const FINGERPRINT_D = "d".repeat(64);

function fixture() {
  const database = new SqliteD1();
  return { database };
}

function monthFirstDay(offset = 0) {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + offset, 1)).toISOString().slice(0, 10);
}

function addOwner(f, ownerUserId, options = {}) {
  const nowMs = Date.now();
  f.database.database.prepare(
    "INSERT INTO product_owners(owner_user_id, issuer, subject_id, state, created_at_ms, updated_at_ms) VALUES(?, 'https://auth.example', ?, 'active', ?, ?)",
  ).run(ownerUserId, ownerUserId, nowMs, nowMs);
  f.database.database.prepare(
    "INSERT INTO product_owner_auth_eligibility(owner_user_id, deleted_at_ms, is_anonymous, confirmed_at_ms, banned_until_ms, account_exists, verified_at_ms) VALUES(?, ?, 0, ?, ?, 1, ?)",
  ).run(ownerUserId, options.deleted ? nowMs : null, nowMs, options.banned ? nowMs + 3600000 : null, nowMs);
}

function addClient(f, clientId, options = {}) {
  const nowMs = Date.now();
  f.database.database.prepare(
    "INSERT INTO product_oauth_clients(client_id, deleted_at_ms, created_at_ms, updated_at_ms, client_type) VALUES(?, ?, ?, ?, ?)",
  ).run(clientId, options.deleted ? nowMs : null, nowMs, nowMs, options.clientType ?? "public");
  f.database.database.prepare(
    "INSERT INTO product_client_consents(owner_user_id, client_kind, client_id, consent_state, granted_at_ms, revoked_at_ms) VALUES(?, 'product-mcp', ?, ?, ?, ?)",
  ).run(OWNER, clientId, options.revoked ? "revoked" : "active", nowMs, options.revoked ? nowMs : null);
}

function insertMonthly(f, ownerUserId, month, toolName, toolCalls) {
  f.database.database.prepare(
    "INSERT INTO product_mcp_usage_monthly(owner_user_id, usage_month, tool_name, tool_calls, updated_at_ms) VALUES(?, ?, ?, ?, ?)",
  ).run(ownerUserId, month, toolName, toolCalls, Date.now());
}

function insertDedup(f, ownerUserId, clientId, month, toolName, fingerprint, recordedAtMs) {
  f.database.database.prepare(
    "INSERT INTO product_mcp_usage_dedup(owner_user_id, client_id, usage_month, tool_name, request_fingerprint, recorded_at_ms) VALUES(?, ?, ?, ?, ?, ?)",
  ).run(ownerUserId, clientId, month, toolName, fingerprint, recordedAtMs);
}

async function record(f, overrides = {}) {
  return await recordProductMcpUsageD1(f.database, {
    ownerUserId: OWNER,
    clientId: CLIENT,
    toolName: "ordax_targets",
    requestFingerprint: FINGERPRINT_A,
    ...overrides,
  });
}

test("records the first call for a tool and returns the current month", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    const result = await record(f);
    assert.deepEqual(result, {
      ok: true,
      recorded: true,
      usage_month: monthFirstDay(),
      tool_calls: 1,
    });
    if (result.ok) assert.equal(result.usage_month.slice(-2), "01");
    const row = await f.database
      .prepare("SELECT tool_calls FROM product_mcp_usage_monthly WHERE owner_user_id = ? AND usage_month = ? AND tool_name = ?")
      .bind(OWNER, monthFirstDay(), "ordax_targets")
      .first();
    assert.equal(row?.tool_calls, 1);
  } finally {
    f.database.close();
  }
});

test("replays the same fingerprint without counting twice", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    assert.deepEqual(await record(f), {
      ok: true,
      recorded: true,
      usage_month: monthFirstDay(),
      tool_calls: 1,
    });
    assert.deepEqual(await record(f), {
      ok: true,
      recorded: false,
      usage_month: monthFirstDay(),
      tool_calls: 1,
    });
    const dedup = await f.database
      .prepare("SELECT COUNT(*) AS total FROM product_mcp_usage_dedup WHERE owner_user_id = ?")
      .bind(OWNER)
      .first();
    assert.equal(dedup?.total, 1);
  } finally {
    f.database.close();
  }
});

test("records the same fingerprint for another public client", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    addClient(f, OTHER_CLIENT);
    assert.deepEqual(await record(f), {
      ok: true,
      recorded: true,
      usage_month: monthFirstDay(),
      tool_calls: 1,
    });
    assert.deepEqual(await record(f, { clientId: OTHER_CLIENT }), {
      ok: true,
      recorded: true,
      usage_month: monthFirstDay(),
      tool_calls: 2,
    });
  } finally {
    f.database.close();
  }
});

test("counts each tool separately and orders the self-read by tool name", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    assert.deepEqual(await record(f), {
      ok: true,
      recorded: true,
      usage_month: monthFirstDay(),
      tool_calls: 1,
    });
    assert.deepEqual(await record(f, { toolName: "ordax_projects", requestFingerprint: FINGERPRINT_B }), {
      ok: true,
      recorded: true,
      usage_month: monthFirstDay(),
      tool_calls: 1,
    });
    assert.deepEqual(await readProductMcpUsageD1(f.database, OWNER), {
      ok: true,
      schema: PRODUCT_MCP_USAGE_SCHEMA,
      observed_only: true,
      billable: false,
      current_month: monthFirstDay(),
      previous_month: monthFirstDay(-1),
      entries: [
        { month: monthFirstDay(), tool_name: "ordax_projects", tool_calls: 1 },
        { month: monthFirstDay(), tool_name: "ordax_targets", tool_calls: 1 },
      ],
    });
  } finally {
    f.database.close();
  }
});

test("requires an active public consent for the exact client", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    assert.deepEqual(await record(f), {
      ok: false,
      error: "product_mcp_oauth_consent_required",
    });
  } finally {
    f.database.close();
  }
});

test("rejects a revoked consent", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT, { revoked: true });
    assert.deepEqual(await record(f), {
      ok: false,
      error: "product_mcp_oauth_consent_required",
    });
  } finally {
    f.database.close();
  }
});

test("rejects a deleted client", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT, { deleted: true });
    assert.deepEqual(await record(f), {
      ok: false,
      error: "product_mcp_oauth_consent_required",
    });
  } finally {
    f.database.close();
  }
});

test("rejects a confidential client even with an active consent", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT, { clientType: "confidential" });
    assert.deepEqual(await record(f), {
      ok: false,
      error: "product_mcp_oauth_consent_required",
    });
  } finally {
    f.database.close();
  }
});

test("rejects invalid input before touching the ledger", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    const invalid = { ok: false, error: "product_mcp_usage_input_invalid" };
    assert.deepEqual(await record(f, { toolName: "Ordax_Targets" }), invalid);
    assert.deepEqual(await record(f, { toolName: "a" }), invalid);
    assert.deepEqual(await record(f, { toolName: "a".repeat(97) }), invalid);
    assert.deepEqual(await record(f, { requestFingerprint: "A".repeat(64) }), invalid);
    assert.deepEqual(await record(f, { requestFingerprint: "a".repeat(63) }), invalid);
    assert.deepEqual(await record(f, { ownerUserId: "not-a-uuid" }), invalid);
    assert.deepEqual(await record(f, { clientId: "not-a-uuid" }), invalid);
    const rows = await f.database
      .prepare("SELECT COUNT(*) AS total FROM product_mcp_usage_monthly WHERE owner_user_id = ?")
      .bind(OWNER)
      .first();
    assert.equal(rows?.total, 0);
  } finally {
    f.database.close();
  }
});

test("rejects recording for an unknown, banned or deleted owner", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    const ineligible = { ok: false, error: "product_owner_auth_ineligible" };
    assert.deepEqual(await record(f, { ownerUserId: UNKNOWN_OWNER }), ineligible);
    addOwner(f, BANNED_OWNER, { banned: true });
    assert.deepEqual(await record(f, { ownerUserId: BANNED_OWNER }), ineligible);
    addOwner(f, DELETED_OWNER, { deleted: true });
    assert.deepEqual(await record(f, { ownerUserId: DELETED_OWNER }), ineligible);
  } finally {
    f.database.close();
  }
});

test("reads the current and previous month in month order", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    await record(f);
    await record(f, { requestFingerprint: FINGERPRINT_B });
    insertMonthly(f, OWNER, monthFirstDay(-1), "ordax_targets", 7);
    assert.deepEqual(await readProductMcpUsageD1(f.database, OWNER), {
      ok: true,
      schema: PRODUCT_MCP_USAGE_SCHEMA,
      observed_only: true,
      billable: false,
      current_month: monthFirstDay(),
      previous_month: monthFirstDay(-1),
      entries: [
        { month: monthFirstDay(), tool_name: "ordax_targets", tool_calls: 2 },
        { month: monthFirstDay(-1), tool_name: "ordax_targets", tool_calls: 7 },
      ],
    });
  } finally {
    f.database.close();
  }
});

test("reads an empty usage ledger as an empty entry list", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    assert.deepEqual(await readProductMcpUsageD1(f.database, OWNER), {
      ok: true,
      schema: PRODUCT_MCP_USAGE_SCHEMA,
      observed_only: true,
      billable: false,
      current_month: monthFirstDay(),
      previous_month: monthFirstDay(-1),
      entries: [],
    });
  } finally {
    f.database.close();
  }
});

test("rejects the self-read for an invalid or ineligible owner", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    assert.deepEqual(await readProductMcpUsageD1(f.database, "not-a-uuid"), {
      ok: false,
      error: "product_mcp_usage_owner_invalid",
    });
    assert.deepEqual(await readProductMcpUsageD1(f.database, UNKNOWN_OWNER), {
      ok: false,
      error: "product_owner_auth_ineligible",
    });
  } finally {
    f.database.close();
  }
});

test("prunes fingerprints older than 24h and monthly rows older than last month", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addClient(f, CLIENT);
    await record(f);
    const nowMs = Date.now();
    insertMonthly(f, OWNER, monthFirstDay(-1), "ordax_targets", 3);
    insertMonthly(f, OWNER, monthFirstDay(-2), "ordax_targets", 5);
    insertDedup(f, OWNER, CLIENT, monthFirstDay(), "ordax_targets", FINGERPRINT_C, nowMs - 25 * 3600000);
    insertDedup(f, OWNER, CLIENT, monthFirstDay(), "ordax_targets", FINGERPRINT_D, nowMs - 3600000);
    assert.deepEqual(await pruneProductMcpUsageD1(f.database), {
      ok: true,
      fingerprints_deleted: 1,
      monthly_rows_deleted: 1,
    });
    const monthly = await f.database
      .prepare("SELECT COUNT(*) AS total FROM product_mcp_usage_monthly WHERE owner_user_id = ?")
      .bind(OWNER)
      .first();
    assert.equal(monthly?.total, 2);
    const dedup = await f.database
      .prepare("SELECT COUNT(*) AS total FROM product_mcp_usage_dedup WHERE owner_user_id = ?")
      .bind(OWNER)
      .first();
    assert.equal(dedup?.total, 2);
  } finally {
    f.database.close();
  }
});

test("enables the meter only in shadow mode with a long fingerprint key", () => {
  assert.equal(productMcpUsageMeterEnabledD1({}), false);
  assert.equal(productMcpUsageMeterEnabledD1({ MCP_USAGE_METER_MODE: "shadow" }), false);
  assert.equal(
    productMcpUsageMeterEnabledD1({ MCP_USAGE_METER_MODE: "shadow", MCP_USAGE_FINGERPRINT_KEY: "x".repeat(31) }),
    false,
  );
  assert.equal(
    productMcpUsageMeterEnabledD1({ MCP_USAGE_METER_MODE: "off", MCP_USAGE_FINGERPRINT_KEY: "x".repeat(32) }),
    false,
  );
  assert.equal(
    productMcpUsageMeterEnabledD1({ MCP_USAGE_METER_MODE: "shadow", MCP_USAGE_FINGERPRINT_KEY: "x".repeat(32) }),
    true,
  );
});

test("worker self-read without a bearer token returns 401", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(new Request("https://dev.example/v3/product/usage"), {
      DB: f.database,
      PRODUCT_AUTH_ISSUER: "https://auth.example",
      PRODUCT_AUTH_AUDIENCE: "ordax-product",
      PRODUCT_AUTH_JWKS_URL: "https://auth.example/.well-known/jwks.json",
    });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { ok: false, error: "product_auth_required" });
  } finally {
    f.database.close();
  }
});

test("worker self-read rejects POST with 405", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(new Request("https://dev.example/v3/product/usage", { method: "POST" }), {
      DB: f.database,
    });
    assert.equal(response.status, 405);
    assert.deepEqual(await response.json(), { ok: false, error: "method_not_allowed" });
  } finally {
    f.database.close();
  }
});

test("worker returns 404 for a path below the usage route", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(new Request("https://dev.example/v3/product/usage/extra"), {
      DB: f.database,
    });
    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { error: "not_found" });
  } finally {
    f.database.close();
  }
});

test("worker self-read without product auth configured returns 503", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(new Request("https://dev.example/v3/product/usage"), { DB: f.database });
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { ok: false, error: "product_auth_unconfigured" });
  } finally {
    f.database.close();
  }
});
