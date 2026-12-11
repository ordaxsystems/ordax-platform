import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

import {
  claimProductActionD1,
  startProductActionD1,
  renewProductActionLeaseD1,
  progressProductActionD1,
  reportProductActionD1,
  replaceOwnerMcpGrantGroupD1,
  revokeOwnerMcpGrantGroupD1,
  replaceRemoteGrantGroupD1,
  revokeRemoteGrantGroupD1,
  listOwnerMcpDevicesD1,
  listOwnerMcpRemoteAuthorityD1,
  enqueueProductActionD1,
  revokeOwnerProductDeviceD1,
  getProductActionD1,
  listRecentProductMcpActionsD1,
  ensureProductMcpTargetDiscoveryD1,
  listCanonicalProductTargetsD1,
} from "../cloudflare/dev/product_d1_action_store.ts";
import { handleProductD1DeviceTransport } from "../cloudflare/dev/product_d1_device_transport.ts";
import { handleProductOwnerGrantAdminD1 } from "../cloudflare/dev/owner_grant_admin_d1_routes.ts";
import { handleProductD1McpActionRoutes } from "../cloudflare/dev/product_d1_mcp_action_routes.ts";
import { handleProductOwnerActionD1Routes } from "../cloudflare/dev/product_action_d1_routes.ts";
import { env as authEnv, owner as authOwner, token, withIssuer } from "./product_mcp_test_fixtures.mts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS = path.resolve(HERE, "../cloudflare/d1-dev/migrations");

class SqliteStatement {
  constructor(database, sql) { this.database = database; this.sql = sql; this.values = []; }
  bind(...values) { this.values = values; return this; }
  async first() { return this.database.prepare(this.sql).get(...this.values) ?? null; }
  async all() { return { results: this.database.prepare(this.sql).all(...this.values) }; }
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
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0009_forge_read_authorization.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0010_github_authority.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0011_project_workspace_resource_authority.sql"), "utf8"));
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0015_product_space_grant_scope.sql"), "utf8"));
  }
  prepare(sql) { return new SqliteStatement(this.database, sql); }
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
  close() { this.database.close(); }
}

const sha256 = value => createHash("sha256").update(value, "utf8").digest("hex");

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
    "INSERT INTO product_device_presence(device_id,online,last_seen_at_ms,runtime_kind,agent_version," +
    "capability_digest,capabilities_json,max_concurrent_jobs,updated_at_ms,remote_capacity_reported_at_ms," +
    "capability_manifest_digest) VALUES(?,1,?,'desktop-agent','1.0',?, '[]',1,?,?,?)",
  ).run(deviceId, now, "cd".repeat(32), now, now, "cd".repeat(32));
  database.database.prepare(
    "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id,device_id," +
    "client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id,valid_until_ms,created_at_ms,updated_at_ms) " +
    "VALUES(?,?,NULL,NULL,?,'product-mcp',?,'device','default','active',?,NULL,?,?)",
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

function enqueue(f, options = {}) {
  const requestId = options.requestId ?? randomUUID();
  const effectId = options.effectId ?? randomUUID();
  const now = Date.now();
  f.database.database.prepare(
    "INSERT INTO product_action_requests(request_id,owner_user_id,device_id,grant_id,client_kind,client_id," +
    "capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,expires_at_ms,created_at_ms) " +
    "VALUES(?,?,?,?,?,?,'computer.terminal','write',?,?,?,?,?,?,?)",
  ).run(requestId, f.ownerId, f.deviceId, f.grantId, "product-mcp", f.clientId,
    JSON.stringify({ command: "echo hello" }), sha256(JSON.stringify({ command: "echo hello" })),
    "idem-" + requestId.slice(0, 24), effectId, options.status ?? "queued",
    options.expiresAtMs ?? now + 3600000, options.createdAtMs ?? now);
  return { requestId, effectId };
}

async function claim(f) {
  return claimProductActionD1(f.database, {
    deviceId: f.deviceId, tokenSha256: f.tokenSha256, agentInstanceId: randomUUID(),
    bootId: "boot-identifier-0001", leaseSeconds: 120,
  });
}

function contextFrom(job) {
  return {
    requestId: job.request_id, effectId: job.effect_id, attemptId: job.attempt_id,
    leaseId: job.lease_id, executionEpoch: job.execution_epoch,
    agentInstanceId: job.agent_instance_id, bootId: job.boot_id,
  };
}



test("DEV Owner action routes use the primary Owner JWT and the shared D1 action store", async () => {
  const f = fixture(authOwner, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
  try {
    f.database.database.prepare(
      "UPDATE product_remote_grant_capabilities SET capability='computer.terminal_exec' WHERE grant_id=?",
    ).run(f.grantId);
    const jwt = await token({ client_id: null });
    const env = { ...authEnv, DB: f.database };
    await withIssuer(async () => {
      const denied = await handleProductOwnerActionD1Routes(
        new Request("https://d1-dev.example/v3/owner/actions", { method: "POST" }), env);
      assert.equal(denied?.status, 401);
      const create = await handleProductOwnerActionD1Routes(new Request("https://d1-dev.example/v3/owner/actions", {
        method: "POST",
        headers: { authorization: "Bearer " + jwt, "content-type": "application/json" },
        body: JSON.stringify({
          space_id: null, project_id: null, device_id: f.deviceId,
          client_kind: "product-mcp", client_id: f.clientId,
          capability: "computer.terminal_exec", access_mode: "write",
          payload: { shell: true, command: "echo owner" },
          idempotency_key: "owner-route-" + randomUUID(),
          expires_at_ms: Date.now() + 60000,
        }),
      }), env);
      assert.equal(create?.status, 200);
      const created = await create.json();
      assert.equal(created.ok, true);
      assert.equal(created.status, "queued");

      const status = await handleProductOwnerActionD1Routes(new Request(
        "https://d1-dev.example/v3/owner/actions/" + created.request_id
          + "?client_kind=product-mcp&client_id=" + f.clientId,
        { headers: { authorization: "Bearer " + jwt } },
      ), env);
      assert.equal(status?.status, 200);
      const receipt = await status.json();
      assert.equal(receipt.ok, true);
      assert.equal(receipt.request_id, created.request_id);

      const history = await handleProductOwnerActionD1Routes(new Request(
        "https://d1-dev.example/v3/owner/actions/recent?client_id=" + f.clientId
          + "&device_id=" + f.deviceId + "&pending_only=true&limit=20",
        { headers: { authorization: "Bearer " + jwt } },
      ), env);
      assert.equal(history?.status, 200);
      const recent = await history.json();
      assert.equal(recent.ok, true);
      assert.equal(recent.actions.length, 1);
      assert.equal(recent.actions[0].request_id, created.request_id);
    });
  } finally { f.database.close(); }
});

test("DEV Product MCP action routes reuse canonical policy and keep Owner/client scope in D1", async () => {
  const f = fixture(authOwner, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
  try {
    const capabilityJson = JSON.stringify(["computer.terminal_exec"]);
    const digest = sha256(capabilityJson);
    f.database.database.prepare(
      "UPDATE product_remote_grant_groups SET profile_key='device-native-terminal' WHERE grant_group_id=?",
    ).run(f.grantGroupId);
    f.database.database.prepare(
      "UPDATE product_remote_grant_capabilities SET capability='computer.terminal_exec' WHERE grant_id=?",
    ).run(f.grantId);
    f.database.database.prepare(
      "UPDATE product_device_presence SET capabilities_json=?,capability_digest=?,capability_manifest_digest=? WHERE device_id=?",
    ).run(capabilityJson, digest, digest, f.deviceId);
    const jwt = await token();
    const env = { ...authEnv, DB: f.database };
    await withIssuer(async () => {
      const denied = await handleProductD1McpActionRoutes(new Request("https://d1-dev.example/v3/mcp/actions", { method: "POST" }), env);
      assert.equal(denied?.status, 401);
      const create = await handleProductD1McpActionRoutes(new Request("https://d1-dev.example/v3/mcp/actions", {
        method: "POST",
        headers: { authorization: "Bearer " + jwt, "content-type": "application/json" },
        body: JSON.stringify({
          device_id: f.deviceId, action: "computer.terminal_exec",
          arguments: { shell: true, command: "echo d1" }, project: null, space_id: null,
        }),
      }), env);
      assert.equal(create?.status, 202);
      const created = await create.json();
      assert.equal(created.ok, true);
      assert.equal(created.device_id, f.deviceId);
      assert.equal(created.status, "queued");

      const status = await handleProductD1McpActionRoutes(new Request(
        "https://d1-dev.example/v3/mcp/actions/" + created.request_id,
        { headers: { authorization: "Bearer " + jwt } },
      ), env);
      assert.equal(status?.status, 200);
      const receipt = await status.json();
      assert.equal(receipt.ok, true);
      assert.equal(receipt.action.request_id, created.request_id);
      assert.equal(receipt.action.status, "queued");

      const history = await handleProductD1McpActionRoutes(new Request(
        "https://d1-dev.example/v3/mcp/actions/recent?device_id=" + f.deviceId + "&pending_only=true&limit=20",
        { headers: { authorization: "Bearer " + jwt } },
      ), env);
      assert.equal(history?.status, 200);
      const recent = await history.json();
      assert.equal(recent.ok, true);
      assert.equal(recent.actions.length, 1);
      assert.equal(recent.actions[0].request_id, created.request_id);
    });
  } finally { f.database.close(); }
});

test("Device HTTP transport is token-authenticated and preserves the full action fence", async () => {
  const f = fixture();
  try {
    const rawToken = "d1-runtime-token-credential-0123456789abcdef";
    const tokenSha256 = sha256(rawToken);
    f.database.database.prepare(
      "UPDATE product_devices SET token_sha256=? WHERE device_id=?",
    ).run(tokenSha256, f.deviceId);
    f.tokenSha256 = tokenSha256;
    const { requestId } = enqueue(f);

    const call = async (route, body, token = rawToken) => handleProductD1DeviceTransport(
      new Request("https://d1-dev.example" + route, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-ordax-device-id": f.deviceId,
          "x-ordax-device-token": token,
        },
        body: JSON.stringify(body),
      }),
      f.database,
    );
    const runtime = {
      agent_instance_id: randomUUID(),
      boot_id: "desktop-boot-00000001",
    };

    const denied = await call("/v3/device/transport/claim", runtime, "wrong-device-token-credential-0123456789");
    assert.equal(denied.status, 401);
    const beforeClaim = f.database.database.prepare(
      "SELECT status FROM product_action_requests WHERE request_id=?",
    ).get(requestId);
    assert.equal(beforeClaim.status, "queued");

    const claimedResponse = await call("/v3/device/transport/claim", runtime);
    assert.equal(claimedResponse.status, 200);
    const claimed = await claimedResponse.json();
    assert.equal(claimed.ok, true);
    assert.equal(claimed.job.job_id, requestId);
    assert.equal(claimed.job.payload_sha256, sha256('{"command":"echo hello"}'));
    assert.deepEqual(
      JSON.parse(Buffer.from(claimed.job.payload_canonical_b64, "base64").toString("utf8")),
      { command: "echo hello" },
    );

    const context = {
      job_id: claimed.job.job_id,
      effect_id: claimed.job.effect_id,
      attempt_id: claimed.job.attempt_id,
      lease_id: claimed.job.lease_id,
      execution_epoch: claimed.job.execution_epoch,
      agent_instance_id: claimed.job.agent_instance_id,
      boot_id: claimed.job.boot_id,
    };
    const provenance = { runtime_kind: "desktop-agent", agent_version: "1.31.0" };

    const started = await call("/v3/device/transport/start", { ...context, ...provenance });
    assert.equal(started.status, 200);
    assert.deepEqual(await started.json(), { ok: true });

    const renewed = await call("/v3/device/transport/lease", {
      ...context, lease_seconds: 90,
    });
    assert.equal(renewed.status, 200);
    const renewalReceipt = await renewed.json();
    assert.equal(renewalReceipt.ok, true);
    assert.equal(typeof renewalReceipt.lease_expires_at, "string");

    const progressed = await call("/v3/device/transport/progress", {
      ...context, stage: "command-running", message: "Running command", progress_percent: 75,
    });
    assert.equal(progressed.status, 200);
    assert.deepEqual(await progressed.json(), { ok: true });

    const resultJsonCanonical = '{"ok":true,"output":"transport-test"}';
    const reportInput = {
      ...context,
      ...provenance,
      report_id: randomUUID(),
      status: "succeeded",
      result_canonical_b64: Buffer.from(resultJsonCanonical, "utf8").toString("base64"),
      result_sha256: sha256(resultJsonCanonical),
      error_code: null,
    };
    const reported = await call("/v3/device/transport/report", reportInput);
    assert.equal(reported.status, 200);
    assert.deepEqual(await reported.json(), {
      ok: true, replayed: false, status: "succeeded",
    });
    const replayed = await call("/v3/device/transport/report", reportInput);
    assert.equal(replayed.status, 200);
    assert.deepEqual(await replayed.json(), {
      ok: true, replayed: true, status: "succeeded",
    });

    const finalRow = f.database.database.prepare(
      "SELECT status,report_id,result_json,result_sha256,execution_runtime_kind,execution_agent_version " +
      "FROM product_action_requests WHERE request_id=?",
    ).get(requestId);
    assert.deepEqual({ ...finalRow }, {
      status: "succeeded",
      report_id: reportInput.report_id,
      result_json: resultJsonCanonical,
      result_sha256: reportInput.result_sha256,
      execution_runtime_kind: "desktop-agent",
      execution_agent_version: "1.31.0",
    });
  } finally { f.database.close(); }
});

test("claim revalidates Owner, device token, client consent and live grant", async () => {
  const f = fixture();
  try {
    const { requestId } = enqueue(f);
    f.database.database.prepare(
      "UPDATE product_client_consents SET consent_state='revoked',revoked_at_ms=? " +
      "WHERE owner_user_id=? AND client_kind='product-mcp' AND client_id=?",
    ).run(Date.now(), f.ownerId, f.clientId);
    assert.deepEqual(await claim(f), { ok: true, job: null });
    const row = f.database.database.prepare(
      "SELECT status,error_code FROM product_action_requests WHERE request_id=?",
    ).get(requestId);
    assert.deepEqual({ ...row }, { status: "cancelled", error_code: "action_authority_revoked" });
    const audit = f.database.database.prepare(
      "SELECT reason,decision FROM product_action_audit WHERE request_id=? AND phase='result'",
    ).get(requestId);
    assert.deepEqual({ ...audit }, { reason: "action_authority_revoked", decision: "deny" });
  } finally { f.database.close(); }
});

test("missing, anonymous, unconfirmed or banned Owner identity always denies claim", async () => {
  const cases = [
    (f) => f.database.database.prepare(
      "DELETE FROM product_owner_auth_eligibility WHERE owner_user_id=?",
    ).run(f.ownerId),
    (f) => f.database.database.prepare(
      "UPDATE product_owner_auth_eligibility SET is_anonymous=1 WHERE owner_user_id=?",
    ).run(f.ownerId),
    (f) => f.database.database.prepare(
      "UPDATE product_owner_auth_eligibility SET confirmed_at_ms=NULL WHERE owner_user_id=?",
    ).run(f.ownerId),
    (f) => f.database.database.prepare(
      "UPDATE product_owner_auth_eligibility SET banned_until_ms=? WHERE owner_user_id=?",
    ).run(Date.now() + 60000, f.ownerId),
    (f) => f.database.database.prepare(
      "UPDATE product_owner_auth_eligibility SET deleted_at_ms=? WHERE owner_user_id=?",
    ).run(Date.now(), f.ownerId),
    (f) => f.database.database.prepare(
      "UPDATE product_owner_auth_eligibility SET account_exists=0 WHERE owner_user_id=?",
    ).run(f.ownerId),
  ];
  for (const mutate of cases) {
    const f = fixture();
    try {
      const { requestId } = enqueue(f);
      mutate(f);
      assert.deepEqual(await claim(f), { ok: true, job: null });
      const row = f.database.database.prepare(
        "SELECT status,error_code FROM product_action_requests WHERE request_id=?",
      ).get(requestId);
      assert.deepEqual({ ...row }, { status: "cancelled", error_code: "action_authority_revoked" });
    } finally { f.database.close(); }
  }
});

test("deleted OAuth client invalidates Product MCP grant before claim", async () => {
  const f = fixture();
  try {
    const { requestId } = enqueue(f);
    f.database.database.prepare(
      "UPDATE product_oauth_clients SET deleted_at_ms=? WHERE client_id=?",
    ).run(Date.now(), f.clientId);
    assert.deepEqual(await claim(f), { ok: true, job: null });
    const row = f.database.database.prepare(
      "SELECT status,error_code FROM product_action_requests WHERE request_id=?",
    ).get(requestId);
    assert.deepEqual({ ...row }, { status: "cancelled", error_code: "action_authority_revoked" });
  } finally { f.database.close(); }
});

test("claim respects attested capacity and selects the oldest queued action", async () => {
  const f = fixture();
  try {
    const first = enqueue(f, { createdAtMs: Date.now() });
    const second = enqueue(f, { createdAtMs: Date.now() + 10 });
    const result = await claim(f);
    assert.equal(result.ok, true);
    assert.equal(result.job.request_id, first.requestId);
    assert.equal(result.job.execution_epoch, 1);
    assert.equal(result.job.payload.command, "echo hello");
    assert.deepEqual(await claim(f), { ok: true, job: null });
    const later = f.database.database.prepare(
      "SELECT status FROM product_action_requests WHERE request_id=?",
    ).get(second.requestId);
    assert.equal(later.status, "queued");
  } finally { f.database.close(); }
});

test("start, renew and progress require the exact fence and live grant", async () => {
  const f = fixture();
  try {
    enqueue(f);
    const result = await claim(f);
    assert.equal(result.ok, true);
    const context = contextFrom(result.job);
    const runtime = { runtimeKind: "desktop-agent", agentVersion: "1.31.0" };
    assert.deepEqual(await startProductActionD1(f.database, {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256, context, ...runtime,
    }), { ok: true });

    assert.deepEqual(await renewProductActionLeaseD1(f.database, {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256,
      context: { ...context, executionEpoch: context.executionEpoch + 1 }, leaseSeconds: 90,
    }), { ok: false, error: "lease_not_active" });

    const renewed = await renewProductActionLeaseD1(f.database, {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256, context, leaseSeconds: 90,
    });
    assert.equal(renewed.ok, true);

    assert.deepEqual(await progressProductActionD1(f.database, {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256, context,
      stage: "command-running", message: "Running command", progressPercent: 40,
    }), { ok: true });
    const event = f.database.database.prepare(
      "SELECT stage,message,progress_percent FROM product_action_events WHERE request_id=?",
    ).get(context.requestId);
    assert.deepEqual({ ...event }, {
      stage: "command-running", message: "Running command", progress_percent: 40,
    });

    f.database.database.prepare(
      "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? WHERE grant_group_id=?",
    ).run(Date.now(), f.grantGroupId);
    assert.deepEqual(await renewProductActionLeaseD1(f.database, {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256, context, leaseSeconds: 90,
    }), { ok: false, error: "lease_not_active" });
  } finally { f.database.close(); }
});

test("terminal report verifies exact bytes, supports an exact replay, and rejects conflict", async () => {
  const f = fixture();
  try {
    enqueue(f);
    const claimed = await claim(f);
    assert.equal(claimed.ok, true);
    const context = contextFrom(claimed.job);
    const runtime = { runtimeKind: "desktop-agent", agentVersion: "1.31.0" };
    assert.equal((await startProductActionD1(f.database, {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256, context, ...runtime,
    })).ok, true);

    // The original fence may report after lease time elapses if no new claim
    // has reclaimed it. Reclaim increments execution_epoch and fences it out.
    f.database.database.prepare(
      "UPDATE product_action_requests SET lease_expires_at_ms=? WHERE request_id=?",
    ).run(Date.now() - 1000, context.requestId);
    const resultJsonCanonical = '{"ok":true,"output":"done"}';
    const input = {
      deviceId: f.deviceId, tokenSha256: f.tokenSha256, context, ...runtime,
      reportId: randomUUID(), status: "succeeded", resultJsonCanonical,
      resultSha256: sha256(resultJsonCanonical), errorCode: null,
    };
    assert.deepEqual(await reportProductActionD1(f.database, input), {
      ok: true, replayed: false, status: "succeeded",
    });
    assert.deepEqual(await reportProductActionD1(f.database, input), {
      ok: true, replayed: true, status: "succeeded",
    });
    assert.deepEqual(await reportProductActionD1(f.database, {
      ...input, resultJsonCanonical: '{"ok":false}',
    }), { ok: false, error: "result_digest_mismatch" });
    assert.deepEqual(await reportProductActionD1(f.database, {
      ...input, reportId: randomUUID(),
    }), { ok: false, error: "terminal_report_conflict" });

    const row = f.database.database.prepare(
      "SELECT status,result_json,result_sha256,execution_runtime_kind,execution_agent_version " +
      "FROM product_action_requests WHERE request_id=?",
    ).get(context.requestId);
    assert.equal(row.status, "succeeded");
    assert.equal(row.result_json, resultJsonCanonical);
    assert.equal(row.result_sha256, input.resultSha256);
    assert.equal(row.execution_runtime_kind, "desktop-agent");
    assert.equal(row.execution_agent_version, "1.31.0");
  } finally { f.database.close(); }
});

test("Owner grant replacement is atomic and revokes the prior profile group", async () => {
  const f = fixture();
  try {
    const replacement = await replaceOwnerMcpGrantGroupD1(f.database, {
      ownerUserId: f.ownerId,
      spaceId: null,
      projectId: null,
      deviceId: f.deviceId,
      clientId: f.clientId,
      profileKey: "default",
      capabilities: [
        { capability: "computer.terminal", accessMode: "write" },
        { capability: "computer.files.read", accessMode: "read" },
      ],
      validUntilMs: null,
    });
    assert.equal(replacement.ok, true);
    assert.equal(replacement.capability_count, 2);
    assert.equal(replacement.scope_kind, "device");
    assert.notEqual(replacement.grant_group_id, f.grantGroupId);

    const groups = f.database.database.prepare(
      "SELECT grant_group_id,state FROM product_remote_grant_groups " +
      "WHERE owner_user_id=? AND client_kind='product-mcp' AND client_id=? ORDER BY created_at_ms",
    ).all(f.ownerId, f.clientId);
    assert.equal(groups.find(item => item.grant_group_id === f.grantGroupId).state, "revoked");
    assert.equal(groups.find(item => item.grant_group_id === replacement.grant_group_id).state, "active");

    const capabilities = f.database.database.prepare(
      "SELECT capability,access_mode FROM product_remote_grant_capabilities WHERE grant_group_id=? ORDER BY capability",
    ).all(replacement.grant_group_id);
    assert.deepEqual(capabilities.map(item => ({ ...item })), [
      { capability: "computer.files.read", access_mode: "read" },
      { capability: "computer.terminal", access_mode: "write" },
    ]);
  } finally { f.database.close(); }
});

test("Owner Project grants require active admin, executable Space device and project capability ceiling", async () => {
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
    ).run(randomUUID(), projectId, f.deviceId, JSON.stringify(["computer.terminal"]), now, now);

    const rejected = await replaceOwnerMcpGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId, deviceId: f.deviceId,
      clientId: f.clientId, profileKey: "project",
      capabilities: [{ capability: "computer.files.read", accessMode: "read" }],
      validUntilMs: null,
    });
    assert.deepEqual(rejected, { ok: false, error: "capability_not_bound_to_project" });

    const granted = await replaceOwnerMcpGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId, deviceId: f.deviceId,
      clientId: f.clientId, profileKey: "project",
      capabilities: [{ capability: "computer.terminal", accessMode: "write" }],
      validUntilMs: null,
    });
    assert.equal(granted.ok, true);
    assert.equal(granted.scope_kind, "project");

    // A Space Admin may grant a Device owned by another Owner after the
    // canonical execute membership and project capability binding exist.
    const collaboratorOwner = randomUUID();
    const collaboratorDevice = randomUUID();
    f.database.database.prepare(
      "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'active',?,?)",
    ).run(collaboratorOwner,"https://ordax.example","collaborator",now,now);
    f.database.database.prepare(
      "INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state," +
      "token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development','active',?,?,?)",
    ).run(collaboratorDevice,collaboratorOwner,"Shared Desktop","de".repeat(32),now,now);
    f.database.database.prepare(
      "INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms,granted_by_user_id,updated_at_ms) " +
      "VALUES(?,?,'active','execute',?,?,?)",
    ).run(spaceId,collaboratorDevice,now,f.ownerId,now);
    f.database.database.prepare(
      "INSERT INTO product_project_device_bindings(binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,NULL,'active',?,?,?)",
    ).run(randomUUID(),projectId,collaboratorDevice,JSON.stringify(["computer.terminal"]),now,now);
    const sharedGrant = await replaceOwnerMcpGrantGroupD1(f.database,{
      ownerUserId:f.ownerId,spaceId,projectId,deviceId:collaboratorDevice,
      clientId:f.clientId,profileKey:"shared-project",
      capabilities:[{capability:"computer.terminal",accessMode:"write"}],
      validUntilMs:null,
    });
    assert.equal(sharedGrant.ok,true);

    f.database.database.prepare(
      "UPDATE product_space_devices SET access_mode='observe' WHERE space_id=? AND device_id=?",
    ).run(spaceId, f.deviceId);
    const deniedAfterDowngrade = await replaceOwnerMcpGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId, deviceId: f.deviceId,
      clientId: f.clientId, profileKey: "project",
      capabilities: [{ capability: "computer.terminal", accessMode: "write" }],
      validUntilMs: null,
    });
    assert.deepEqual(deniedAfterDowngrade, { ok: false, error: "space_device_execute_required" });
  } finally { f.database.close(); }
});

test("Space-scoped grants authorize only the exact Space and never inherit a device grant", async () => {
  const f = fixture();
  try {
    const now = Date.now();
    const spaceId = randomUUID();
    const otherSpaceId = randomUUID();
    f.database.database.prepare(
      "INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'active',?,?)",
    ).run(spaceId, f.ownerId, "Exact Space", now, now);
    f.database.database.prepare(
      "INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms,granted_by_user_id,updated_at_ms) " +
      "VALUES(?,?,'active','execute',?,?,?)",
    ).run(spaceId, f.deviceId, now, f.ownerId, now);

    const deniedGlobal = await enqueueProductActionD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId: null, deviceId: f.deviceId,
      clientKind: "product-mcp", clientId: f.clientId,
      capability: "computer.screen_info", accessMode: "read", payload: {},
      idempotencyKey: "space-global-denied-001", expiresAtMs: now + 3600000,
    });
    assert.deepEqual(deniedGlobal, { ok: false, error: "product_grant_not_resolved" });

    const grant = await replaceOwnerMcpGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId: null, deviceId: f.deviceId,
      clientId: f.clientId, profileKey: "computer-observe",
      capabilities: [{ capability: "computer.screen_info", accessMode: "read" }],
      validUntilMs: null,
    });
    assert.equal(grant.ok, true);
    assert.equal(grant.scope_kind, "space");

    const targets = await listCanonicalProductTargetsD1(f.database, {
      ownerUserId: f.ownerId, clientKind: "product-mcp", clientId: f.clientId,
    });
    assert.equal(targets.ok, true);
    const target = targets.targets.find(item => item.device_id === f.deviceId);
    assert.ok(target);
    const projected = target.grant_groups.find(item => item.grant_group_id === grant.grant_group_id);
    assert.ok(projected);
    assert.equal(projected.scope_kind, "space");
    assert.equal(projected.space_id, spaceId);
    assert.equal(projected.project_id, null);

    const wrongSpace = await enqueueProductActionD1(f.database, {
      ownerUserId: f.ownerId, spaceId: otherSpaceId, projectId: null, deviceId: f.deviceId,
      clientKind: "product-mcp", clientId: f.clientId,
      capability: "computer.screen_info", accessMode: "read", payload: {},
      idempotencyKey: "space-wrong-denied-001", expiresAtMs: now + 3600000,
    });
    assert.deepEqual(wrongSpace, { ok: false, error: "product_grant_not_resolved" });

    const exactSpace = await enqueueProductActionD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId: null, deviceId: f.deviceId,
      clientKind: "product-mcp", clientId: f.clientId,
      capability: "computer.screen_info", accessMode: "read", payload: {},
      idempotencyKey: "space-exact-allowed-001", expiresAtMs: now + 3600000,
    });
    assert.equal(exactSpace.ok, true);
    assert.equal(exactSpace.status, "queued");

    const revoked = await revokeOwnerMcpGrantGroupD1(
      f.database, f.ownerId, f.clientId, grant.grant_group_id,
    );
    assert.equal(revoked.ok, true);
    const afterRevoke = await enqueueProductActionD1(f.database, {
      ownerUserId: f.ownerId, spaceId, projectId: null, deviceId: f.deviceId,
      clientKind: "product-mcp", clientId: f.clientId,
      capability: "computer.screen_info", accessMode: "read", payload: {},
      idempotencyKey: "space-revoked-denied-001", expiresAtMs: now + 3600000,
    });
    assert.deepEqual(afterRevoke, { ok: false, error: "product_grant_not_resolved" });
  } finally { f.database.close(); }
});

test("Project target projection includes a Device shared from another Owner in the authorized Space", async () => {
  const f = fixture();
  try {
    const now = Date.now();
    const deviceOwnerId = randomUUID();
    const sharedDeviceId = randomUUID();
    const spaceId = randomUUID();
    const projectId = randomUUID();

    f.database.database.prepare(
      "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'active',?,?)",
    ).run(deviceOwnerId,"https://ordax.example","shared-device-owner",now,now);
    f.database.database.prepare(
      "INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state," +
      "token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development','active',?,?,?)",
    ).run(sharedDeviceId,deviceOwnerId,"Shared Desktop","cc".repeat(32),now,now);

    f.database.database.prepare(
      "INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'active',?,?)",
    ).run(spaceId,f.ownerId,"Shared Work",now,now);
    f.database.database.prepare(
      "INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,?,'active',?,?)",
    ).run(projectId,spaceId,f.ownerId,"Shared Project",now,now);
    f.database.database.prepare(
      "INSERT INTO product_space_devices(space_id,device_id,state,access_mode,created_at_ms,granted_by_user_id,updated_at_ms) " +
      "VALUES(?,?,'active','execute',?,?,?)",
    ).run(spaceId,sharedDeviceId,now,f.ownerId,now);
    f.database.database.prepare(
      "INSERT INTO product_project_device_bindings(binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,NULL,'active',?,?,?)",
    ).run(randomUUID(),projectId,sharedDeviceId,JSON.stringify(["computer.terminal"]),now,now);

    const granted = await replaceOwnerMcpGrantGroupD1(f.database,{
      ownerUserId:f.ownerId,
      spaceId,
      projectId,
      deviceId:sharedDeviceId,
      clientId:f.clientId,
      profileKey:"shared-project",
      capabilities:[{capability:"computer.terminal",accessMode:"write"}],
      validUntilMs:null,
    });
    assert.equal(granted.ok,true);
    assert.equal(granted.scope_kind,"project");

    await ensureProductMcpTargetDiscoveryD1(f.database,f.ownerId,f.clientId);
    const result = await listCanonicalProductTargetsD1(f.database,{
      ownerUserId:f.ownerId,
      clientKind:"product-mcp",
      clientId:f.clientId,
    });
    assert.equal(result.ok,true);
    const sharedTarget = result.targets.find(item => item.device_id === sharedDeviceId);
    assert.ok(sharedTarget);
    assert.equal(sharedTarget.device_name,"Shared Desktop");
    assert.equal(sharedTarget.grant_groups.some(group => group.grant_group_id === granted.grant_group_id),true);
  } finally { f.database.close(); }
});

test("Owner grant and authority reads are scoped to eligible Owner and exact device", async () => {
  const f = fixture();
  try {
    const inventory = await listOwnerMcpDevicesD1(f.database, f.ownerId);
    assert.equal(inventory.ok, true);
    assert.equal(inventory.count, 1);
    const authority = await listOwnerMcpRemoteAuthorityD1(f.database, f.ownerId, f.deviceId);
    assert.equal(authority.ok, true);
    assert.equal(authority.device_id, f.deviceId);
    assert.equal(authority.clients.length, 1);
    assert.equal(authority.grant_groups.length, 1);
    assert.equal(authority.grant_groups[0].client_consent_active, true);

    const revoked = await revokeOwnerMcpGrantGroupD1(
      f.database, f.ownerId, f.clientId, f.grantGroupId,
    );
    assert.deepEqual(revoked, {
      ok: true, grant_group_id: f.grantGroupId, revoked_capabilities: 1,
    });
    const after = await listOwnerMcpRemoteAuthorityD1(f.database, f.ownerId, f.deviceId);
    assert.deepEqual(after.grant_groups, []);
  } finally { f.database.close(); }
});

test("Owner grant writes fail closed without verified Owner eligibility or live OAuth consent/client", async () => {
  const f = fixture();
  try {
    f.database.database.prepare(
      "DELETE FROM product_owner_auth_eligibility WHERE owner_user_id=?",
    ).run(f.ownerId);
    const deniedOwner = await replaceOwnerMcpGrantGroupD1(f.database, {
      ownerUserId: f.ownerId, spaceId: null, projectId: null, deviceId: f.deviceId,
      clientId: f.clientId, profileKey: "default",
      capabilities: [{ capability: "computer.terminal", accessMode: "write" }],
      validUntilMs: null,
    });
    assert.deepEqual(deniedOwner, { ok: false, error: "product_owner_auth_ineligible" });
  } finally { f.database.close(); }

  const client = fixture();
  try {
    client.database.database.prepare(
      "UPDATE product_oauth_clients SET deleted_at_ms=? WHERE client_id=?",
    ).run(Date.now(), client.clientId);
    const deniedClient = await replaceOwnerMcpGrantGroupD1(client.database, {
      ownerUserId: client.ownerId, spaceId: null, projectId: null, deviceId: client.deviceId,
      clientId: client.clientId, profileKey: "default",
      capabilities: [{ capability: "computer.terminal", accessMode: "write" }],
      validUntilMs: null,
    });
    assert.deepEqual(deniedClient, { ok: false, error: "product_mcp_oauth_consent_required" });
  } finally { client.database.close(); }
});

test("target discovery creates one public-client read grant and does not churn it", async () => {
  const f = fixture();
  try {
    const first = await ensureProductMcpTargetDiscoveryD1(f.database,f.ownerId,f.clientId);
    assert.equal(first.ok,true);
    assert.equal(first.devices_granted,1);
    assert.equal(first.grants_created,1);

    const before = f.database.database.prepare(
      "SELECT gg.grant_group_id,gg.updated_at_ms,gc.capability,gc.access_mode " +
      "FROM product_remote_grant_groups gg JOIN product_remote_grant_capabilities gc " +
      "ON gc.grant_group_id=gg.grant_group_id WHERE gg.owner_user_id=? AND gg.device_id=? " +
      "AND gg.client_id=? AND gg.profile_key='mcp-discovery' AND gg.state='active'",
    ).get(f.ownerId,f.deviceId,f.clientId);
    assert.equal(before.capability,"product.target.read");
    assert.equal(before.access_mode,"read");

    const second = await ensureProductMcpTargetDiscoveryD1(f.database,f.ownerId,f.clientId);
    assert.equal(second.ok,true);
    assert.equal(second.grants_created,0);
    const after = f.database.database.prepare(
      "SELECT gg.grant_group_id,gg.updated_at_ms FROM product_remote_grant_groups gg " +
      "WHERE gg.owner_user_id=? AND gg.device_id=? AND gg.client_id=? " +
      "AND gg.profile_key='mcp-discovery' AND gg.state='active'",
    ).get(f.ownerId,f.deviceId,f.clientId);
    assert.equal(after.grant_group_id,before.grant_group_id);
    assert.equal(after.updated_at_ms,before.updated_at_ms);
  } finally { f.database.close(); }
});

test("target projection includes only fresh, digest-matched Runtime capabilities and Desktop metadata", async () => {
  const f = fixture();
  try {
    await ensureProductMcpTargetDiscoveryD1(f.database,f.ownerId,f.clientId);
    const capabilities = ["computer.files.read","computer.terminal"];
    const digest = sha256(JSON.stringify(capabilities));
    const instanceId = randomUUID();
    const catalogDigest = "ef".repeat(32);
    const attestedAt = new Date().toISOString();
    const session = {
      accountAuthenticated: true,
      pinUnlocked: true,
      subjectFingerprint: null,
      attestedAt,
    };
    f.database.database.prepare(
      "UPDATE product_device_presence SET capabilities_json=?,capability_digest=?," +
      "capability_manifest_digest=?,instance_id=?,catalog_digest=?,desktop_session_json=?,online=1," +
      "last_seen_at_ms=?,remote_capacity_reported_at_ms=? WHERE device_id=?",
    ).run(JSON.stringify(capabilities),digest,digest,instanceId,catalogDigest,JSON.stringify(session),
      Date.now(),Date.now(),f.deviceId);

    const result = await listCanonicalProductTargetsD1(f.database,{
      ownerUserId:f.ownerId,clientKind:"product-mcp",clientId:f.clientId,
    });
    assert.equal(result.ok,true);
    assert.equal(result.targets.length,1);
    const target = result.targets[0];
    assert.equal(target.online,true);
    assert.deepEqual(target.runtime_capabilities,capabilities);
    assert.equal(target.instance_id,instanceId);
    assert.equal(target.catalog_digest,catalogDigest);
    assert.deepEqual(target.desktop_session,{
      account_authenticated:true,
      pin_unlocked:true,
      subject_fingerprint:null,
      attested_at:new Date(attestedAt).toISOString(),
    });
    assert.equal(target.client_connected,true);
    assert.equal(target.grant_groups.some(group=>group.profile_key==="mcp-discovery"),true);

    f.database.database.prepare(
      "UPDATE product_device_presence SET capability_digest=? WHERE device_id=?",
    ).run("aa".repeat(32),f.deviceId);
    const stale = await listCanonicalProductTargetsD1(f.database,{
      ownerUserId:f.ownerId,clientKind:"product-mcp",clientId:f.clientId,
    });
    assert.equal(stale.targets[0].runtime_capabilities,null);
  } finally { f.database.close(); }
});

test("target discovery fails closed for non-public clients and hides manually disconnected devices", async () => {
  const f = fixture();
  try {
    f.database.database.prepare(
      "UPDATE product_oauth_clients SET client_type='confidential' WHERE client_id=?",
    ).run(f.clientId);
    assert.deepEqual(
      await ensureProductMcpTargetDiscoveryD1(f.database,f.ownerId,f.clientId),
      {ok:false,error:"product_mcp_oauth_consent_required"},
    );

    const visibleByExplicitGrant = await listCanonicalProductTargetsD1(f.database,{
      ownerUserId:f.ownerId,clientKind:"product-mcp",clientId:f.clientId,
    });
    assert.equal(visibleByExplicitGrant.targets.length,1);
    assert.equal(visibleByExplicitGrant.targets[0].client_connected,false);

    f.database.database.prepare(
      "UPDATE product_remote_grant_groups SET state='revoked' WHERE owner_user_id=? " +
      "AND device_id=? AND client_id=? AND scope_kind='device'",
    ).run(f.ownerId,f.deviceId,f.clientId);
    const disconnected = await listCanonicalProductTargetsD1(f.database,{
      ownerUserId:f.ownerId,clientKind:"product-mcp",clientId:f.clientId,
    });
    assert.deepEqual(disconnected,{ok:true,targets:[]});
  } finally { f.database.close(); }
});

test("action receipt is exact Owner/client scoped and closes queued work after grant revocation", async () => {
  const f = fixture();
  try {
    const { requestId } = enqueue(f);
    const identity = {
      ownerUserId: f.ownerId,
      clientKind: "product-mcp",
      clientId: f.clientId,
      requestId,
    };
    assert.equal(await getProductActionD1(f.database, {
      ...identity, clientId: randomUUID(),
    }), null);

    const status = await getProductActionD1(f.database, identity);
    assert.equal(status.ok, true);
    assert.equal(status.request_id, requestId);
    assert.equal(status.status, "queued");
    assert.equal(status.space_id, null);
    assert.equal(status.project_id, null);
    assert.equal(status.result, null);

    const history = await listRecentProductMcpActionsD1(f.database, {
      ownerUserId: f.ownerId,
      clientId: f.clientId,
      deviceId: f.deviceId,
      pendingOnly: true,
      limit: 20,
    });
    assert.equal(history.ok, true);
    assert.equal(history.actions.length, 1);
    assert.equal(history.actions[0].request_id, requestId);

    f.database.database.prepare(
      "UPDATE product_remote_grant_groups SET state='revoked',updated_at_ms=? WHERE grant_group_id=?",
    ).run(Date.now(), f.grantGroupId);
    const afterRevoke = await getProductActionD1(f.database, identity);
    assert.equal(afterRevoke.status, "cancelled");
    assert.equal(afterRevoke.error_code, "action_authority_revoked");

    const historyAfterRevoke = await listRecentProductMcpActionsD1(f.database, {
      ownerUserId: f.ownerId,
      clientId: f.clientId,
      deviceId: f.deviceId,
      pendingOnly: false,
      limit: 20,
    });
    assert.deepEqual(historyAfterRevoke, { ok: true, actions: [] });
  } finally { f.database.close(); }
});

test("Owner device revocation atomically revokes all grant authority and clears presence", async () => {
  const f = fixture();
  try {
    const result = await revokeOwnerProductDeviceD1(f.database, f.ownerId, f.deviceId);
    assert.deepEqual(result, {
      ok: true,
      revoked: true,
      already_revoked: false,
      device_id: f.deviceId,
      grants_revoked: 1,
    });
    const device = f.database.database.prepare(
      "SELECT state FROM product_devices WHERE device_id=?",
    ).get(f.deviceId);
    assert.equal(device.state, "revoked");
    const group = f.database.database.prepare(
      "SELECT state FROM product_remote_grant_groups WHERE grant_group_id=?",
    ).get(f.grantGroupId);
    assert.equal(group.state, "revoked");
    const presence = f.database.database.prepare(
      "SELECT online FROM product_device_presence WHERE device_id=?",
    ).get(f.deviceId);
    assert.equal(presence.online, 0);

    assert.deepEqual(
      await revokeOwnerProductDeviceD1(f.database, f.ownerId, f.deviceId),
      { ok: true, revoked: true, already_revoked: true, device_id: f.deviceId },
    );
  } finally { f.database.close(); }
});

test("enqueue is replay-safe, rejects idempotency conflicts and enforces online capacity", async () => {
  const f = fixture();
  try {
    const input = {
      ownerUserId: f.ownerId,
      spaceId: null,
      projectId: null,
      deviceId: f.deviceId,
      clientKind: "product-mcp",
      clientId: f.clientId,
      capability: "computer.terminal",
      accessMode: "write",
      payload: { command: "echo hello" },
      idempotencyKey: "idem-key-00000001",
      expiresAtMs: Date.now() + 3600000,
    };
    const first = await enqueueProductActionD1(f.database, input);
    assert.equal(first.ok, true);
    assert.equal(first.replayed, false);
    assert.equal(first.status, "queued");

    const replay = await enqueueProductActionD1(f.database, input);
    assert.equal(replay.ok, true);
    assert.equal(replay.replayed, true);
    assert.equal(replay.request_id, first.request_id);
    assert.equal(replay.effect_id, first.effect_id);

    const conflict = await enqueueProductActionD1(f.database, {
      ...input, payload: { command: "whoami" },
    });
    assert.deepEqual(conflict, { ok: false, error: "idempotency_conflict" });

    const busy = await enqueueProductActionD1(f.database, {
      ...input, idempotencyKey: "idem-key-00000002",
    });
    assert.deepEqual(busy, { ok: false, error: "product_device_busy" });

    const audits = f.database.database.prepare(
      "SELECT reason,decision FROM product_action_audit WHERE phase='decision' ORDER BY created_at_ms,audit_id",
    ).all();
    assert.ok(audits.some(item => item.reason === "grant_resolved" && item.decision === "allow"));
    assert.ok(audits.some(item => item.reason === "idempotency_conflict" && item.decision === "deny"));
    assert.ok(audits.some(item => item.reason === "product_device_busy" && item.decision === "deny"));
  } finally { f.database.close(); }
});

test("expired queued actions and orphaned running attempts are retired safely", async () => {
  const f = fixture();
  try {
    const expired = enqueue(f, { expiresAtMs: Date.now() - 1000 });
    const orphan = enqueue(f, { status: "running" });
    f.database.database.prepare(
      "UPDATE product_action_requests SET attempt_id=?,lease_id=?,execution_epoch=1," +
      "agent_instance_id=?,boot_id=?,started_at_ms=?,lease_expires_at_ms=? WHERE request_id=?",
    ).run(randomUUID(), randomUUID(), randomUUID(), "boot-identifier-0002",
      Date.now() - 60000, Date.now() - 1000, orphan.requestId);
    assert.deepEqual(await claim(f), { ok: true, job: null });
    const expiredRow = f.database.database.prepare(
      "SELECT status,error_code FROM product_action_requests WHERE request_id=?",
    ).get(expired.requestId);
    assert.deepEqual({ ...expiredRow }, { status: "expired", error_code: "action_expired" });
    const orphanRow = f.database.database.prepare(
      "SELECT status,error_code,lease_expires_at_ms FROM product_action_requests WHERE request_id=?",
    ).get(orphan.requestId);
    assert.deepEqual({ ...orphanRow }, {
      status: "failed", error_code: "execution_outcome_unconfirmed", lease_expires_at_ms: null,
    });
    const audit = f.database.database.prepare(
      "SELECT reason,decision FROM product_action_audit WHERE request_id=? AND phase='result'",
    ).get(orphan.requestId);
    assert.deepEqual({ ...audit }, { reason: "execution_outcome_unconfirmed", decision: "deny" });
  } finally { f.database.close(); }
});


test("Owner D1 grant administration reuses canonical JWT boundary and routes every admin operation to D1", async () => {
  await withIssuer(async () => {
    const f = fixture(authOwner);
    try {
      const bearer = await token({ client_id: null });
      const routeEnv = { ...authEnv, DB: f.database };
      const headers = { authorization: "Bearer " + bearer, "content-type": "application/json" };
      const call = (url, init = {}) => handleProductOwnerGrantAdminD1(
        new Request("https://mcp.example" + url, { headers, ...init }),
        routeEnv,
      );

      const devices = await call("/v3/owner/devices");
      assert.equal(devices.status, 200);
      const devicesBody = await devices.json();
      assert.equal(devicesBody.schema, "ordax.owner-mcp-devices/1");
      assert.equal(devicesBody.devices[0].device_id, f.deviceId);

      const authority = await call("/v3/owner/remote-authority?device_id=" + f.deviceId);
      assert.equal(authority.status, 200);
      const authorityBody = await authority.json();
      assert.equal(authorityBody.device_id, f.deviceId);
      assert.equal(authorityBody.grant_groups.length, 1);

      const grant = await call("/v3/owner/remote-grant-groups", {
        method: "POST",
        body: JSON.stringify({
          client_id: f.clientId,
          device_id: f.deviceId,
          profile_key: "full-computer-control",
          space_id: null,
          project_id: null,
          valid_until: null,
        }),
      });
      assert.equal(grant.status, 200);
      const grantBody = await grant.json();
      assert.equal(grantBody.ok, true);
      assert.equal(grantBody.scope_kind, "device");

      const revokedGrant = await call(
        "/v3/owner/remote-grant-groups/" + grantBody.grant_group_id + "?client_id=" + f.clientId,
        { method: "DELETE" },
      );
      assert.equal(revokedGrant.status, 200);
      assert.equal((await revokedGrant.json()).ok, true);

      const revokedDevice = await call("/v3/owner/devices/" + f.deviceId, { method: "DELETE" });
      assert.equal(revokedDevice.status, 200);
      assert.equal((await revokedDevice.json()).revoked, true);
      assert.equal(f.database.database.prepare(
        "SELECT state FROM product_devices WHERE device_id=?",
      ).get(f.deviceId).state, "revoked");
    } finally {
      f.database.close();
    }
  });
});

test("generic D1 grant-group RPCs preserve nullable client identity and replace/revoke atomically", async () => {
  const f = fixture();
  try {
    const input = {
      ownerUserId: f.ownerId, spaceId: null, projectId: null, deviceId: f.deviceId,
      clientKind: "ordax-web", clientId: null, profileKey: "web.default",
      capabilities: [
        { capability: "computer.windows", accessMode: "read" },
        { capability: "computer.screenshot", accessMode: "read" },
      ],
      validUntilMs: null,
    };
    const first = await replaceRemoteGrantGroupD1(f.database, input);
    assert.equal(first.ok, true);
    assert.equal(first.capability_count, 2);
    assert.equal(first.scope_kind, "device");
    const stored = f.database.database.prepare(
      "SELECT client_id,state FROM product_remote_grant_groups WHERE grant_group_id=?",
    ).get(first.grant_group_id);
    assert.equal(stored.client_id, "__ordax_null_client_id__");
    assert.equal(stored.state, "active");

    const second = await replaceRemoteGrantGroupD1(f.database, {
      ...input, capabilities: [{ capability: "computer.windows", accessMode: "write" }],
    });
    assert.equal(second.ok, true);
    assert.equal(f.database.database.prepare(
      "SELECT state FROM product_remote_grant_groups WHERE grant_group_id=?",
    ).get(first.grant_group_id).state, "revoked");
    assert.equal(f.database.database.prepare(
      "SELECT COUNT(*) AS count FROM product_remote_grant_capabilities WHERE grant_group_id=?",
    ).get(second.grant_group_id).count, 1);

    const revoked = await revokeRemoteGrantGroupD1(f.database, f.ownerId, second.grant_group_id);
    assert.deepEqual(revoked, {
      ok: true, grant_group_id: second.grant_group_id, revoked_capabilities: 1,
    });
    assert.equal(f.database.database.prepare(
      "SELECT state FROM product_remote_grant_groups WHERE grant_group_id=?",
    ).get(second.grant_group_id).state, "revoked");
    assert.deepEqual(
      await revokeRemoteGrantGroupD1(f.database, f.ownerId, second.grant_group_id),
      { ok: false, error: "remote_grant_group_not_found" },
    );
  } finally { f.database.close(); }
});

test("generic D1 grant-group replacement rejects malformed identity, duplicate capability and ineligible Owner", async () => {
  const f = fixture();
  try {
    const input = {
      ownerUserId: f.ownerId, spaceId: null, projectId: null, deviceId: f.deviceId,
      clientKind: "ordax-mobile", clientId: null, profileKey: "mobile.default",
      capabilities: [{ capability: "computer.windows", accessMode: "read" }],
      validUntilMs: null,
    };
    assert.deepEqual(
      await replaceRemoteGrantGroupD1(f.database, { ...input, clientKind: "legacy" }),
      { ok: false, error: "remote_grant_invalid" },
    );
    assert.deepEqual(
      await replaceRemoteGrantGroupD1(f.database, { ...input, clientId: "short" }),
      { ok: false, error: "remote_grant_invalid" },
    );
    assert.deepEqual(
      await replaceRemoteGrantGroupD1(f.database, {
        ...input, capabilities: [
          { capability: "computer.windows", accessMode: "read" },
          { capability: "computer.windows", accessMode: "write" },
        ],
      }),
      { ok: false, error: "remote_grant_invalid" },
    );
    f.database.database.prepare(
      "UPDATE product_owner_auth_eligibility SET confirmed_at_ms=NULL WHERE owner_user_id=?",
    ).run(f.ownerId);
    assert.deepEqual(
      await replaceRemoteGrantGroupD1(f.database, input),
      { ok: false, error: "product_owner_auth_ineligible" },
    );
  } finally { f.database.close(); }
});
