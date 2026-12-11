import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID, createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import worker from "../cloudflare/dev/forge-mcp-d1-dev.mjs";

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
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0005_product_target_discovery_projection.sql"), "utf8"));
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

function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex");
}

function fixture(state = "active") {
  const database = new SqliteD1();
  const now = Date.now();
  const ownerId = randomUUID();
  const deviceId = randomUUID();
  const rawToken = `device-token-${"x".repeat(32)}`;
  const tokenSha256 = sha256Hex(rawToken);
  database.database.prepare(
    "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'active',?,?)",
  ).run(ownerId, "https://ordax.example", "owner-subject", now, now);
  database.database.prepare(
    "INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state," +
      "token_sha256,created_at_ms,updated_at_ms) VALUES(?,?,?,'desktop','development',?,?,?,?)",
  ).run(deviceId, state === "pending_owner" ? null : ownerId, "Test Desktop", state, tokenSha256, now, now);
  return { database, ownerId, deviceId, rawToken, tokenSha256 };
}

function presenceRow(f) {
  return f.database.database.prepare(
    "SELECT online,last_seen_at_ms,runtime_kind,agent_version,capability_digest," +
      "capabilities_json,capability_manifest_digest,max_concurrent_jobs," +
      "remote_capacity_reported_at_ms,instance_id,catalog_digest,desktop_session_json,updated_at_ms " +
      "FROM product_device_presence WHERE device_id=?",
  ).get(f.deviceId);
}

async function heartbeat(f, body, options = {}) {
  const response = await worker.fetch(
    new Request("https://dev.example/v3/device/transport/heartbeat", {
      method: options.method ?? "POST",
      headers: {
        "content-type": "application/json",
        "x-ordax-device-id": options.deviceId ?? f.deviceId,
        "x-ordax-device-token": options.token ?? f.rawToken,
      },
      body: options.method === "GET" ? undefined : JSON.stringify(body),
    }),
    { DB: f.database },
  );
  return { status: response.status, body: await response.json() };
}

function heartbeatBody(options = {}) {
  const body = {
    status: options.status ?? "online",
    agent_version: options.agentVersion ?? "1.0.0",
    capabilities_digest: options.capabilitiesDigest ?? "ab".repeat(32),
  };
  if (options.capabilities !== undefined) {
    body.capabilities = options.capabilities;
    body.capabilities_digest = sha256Hex(JSON.stringify(options.capabilities));
  }
  if (options.capabilitiesDigest !== undefined) body.capabilities_digest = options.capabilitiesDigest;
  if (options.runtimeKind !== undefined) body.runtime_kind = options.runtimeKind;
  if (options.maxConcurrentJobs !== undefined) body.max_concurrent_jobs = options.maxConcurrentJobs;
  if (options.desktopSession !== undefined) body.desktop_session = options.desktopSession;
  if (options.instanceId !== undefined) {
    body.instance_id = options.instanceId;
    body.catalog_digest = options.catalogDigest ?? "cd".repeat(32);
  }
  return body;
}

test("online heartbeat records presence and refreshes capacity", async () => {
  const f = fixture();
  try {
    const before = Date.now();
    const { status, body } = await heartbeat(f, heartbeatBody());
    const after = Date.now();
    assert.equal(status, 200);
    assert.equal(body.ok, true);
    assert.equal(body.recorded, true);
    assert.equal(typeof body.server_time, "string");
    const row = presenceRow(f);
    assert.equal(row.online, 1);
    assert.ok(row.last_seen_at_ms >= before && row.last_seen_at_ms <= after);
    assert.equal(row.runtime_kind, "desktop-agent");
    assert.equal(row.agent_version, "1.0.0");
    assert.equal(row.capability_digest, "ab".repeat(32));
    assert.equal(row.max_concurrent_jobs, 4);
    assert.ok(row.remote_capacity_reported_at_ms >= before && row.remote_capacity_reported_at_ms <= after);
    assert.equal(row.capabilities_json, null);
    assert.equal(row.capability_manifest_digest, null);
    assert.equal(row.desktop_session_json, null);
  } finally {
    f.database.close();
  }
});

test("identical heartbeat within five minutes is coalesced", async () => {
  const f = fixture();
  try {
    const first = await heartbeat(f, heartbeatBody());
    assert.equal(first.body.recorded, true);
    const row = presenceRow(f);
    const second = await heartbeat(f, heartbeatBody());
    assert.equal(second.status, 200);
    assert.equal(second.body.ok, true);
    assert.equal(second.body.recorded, false);
    assert.deepEqual(Object.assign(Object.create(null), presenceRow(f), { remote_capacity_reported_at_ms: row.remote_capacity_reported_at_ms }), row); assert.ok(presenceRow(f).remote_capacity_reported_at_ms >= row.remote_capacity_reported_at_ms);
  } finally {
    f.database.close();
  }
});

test("changed heartbeat is recorded", async () => {
  const f = fixture();
  try {
    assert.equal((await heartbeat(f, heartbeatBody())).body.recorded, true);
    const second = await heartbeat(f, heartbeatBody({ agentVersion: "1.0.1" }));
    assert.equal(second.body.recorded, true);
    assert.equal(presenceRow(f).agent_version, "1.0.1");
  } finally {
    f.database.close();
  }
});

test("capability manifest is stored only on the live digest", async () => {
  const f = fixture();
  try {
    const actions = ["computer.active_window", "computer.processes"];
    const { status, body } = await heartbeat(f, heartbeatBody({ capabilities: actions }));
    assert.equal(status, 200);
    assert.equal(body.recorded, true);
    const row = presenceRow(f);
    assert.equal(row.capabilities_json, JSON.stringify(actions));
    assert.equal(row.capability_manifest_digest, sha256Hex(JSON.stringify(actions)));
    const wrongDigest = await heartbeat(f, heartbeatBody({
      capabilities: actions,
      capabilitiesDigest: "00".repeat(32),
    }));
    assert.equal(wrongDigest.status, 400);
    assert.deepEqual(wrongDigest.body, { ok: false, error: "heartbeat_invalid" });
    const unsorted = await heartbeat(f, heartbeatBody({
      capabilities: ["computer.processes", "computer.active_window"],
    }));
    assert.equal(unsorted.status, 400);
    const duplicate = await heartbeat(f, heartbeatBody({
      capabilities: ["computer.active_window", "computer.active_window"],
    }));
    assert.equal(duplicate.status, 400);
    assert.equal(presenceRow(f).capabilities_json, JSON.stringify(actions));
  } finally {
    f.database.close();
  }
});

test("offline heartbeat clears online but preserves the last seen time", async () => {
  const f = fixture();
  try {
    assert.equal((await heartbeat(f, heartbeatBody())).body.recorded, true);
    const before = presenceRow(f);
    const offline = await heartbeat(f, heartbeatBody({ status: "offline" }));
    assert.equal(offline.status, 200);
    assert.equal(offline.body.recorded, true);
    const row = presenceRow(f);
    assert.equal(row.online, 0);
    assert.equal(row.last_seen_at_ms, before.last_seen_at_ms);
    assert.equal(row.remote_capacity_reported_at_ms, before.remote_capacity_reported_at_ms);
  } finally {
    f.database.close();
  }
});

test("busy heartbeat keeps the device online", async () => {
  const f = fixture();
  try {
    const { status, body } = await heartbeat(f, heartbeatBody({ status: "busy" }));
    assert.equal(status, 200);
    assert.equal(body.recorded, true);
    assert.equal(presenceRow(f).online, 1);
  } finally {
    f.database.close();
  }
});

test("heartbeat rejects unknown devices, bad tokens and missing headers", async () => {
  const f = fixture();
  try {
    const badToken = await heartbeat(f, heartbeatBody(), { token: `wrong-token-${"x".repeat(32)}` });
    assert.equal(badToken.status, 401);
    assert.deepEqual(badToken.body, { ok: false, error: "invalid_device_token" });
    const unknownDevice = await heartbeat(f, heartbeatBody(), { deviceId: randomUUID() });
    assert.equal(unknownDevice.status, 401);
    assert.deepEqual(unknownDevice.body, { ok: false, error: "invalid_device_token" });
    const response = await worker.fetch(
      new Request("https://dev.example/v3/device/transport/heartbeat", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(heartbeatBody()),
      }),
      { DB: f.database },
    );
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { ok: false, error: "device_auth_required" });
    const get = await heartbeat(f, heartbeatBody(), { method: "GET" });
    assert.equal(get.status, 405);
    assert.deepEqual(get.body, { ok: false, error: "method_not_allowed" });
  } finally {
    f.database.close();
  }
});

test("heartbeat rejects malformed bodies", async () => {
  const f = fixture();
  try {
    const cases = [
      heartbeatBody({ status: "sleeping" }),
      heartbeatBody({ maxConcurrentJobs: 33 }),
      heartbeatBody({ maxConcurrentJobs: 0 }),
      heartbeatBody({ runtimeKind: "toaster" }),
      {
        status: "online",
        agent_version: "1.0.0",
        capabilities_digest: "ab".repeat(32),
        instance_id: randomUUID(),
      },
      { status: "online", agent_version: "1.0.0" },
      { ...heartbeatBody(), unexpected_key: true },
    ];
    for (const body of cases) {
      const { status, body: responseBody } = await heartbeat(f, body);
      assert.equal(status, 400);
      assert.deepEqual(responseBody, { ok: false, error: "heartbeat_invalid" });
    }
    const nonJson = await worker.fetch(
      new Request("https://dev.example/v3/device/transport/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-ordax-device-id": f.deviceId,
          "x-ordax-device-token": f.rawToken,
        },
        body: "not-json",
      }),
      { DB: f.database },
    );
    assert.equal(nonJson.status, 400);
    assert.deepEqual(await nonJson.json(), { ok: false, error: "heartbeat_invalid" });
  } finally {
    f.database.close();
  }
});

test("desktop session attestation is stored when well formed and ignored when malformed", async () => {
  const f = fixture();
  try {
    const attestedAt = new Date().toISOString();
    const session = {
      account_authenticated: true,
      pin_unlocked: true,
      subject_fingerprint: "ef".repeat(32),
      attested_at: attestedAt,
    };
    const { status, body } = await heartbeat(f, heartbeatBody({ desktopSession: session }));
    assert.equal(status, 200);
    assert.equal(body.recorded, true);
    assert.deepEqual(JSON.parse(presenceRow(f).desktop_session_json), {
      accountAuthenticated: true,
      pinUnlocked: true,
      subjectFingerprint: "ef".repeat(32),
      attestedAt,
    });
    const logout = await heartbeat(f, heartbeatBody({
      desktopSession: {
        account_authenticated: false,
        pin_unlocked: false,
        subject_fingerprint: null,
        attested_at: attestedAt,
      },
    }));
    assert.equal(logout.body.recorded, true);
    assert.deepEqual(JSON.parse(presenceRow(f).desktop_session_json), {
      accountAuthenticated: false,
      pinUnlocked: false,
      subjectFingerprint: null,
      attestedAt,
    });
    const malformed = await heartbeat(f, heartbeatBody({
      desktopSession: { account_authenticated: true, attested_at: attestedAt },
    }));
    assert.equal(malformed.status, 200);
    assert.equal(malformed.body.recorded, true);
    assert.equal(presenceRow(f).desktop_session_json, null);
  } finally {
    f.database.close();
  }
});

test("desktop instance and catalog digest are stored together", async () => {
  const f = fixture();
  try {
    const instanceId = randomUUID();
    const { status, body } = await heartbeat(f, heartbeatBody({ instanceId }));
    assert.equal(status, 200);
    assert.equal(body.recorded, true);
    const row = presenceRow(f);
    assert.equal(row.instance_id, instanceId);
    assert.equal(row.catalog_digest, "cd".repeat(32));
  } finally {
    f.database.close();
  }
});

test("pending_owner device is accepted", async () => {
  const f = fixture("pending_owner");
  try {
    const { status, body } = await heartbeat(f, heartbeatBody());
    assert.equal(status, 200);
    assert.equal(body.recorded, true);
    assert.equal(presenceRow(f).online, 1);
  } finally {
    f.database.close();
  }
});
