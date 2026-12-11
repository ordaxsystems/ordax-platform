// Product device enrollment and identity (#46-48) on DEV D1: enroll with
// replay, adoption and rate limit, identify, authenticate, plus the DEV
// worker device setup route. The enroll route authenticates the owner with
// the verified Supabase JWT; identify authenticates with the enrolled device
// token only.

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import worker from "../cloudflare/dev/forge-mcp-d1-dev.mjs";
import {
  authenticateProductDeviceD1,
  enrollProductDeviceD1,
  identifyProductDeviceD1,
  PRODUCT_DEVICE_ENROLLMENT_RATE_LIMIT,
  PRODUCT_DEVICE_ENROLLMENT_WINDOW_MS,
} from "../cloudflare/dev/product_d1_device_identity_store.ts";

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
    this.database.exec(fs.readFileSync(path.join(MIGRATIONS, "0014_product_device_identity.sql"), "utf8"));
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
const OTHER_OWNER = "77777777-7777-4777-8777-777777777777";
const UNKNOWN_OWNER = "44444444-4444-4444-8444-444444444444";
const BANNED_OWNER = "55555555-5555-4555-8555-555555555555";
const DELETED_OWNER = "66666666-6666-4666-8666-666666666666";
const DEVICE_ID = "88888888-8888-4888-8888-888888888888";
const OTHER_DEVICE_ID = "99999999-9999-4999-8999-999999999999";
const PENDING_DEVICE_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TOKEN_A = "a".repeat(64);
const TOKEN_B = "b".repeat(64);
const MACHINE_A = "d".repeat(64);
const MACHINE_B = "e".repeat(64);
const RAW_TOKEN = "device-token-for-tests-0123456789";
const AUTH_ENV = {
  PRODUCT_AUTH_ISSUER: "https://auth.example",
  PRODUCT_AUTH_AUDIENCE: "ordax-product",
  PRODUCT_AUTH_JWKS_URL: "https://auth.example/.well-known/jwks.json",
};

function fixture() {
  const database = new SqliteD1();
  return { database };
}

function addOwner(f, ownerUserId, options = {}) {
  const nowMs = Date.now();
  f.database.database.prepare(
    "INSERT OR IGNORE INTO product_owners(owner_user_id, issuer, subject_id, state, created_at_ms, updated_at_ms) VALUES(?, 'https://auth.example', ?, 'active', ?, ?)",
  ).run(ownerUserId, ownerUserId, nowMs, nowMs);
  f.database.database.prepare(
    "INSERT OR IGNORE INTO product_owner_auth_eligibility(owner_user_id, deleted_at_ms, is_anonymous, confirmed_at_ms, banned_until_ms, account_exists, verified_at_ms) VALUES(?, ?, 0, ?, ?, 1, ?)",
  ).run(ownerUserId, options.deleted ? nowMs : null, nowMs, options.banned ? nowMs + 3600000 : null, nowMs);
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

async function enroll(f, overrides = {}) {
  return await enrollProductDeviceD1(f.database, {
    ownerUserId: OWNER,
    deviceName: "Laptop do dono",
    deviceKind: "laptop",
    channel: "stable",
    tokenSha256: TOKEN_A,
    machineBindingSha256: MACHINE_A,
    ...overrides,
  });
}

function insertDevice(f, overrides = {}) {
  const row = {
    deviceId: DEVICE_ID,
    ownerUserId: OWNER,
    displayName: "Laptop do dono",
    deviceKind: "laptop",
    channel: "stable",
    state: "active",
    tokenSha256: TOKEN_A,
    machineBindingSha256: MACHINE_A,
    enrollmentWindowStartedAtMs: null,
    enrollmentCount: 1,
    ...overrides,
  };
  if (row.ownerUserId) addOwner(f, row.ownerUserId);
  const nowMs = Date.now();
  f.database.database.prepare(
    "INSERT INTO product_devices(device_id, owner_user_id, display_name, device_kind, channel, state, token_sha256, machine_binding_sha256, enrollment_window_started_at_ms, enrollment_count, created_at_ms, updated_at_ms) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  ).run(
    row.deviceId,
    row.ownerUserId,
    row.displayName,
    row.deviceKind,
    row.channel,
    row.state,
    row.tokenSha256,
    row.machineBindingSha256,
    row.enrollmentWindowStartedAtMs,
    row.enrollmentCount,
    nowMs,
    nowMs,
  );
  return row;
}

function readDevice(f, deviceId) {
  return f.database.database.prepare(
    "SELECT device_id, owner_user_id, display_name, device_kind, channel, state, token_sha256, machine_binding_sha256, enrollment_window_started_at_ms, enrollment_count FROM product_devices WHERE device_id = ?",
  ).get(deviceId);
}

function setupRequest(body, options = {}) {
  return new Request("https://dev.example/v3/device/setup", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(options.headers ?? {}),
    },
    body: JSON.stringify(body),
  });
}

function enrollBody(overrides = {}) {
  return {
    operation: "enroll",
    machine_binding_sha256: MACHINE_A,
    token_sha256: TOKEN_A,
    device_name: "Laptop do dono",
    device_kind: "laptop",
    channel: "stable",
    ...overrides,
  };
}

test("enrolls a new device and stores the credential on the device row", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const now = Date.now();
    const result = await enroll(f, { now });
    if (!result.ok) assert.fail("expected the enrollment to succeed");
    assert.equal(result.replayed, false);
    assert.equal(result.protocol, "cloudflare-v3");
    assert.equal(typeof result.device_id, "string");
    assert.equal(result.device_id.length, 36);
    const row = readDevice(f, result.device_id);
    assert.equal(row.owner_user_id, OWNER);
    assert.equal(row.display_name, "Laptop do dono");
    assert.equal(row.device_kind, "laptop");
    assert.equal(row.channel, "stable");
    assert.equal(row.state, "active");
    assert.equal(row.token_sha256, TOKEN_A);
    assert.equal(row.machine_binding_sha256, MACHINE_A);
    assert.equal(row.enrollment_window_started_at_ms, now);
    assert.equal(row.enrollment_count, 1);
  } finally {
    f.database.close();
  }
});

test("replays an enrollment for the same machine binding and rotates the token", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const now = Date.now();
    const first = await enroll(f, { now });
    if (!first.ok) assert.fail("expected the first enrollment to succeed");
    const second = await enroll(f, {
      now,
      deviceName: "Laptop novo",
      deviceKind: "desktop",
      channel: "development",
      tokenSha256: TOKEN_B,
    });
    assert.deepEqual(second, {
      ok: true,
      replayed: true,
      protocol: "cloudflare-v3",
      device_id: first.device_id,
    });
    const row = readDevice(f, first.device_id);
    assert.equal(row.display_name, "Laptop novo");
    assert.equal(row.device_kind, "desktop");
    assert.equal(row.channel, "development");
    assert.equal(row.state, "active");
    assert.equal(row.token_sha256, TOKEN_B);
    assert.equal(row.enrollment_window_started_at_ms, now);
    assert.equal(row.enrollment_count, 2);
  } finally {
    f.database.close();
  }
});

test("replay re-activates a revoked device", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const first = await enroll(f);
    if (!first.ok) assert.fail("expected the first enrollment to succeed");
    f.database.database.prepare(
      "UPDATE product_devices SET state = 'revoked' WHERE device_id = ?",
    ).run(first.device_id);
    const second = await enroll(f);
    assert.deepEqual(second, {
      ok: true,
      replayed: true,
      protocol: "cloudflare-v3",
      device_id: first.device_id,
    });
    assert.equal(readDevice(f, first.device_id).state, "active");
  } finally {
    f.database.close();
  }
});

test("replay adopts a device without an owner", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    insertDevice(f, { ownerUserId: null, state: "pending_owner" });
    const result = await enroll(f);
    if (!result.ok) assert.fail("expected the enrollment to succeed");
    assert.equal(result.replayed, true);
    assert.equal(result.device_id, DEVICE_ID);
    const row = readDevice(f, DEVICE_ID);
    assert.equal(row.owner_user_id, OWNER);
    assert.equal(row.state, "active");
  } finally {
    f.database.close();
  }
});

test("replay rejects a different owner with device_owner_mismatch", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    addOwner(f, OTHER_OWNER);
    const first = await enroll(f);
    if (!first.ok) assert.fail("expected the first enrollment to succeed");
    assert.deepEqual(await enroll(f, { ownerUserId: OTHER_OWNER }), {
      ok: false,
      error: "device_owner_mismatch",
    });
  } finally {
    f.database.close();
  }
});

test("replay rejects a token used by another device with device_credential_conflict", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const first = await enroll(f);
    if (!first.ok) assert.fail("expected the first enrollment to succeed");
    const second = await enroll(f, {
      tokenSha256: TOKEN_B,
      machineBindingSha256: MACHINE_B,
    });
    if (!second.ok) assert.fail("expected the second enrollment to succeed");
    assert.deepEqual(await enroll(f, { tokenSha256: TOKEN_B }), {
      ok: false,
      error: "device_credential_conflict",
    });
  } finally {
    f.database.close();
  }
});

test("new enrollment rejects a token used by another device with device_credential_conflict", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const first = await enroll(f);
    if (!first.ok) assert.fail("expected the first enrollment to succeed");
    assert.deepEqual(await enroll(f, { machineBindingSha256: MACHINE_B }), {
      ok: false,
      error: "device_credential_conflict",
    });
  } finally {
    f.database.close();
  }
});

test("limits enrollments to 10 per hour per machine binding and restarts the window", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const now = Date.now();
    for (let i = 0; i < PRODUCT_DEVICE_ENROLLMENT_RATE_LIMIT; i++) {
      const result = await enroll(f, { now });
      assert.equal(result.ok, true);
    }
    assert.deepEqual(await enroll(f, { now }), {
      ok: false,
      error: "enrollment_rate_limited",
    });
    const later = now + PRODUCT_DEVICE_ENROLLMENT_WINDOW_MS + 1000;
    const reopened = await enroll(f, { now: later });
    if (!reopened.ok) assert.fail("expected the enrollment after the window to succeed");
    assert.equal(reopened.replayed, true);
    const row = readDevice(f, reopened.device_id);
    assert.equal(row.enrollment_window_started_at_ms, later);
    assert.equal(row.enrollment_count, 1);
  } finally {
    f.database.close();
  }
});

test("rejects invalid enrollments with device_enrollment_invalid", async () => {
  const f = fixture();
  try {
    addOwner(f, OWNER);
    const cases = [
      { ownerUserId: "not-a-uuid" },
      { deviceName: "" },
      { deviceName: "   " },
      { deviceName: "x".repeat(121) },
      { deviceName: "bad\u0001name" },
      { deviceKind: "toaster" },
      { channel: "beta" },
      { tokenSha256: "a".repeat(63) },
      { tokenSha256: "A".repeat(64) },
      { machineBindingSha256: "z".repeat(64) },
    ];
    for (const overrides of cases) {
      assert.deepEqual(await enroll(f, overrides), {
        ok: false,
        error: "device_enrollment_invalid",
      });
    }
  } finally {
    f.database.close();
  }
});

test("rejects enrollment for an unknown, banned or deleted owner with product_owner_auth_ineligible", async () => {
  const f = fixture();
  try {
    addOwner(f, BANNED_OWNER, { banned: true });
    addOwner(f, DELETED_OWNER, { deleted: true });
    for (const ownerUserId of [UNKNOWN_OWNER, BANNED_OWNER, DELETED_OWNER]) {
      assert.deepEqual(await enroll(f, { ownerUserId }), {
        ok: false,
        error: "product_owner_auth_ineligible",
      });
    }
  } finally {
    f.database.close();
  }
});

test("identifies an active device by token and machine binding", async () => {
  const f = fixture();
  try {
    insertDevice(f);
    assert.deepEqual(
      await identifyProductDeviceD1(f.database, {
        tokenSha256: TOKEN_A,
        machineBindingSha256: MACHINE_A,
      }),
      { ok: true, protocol: "cloudflare-v3", device_id: DEVICE_ID },
    );
  } finally {
    f.database.close();
  }
});

test("rejects identification with an unknown token, a wrong machine binding or an inactive device", async () => {
  const f = fixture();
  try {
    insertDevice(f);
    insertDevice(f, {
      deviceId: OTHER_DEVICE_ID,
      tokenSha256: TOKEN_B,
      machineBindingSha256: MACHINE_B,
      state: "revoked",
    });
    insertDevice(f, {
      deviceId: PENDING_DEVICE_ID,
      tokenSha256: "c".repeat(64),
      machineBindingSha256: "f".repeat(64),
      ownerUserId: null,
      state: "pending_owner",
    });
    const cases = [
      { tokenSha256: TOKEN_B, machineBindingSha256: MACHINE_A },
      { tokenSha256: TOKEN_A, machineBindingSha256: MACHINE_B },
      { tokenSha256: TOKEN_B, machineBindingSha256: MACHINE_B },
      { tokenSha256: "c".repeat(64), machineBindingSha256: "f".repeat(64) },
    ];
    for (const input of cases) {
      assert.deepEqual(await identifyProductDeviceD1(f.database, input), {
        ok: false,
        error: "device_token_invalid",
      });
    }
  } finally {
    f.database.close();
  }
});

test("authenticates a device by id and token", async () => {
  const f = fixture();
  try {
    insertDevice(f);
    assert.equal(
      await authenticateProductDeviceD1(f.database, {
        deviceId: DEVICE_ID,
        tokenSha256: TOKEN_A,
      }),
      true,
    );
    assert.equal(
      await authenticateProductDeviceD1(f.database, {
        deviceId: DEVICE_ID,
        tokenSha256: TOKEN_B,
      }),
      false,
    );
    assert.equal(
      await authenticateProductDeviceD1(f.database, {
        deviceId: OTHER_DEVICE_ID,
        tokenSha256: TOKEN_A,
      }),
      false,
    );
    f.database.database.prepare(
      "UPDATE product_devices SET state = 'revoked' WHERE device_id = ?",
    ).run(DEVICE_ID);
    assert.equal(
      await authenticateProductDeviceD1(f.database, {
        deviceId: DEVICE_ID,
        tokenSha256: TOKEN_A,
      }),
      false,
    );
  } finally {
    f.database.close();
  }
});

test("worker identify without a device token returns 401 device_auth_required", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(
      setupRequest(
        { operation: "identify", machine_binding_sha256: MACHINE_A },
        { headers: { authorization: "Bearer owner-token" } },
      ),
      { DB: f.database },
    );
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { ok: false, error: "device_auth_required" });
  } finally {
    f.database.close();
  }
});

test("worker identify returns the device id for an enrolled device", async () => {
  const f = fixture();
  try {
    insertDevice(f, { tokenSha256: sha256Hex(RAW_TOKEN) });
    const response = await worker.fetch(
      setupRequest(
        { operation: "identify", machine_binding_sha256: MACHINE_A },
        { headers: { "X-Ordax-Device-Token": RAW_TOKEN } },
      ),
      { DB: f.database },
    );
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      ok: true,
      protocol: "cloudflare-v3",
      device_id: DEVICE_ID,
    });
  } finally {
    f.database.close();
  }
});

test("worker identify with an unknown token returns 401 device_token_invalid", async () => {
  const f = fixture();
  try {
    insertDevice(f, { tokenSha256: sha256Hex(RAW_TOKEN) });
    const response = await worker.fetch(
      setupRequest(
        { operation: "identify", machine_binding_sha256: MACHINE_A },
        { headers: { "X-Ordax-Device-Token": "another-device-token-01234567890" } },
      ),
      { DB: f.database },
    );
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { ok: false, error: "device_token_invalid" });
  } finally {
    f.database.close();
  }
});

test("worker enroll without a bearer token returns 401 product_auth_required", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(setupRequest(enrollBody()), {
      DB: f.database,
      ...AUTH_ENV,
    });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { ok: false, error: "product_auth_required" });
  } finally {
    f.database.close();
  }
});

test("worker enroll without product auth configured returns 503 product_auth_unconfigured", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(setupRequest(enrollBody()), { DB: f.database });
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { ok: false, error: "product_auth_unconfigured" });
  } finally {
    f.database.close();
  }
});

test("worker enroll rejects an unknown operation with 400 operation_not_allowed", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(
      setupRequest({ operation: "bogus", machine_binding_sha256: MACHINE_A }),
      { DB: f.database },
    );
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { ok: false, error: "operation_not_allowed" });
  } finally {
    f.database.close();
  }
});

test("worker enroll rejects a malformed machine binding with 400 request_invalid", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(
      setupRequest({ operation: "enroll", machine_binding_sha256: "nope" }),
      { DB: f.database },
    );
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { ok: false, error: "request_invalid" });
  } finally {
    f.database.close();
  }
});

test("worker enroll rejects an invalid kind with 400 request_invalid", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(
      setupRequest(enrollBody({ device_kind: "toaster" })),
      { DB: f.database },
    );
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { ok: false, error: "request_invalid" });
  } finally {
    f.database.close();
  }
});

test("worker device setup rejects GET with 405", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(
      new Request("https://dev.example/v3/device/setup", { method: "GET" }),
      { DB: f.database },
    );
    assert.equal(response.status, 405);
    assert.deepEqual(await response.json(), { ok: false, error: "method_not_allowed" });
  } finally {
    f.database.close();
  }
});

test("worker returns 404 for a path below the device setup route", async () => {
  const f = fixture();
  try {
    const response = await worker.fetch(
      new Request("https://dev.example/v3/device/setup/extra", { method: "POST" }),
      { DB: f.database },
    );
    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { error: "not_found" });
  } finally {
    f.database.close();
  }
});
