import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  claimProductActionD1,
  startProductActionD1,
  renewProductActionLeaseD1,
  progressProductActionD1,
  reportProductActionD1,
} from "../cloudflare/src/product_d1_action_store.ts";

type StatementCall = { sql: string; values: unknown[] };
class MockStatement {
  values: unknown[] = [];
  private db: MockD1;
  readonly sql: string;
  constructor(db: MockD1, sql: string) {
    this.db = db;
    this.sql = sql;
  }
  bind(...values: unknown[]) { this.values = values; return this; }
  async first<T>() {
    this.db.firstCalls.push({ sql: this.sql, values: this.values });
    return (this.db.firstResults.shift() ?? null) as T | null;
  }
  async run() {
    this.db.runCalls.push({ sql: this.sql, values: this.values });
    return this.db.runResult;
  }
}
class MockD1 {
  prepared: StatementCall[] = [];
  firstCalls: StatementCall[] = [];
  runCalls: StatementCall[] = [];
  batches: StatementCall[][] = [];
  firstResults: unknown[] = [];
  batchResult: any[] = [];
  runResult: any = { meta: { changes: 1 } };
  prepare(sql: string) {
    this.prepared.push({ sql, values: [] });
    return new MockStatement(this, sql) as any;
  }
  async batch(statements: MockStatement[]) {
    this.batches.push(statements.map(s => ({ sql: s.sql, values: s.values })));
    return this.batchResult;
  }
}
const uuid = () => randomUUID();
const sha256 = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");
const deviceId = uuid();
const tokenSha256 = "a".repeat(64);
const agentInstanceId = uuid();
const context = {
  requestId: uuid(),
  effectId: uuid(),
  attemptId: uuid(),
  leaseId: uuid(),
  executionEpoch: 7,
  agentInstanceId,
  bootId: "desktop-boot-20261210",
};
const provenance = { runtimeKind: "desktop-agent" as const, agentVersion: "1.40.0" };

function claimJob() {
  return {
    request_id: uuid(),
    device_id: deviceId,
    project_id: null,
    capability: "computer.windows",
    payload_json: "{\"operation\":\"inspect\"}",
    payload_sha256: "b".repeat(64),
    effect_id: uuid(),
    attempt_id: uuid(),
    lease_id: uuid(),
    execution_epoch: 8,
    agent_instance_id: agentInstanceId,
    boot_id: "desktop-boot-20261210",
    lease_expires_at_ms: Date.now() + 120000,
  };
}
function authorizedDb() {
  const db = new MockD1();
  db.firstResults = [{ ok: 1 }];
  return db;
}

test("claim cleanup, live grant revalidation, capacity and fencing run in one D1 batch", async () => {
  const db = authorizedDb();
  const job = claimJob();
  db.batchResult = [{}, {}, {}, {}, {}, {}, { results: [job] }];
  const result = await claimProductActionD1(db as any, {
    deviceId, tokenSha256, agentInstanceId, bootId: "desktop-boot-20261210", leaseSeconds: 120,
  });
  assert.equal(result.ok, true);
  if (!result.ok || !result.job) throw new Error("expected a claimed job");
  assert.equal(result.job.request_id, job.request_id);
  assert.deepEqual(result.job.payload, { operation: "inspect" });
  assert.equal(db.batches.length, 1);
  assert.equal(db.batches[0].length, 7);

  const cleanupAndClaim = db.batches[0].map(call => call.sql).join("\n");
  for (const required of [
    "action_authority_revoked",
    "execution_outcome_unconfirmed",
    "product_remote_grant_groups",
    "product_remote_grant_capabilities",
    "product_client_consents",
    "json_each",
    "access_mode='execute'",
    "execution_epoch=execution_epoch+1",
    "product_device_presence",
    "last_seen_at_ms>?",
    "remote_capacity_reported_at_ms>?",
    "status='running'",
  ]) assert.ok(cleanupAndClaim.includes(required), "missing SQL authority: " + required);
  assert.equal(db.batches[0][5].values.length, 17);
});

test("claim rejects malformed identity and never touches D1", async () => {
  const db = new MockD1();
  const result = await claimProductActionD1(db as any, {
    deviceId, tokenSha256, agentInstanceId, bootId: "short", leaseSeconds: 10,
  });
  assert.deepEqual(result, { ok: false, error: "claim_invalid" });
  assert.equal(db.prepared.length, 0);
  assert.equal(db.batches.length, 0);
});

test("start keeps the full execution fence, grant and runtime provenance", async () => {
  const db = authorizedDb();
  db.firstResults.push({ request_id: context.requestId });
  const result = await startProductActionD1(db as any, {
    deviceId, tokenSha256, context, ...provenance,
  });
  assert.deepEqual(result, { ok: true });
  const call = db.runCalls[0];
  for (const required of [
    "request_id=?",
    "effect_id=?",
    "attempt_id=?",
    "lease_id=?",
    "execution_epoch=?",
    "agent_instance_id=?",
    "boot_id=?",
    "lease_expires_at_ms>=?",
    "report_id IS NULL",
    "product_remote_grant_groups",
    "execution_runtime_kind=?",
    "token_sha256=?",
  ]) assert.ok(call.sql.includes(required), "missing start fence: " + required);
  assert.ok(call.values.includes(tokenSha256));
});

test("lease renewal revalidates the grant and exact fence without changing attempt identity", async () => {
  const db = authorizedDb();
  const leaseExpiry = Date.now() + 180000;
  const result = await renewProductActionLeaseD1(db as any, {
    deviceId, tokenSha256, context, leaseSeconds: 180,
  });
  assert.equal(result.ok, true);
  if (!result.ok) throw new Error("expected lease renewal");
  const call = db.runCalls[0];
  assert.equal(result.lease_expires_at, new Date(Number(call.values[0])).toISOString());
  for (const required of [
    "effect_id=?",
    "attempt_id=?",
    "lease_id=?",
    "execution_epoch=?",
    "agent_instance_id=?",
    "boot_id=?",
    "product_remote_grant_groups",
    "report_id IS NULL",
    "token_sha256=?",
  ]) assert.ok(call.sql.includes(required), "missing lease fence: " + required);
  assert.ok(!call.sql.includes("lease_expires_at_ms>=?"),
    "renewal keeps the source contract's ability to recover an expired, unreclaimed lease");
});

test("progress is accepted only for the exact active attempt and cannot bypass device authentication", async () => {
  const db = authorizedDb();
  const result = await progressProductActionD1(db as any, {
    deviceId, tokenSha256, context, stage: "working", message: "step 1", progressPercent: 10,
  });
  assert.deepEqual(result, { ok: true });
  const call = db.runCalls[0];
  for (const required of [
    "INSERT INTO product_action_events",
    "attempt_id=?",
    "lease_id=?",
    "execution_epoch=?",
    "agent_instance_id=?",
    "boot_id=?",
    "status IN ('leased','running')",
    "report_id IS NULL",
    "token_sha256=?",
  ]) assert.ok(call.sql.includes(required), "missing progress fence: " + required);
});

test("terminal report writes receipt and audit atomically and remains retryable", async () => {
  const db = authorizedDb();
  db.batchResult = [{ meta: { changes: 1 } }, {}, {}];
  const result = await reportProductActionD1(db as any, {
    deviceId, tokenSha256, context, ...provenance,
    reportId: uuid(),
    status: "succeeded",
    resultJsonCanonical: JSON.stringify({ nested: { value: 1 }, ok: true }),
    resultSha256: sha256(JSON.stringify({ nested: { value: 1 }, ok: true })),
    errorCode: null,
  });
  assert.deepEqual(result, { ok: true, replayed: false, status: "succeeded" });
  assert.equal(db.batches.length, 1);
  assert.equal(db.batches[0].length, 3);
  const sql = db.batches[0].map(call => call.sql).join("\n");
  assert.ok(sql.includes("terminal_report_committed"));
  assert.ok(sql.includes("report_id IS NULL"));
  assert.ok(sql.includes("execution_epoch=?"));
  assert.ok(sql.includes("result_sha256=?"));
  assert.ok(sql.includes("NOT EXISTS"));
  assert.ok(db.batches[0][0].values.includes(tokenSha256));
});

test("report rejects NUL-bearing JSON before making a D1 call", async () => {
  const db = new MockD1();
  const result = await reportProductActionD1(db as any, {
    deviceId, tokenSha256, context, runtimeKind: null, agentVersion: null,
    reportId: uuid(), status: "failed",
    resultJsonCanonical: JSON.stringify({ error: "bad\u0000result" }),
    resultSha256: sha256(JSON.stringify({ error: "bad\u0000result" })), errorCode: null,
  });
  assert.deepEqual(result, { ok: false, error: "report_invalid" });
  assert.equal(db.prepared.length, 0);
});

test("report accepts an exact terminal replay and rejects conflicting terminal receipts", async () => {
  const exactResult = { ok: true, value: 2 };
  const reportId = uuid();
  const base = {
    deviceId, tokenSha256, context, runtimeKind: null, agentVersion: null,
    reportId, status: "succeeded" as const,
    resultJsonCanonical: JSON.stringify(exactResult),
    resultSha256: sha256(JSON.stringify(exactResult)), errorCode: null,
  };
  const replayDb = authorizedDb();
  replayDb.batchResult = [{ meta: { changes: 0 } }, {}, { results: [{
    status: "succeeded", report_id: reportId, result_json: "{\"ok\":true,\"value\":2}",
    result_sha256: sha256(JSON.stringify(exactResult)), error_code: null,
    execution_runtime_kind: null, execution_agent_version: null,
  }] }];
  const replay = await reportProductActionD1(replayDb as any, base);
  assert.deepEqual(replay, { ok: true, replayed: true, status: "succeeded" });

  const conflictDb = authorizedDb();
  conflictDb.batchResult = [{ meta: { changes: 0 } }, {}, { results: [{
    status: "failed", report_id: reportId, result_json: "{\"ok\":true,\"value\":2}",
    result_sha256: sha256(JSON.stringify(exactResult)), error_code: null,
    execution_runtime_kind: null, execution_agent_version: null,
  }] }];
  const conflict = await reportProductActionD1(conflictDb as any, base);
  assert.deepEqual(conflict, { ok: false, error: "terminal_report_conflict" });
});
