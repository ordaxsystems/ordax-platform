import test from "node:test";
import assert from "node:assert/strict";

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  canonicalDeviceHeartbeatDigest,
  parseDesktopInstance,
  canonicalHeartbeatCapabilities,
  canonicalDeviceLeaseSeconds,
  canonicalDeviceActionProgress,
  isProductReportJsonbSafe,
  deviceProjectBindingIntentsResponse,
  deviceProjectBindingConfirmationResponse,
  handleProductDeviceTransport,
  unexpectedProductDeviceTransportFailure,
} from "../cloudflare/src/product_device_transport.ts";
import { createCanonicalProductMcpGateway } from "../cloudflare/src/product_mcp_entry.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, "../cloudflare/src/product_device_transport.ts");
const PRESENCE_CONTRACT = path.resolve(HERE, "../cloudflare/src/product_device_presence_contract.ts");
const fakeEnv = {} as any;

test("device transport is POST-only and rejects unauthenticated device before PostgreSQL", async () => {
  const get = await handleProductDeviceTransport(
    new Request("https://mcp.example/v3/device/transport/heartbeat"), fakeEnv,
  );
  assert.equal(get.status, 405);
  assert.deepEqual(await get.json(), { ok: false, error: "method_not_allowed" });

  const post = await handleProductDeviceTransport(
    new Request("https://mcp.example/v3/device/transport/heartbeat", { method: "POST" }), fakeEnv,
  );
  assert.equal(post.status, 401);
  assert.deepEqual(await post.json(), { ok: false, error: "device_auth_required" });
});

test("unknown device routes do not consume SQL token-verification queries", async () => {
  const authenticatedShape = {
    "x-ordax-device-id": "22222222-2222-4222-8222-222222222222",
    "x-ordax-device-token": "a".repeat(64),
  };
  const unknown = [
    "/v3/device/transport/unknown",
    "/v3/device/transport/heartbeat/unexpected",
    "/v3/device/transport/report/extra",
    "/v3/device/transport/wake/subscribe",
  ];
  for (const urlPath of unknown) {
    const request = new Request("https://mcp.example" + urlPath, {
      method: "POST", headers: authenticatedShape,
    });
    // No POSTGRES binding exists in this env. An attempted SQL verification
    // would return 503; nonexistent routes must return 404 without DB access.
    const result = await handleProductDeviceTransport(request, fakeEnv);
    assert.equal(result.status, 404, urlPath);
    assert.deepEqual(await result.json(), { ok: false, error: "not_found" });
  }
});

test("staged workspace routes preserve auth-first secrecy even while disabled", async () => {
  const variants = [
    {},
    { WORKSPACE_RESOURCE_VERIFIER_ENABLED: "enabled" },
    { WORKSPACE_RESOURCE_ISSUANCE_ENABLED: "enabled" },
  ];
  for (const urlPath of [
    "/workspace-confirm", "/workspace-proof",
    "/project-binding-intents", "/project-binding-confirm",
  ]) {
    for (const flags of variants) {
      const response = await handleProductDeviceTransport(
        new Request("https://mcp.example/v3/device/transport" + urlPath, { method: "POST" }),
        { ...fakeEnv, ...flags },
      );
      assert.equal(response.status, 401, urlPath + JSON.stringify(flags));
      assert.deepEqual(await response.json(), { ok: false, error: "device_auth_required" });
    }
  }
});

test("enabled and recognized device paths always retain PostgreSQL authentication", async () => {
  const recognized = [
    "/heartbeat", "/claim", "/start", "/lease",
    "/orchestrator-read-authorization", "/progress",
    "/report", "/recover-report",
  ];
  const flags = {
    WORKSPACE_RESOURCE_VERIFIER_ENABLED: "enabled",
    WORKSPACE_RESOURCE_ISSUANCE_ENABLED: "enabled",
    OWNER_PROJECT_DEVICE_BINDING_ENABLED: "enabled",
  };
  for (const urlPath of [
    ...recognized, "/workspace-proof", "/workspace-confirm",
    "/project-binding-intents", "/project-binding-confirm",
  ]) {
    const response = await handleProductDeviceTransport(
      new Request("https://mcp.example/v3/device/transport" + urlPath, { method: "POST" }),
      { ...fakeEnv, ...flags },
    );
    assert.equal(response.status, 401, urlPath);
    assert.deepEqual(await response.json(), { ok: false, error: "device_auth_required" });
  }
  const wake = await handleProductDeviceTransport(
    new Request("https://mcp.example/v3/device/transport/wake"), fakeEnv,
  );
  assert.equal(wake.status, 401, "WebSocket subscriptions still require SQL device authentication");
  const wrongMethod = await handleProductDeviceTransport(
    new Request("https://mcp.example/v3/device/transport/wake", { method: "POST" }), fakeEnv,
  );
  assert.equal(wrongMethod.status, 405);
  const otherGet = await handleProductDeviceTransport(
    new Request("https://mcp.example/v3/device/transport/unknown"), fakeEnv,
  );
  assert.equal(otherGet.status, 405, "preserve existing method precedence");
});

test("canonical MCP gateway mounts device transport without exposing another MCP tool", async () => {
  const gateway = createCanonicalProductMcpGateway(fakeEnv, {
    session: async () => Response.json({ ok: false }, { status: 401 }),
    targets: async () => Response.json({ ok: false }, { status: 401 }),
    getAction: async () => Response.json({ ok: false }, { status: 401 }),
  } as any, async () => new Response("{}", { status: 503 }));
  const response = await gateway(new Request(
    "https://mcp.example/v3/device/transport/claim", { method: "POST" },
  ));
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { ok: false, error: "device_auth_required" });
});

test("unknown runtime failures are HTTP 500, not disguised database HTTP 503", async () => {
  const calls: string[] = [];
  const saved=console.error;
  console.error=(...args:unknown[])=>{calls.push(args.map(String).join(" "));};
  try {
    const result=unexpectedProductDeviceTransportFailure(
      new ReferenceError("secret_token=do_not_log"),"execution","start",
    );
    assert.equal(result.status,500);
    assert.deepEqual(await result.json(),{
      ok:false,error:"product_transport_internal_failure",
    });
    assert.equal(result.headers.get("cache-control"),"no-store");
    assert.deepEqual(JSON.parse(calls[0]),{
      event:"product_device_transport_internal_failure",
      phase:"execution",operation:"start",kind:"reference_error",
    });
    assert.doesNotMatch(calls.join(" "),/do_not_log|secret_token|stack|message/);
    const auth=unexpectedProductDeviceTransportFailure(
      new TypeError("client authentication details"),"authentication","../../secret",
    );
    assert.equal(auth.status,500);
    assert.deepEqual(JSON.parse(calls[1]),{
      event:"product_device_transport_internal_failure",
      phase:"authentication",operation:"unknown",kind:"type_error",
    });
    assert.doesNotMatch(calls.join(" "),/client authentication details/);
  } finally {
    console.error=saved;
  }
});

test("all awaited bare Product transport calls resolve to a local binding or named import", () => {
  const source=fs.readFileSync(SRC,"utf8");
  const unresolved=(input:string)=>{
    const imports=[...input.matchAll(/import\s*{([^}]+)}\s*from\s*["'][^"']+["']/gs)]
      .flatMap(m=>m[1].split(",").map(x=>x.trim().replace(/^type\s+/,"")
        .split(/\s+as\s+/).at(-1))).filter(Boolean);
    const declarations=[...input.matchAll(/\b(?:async\s+)?function\s+([A-Za-z_$]\w*)\s*\(/g)]
      .map(m=>m[1]);
    const localVariables=[...input.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*(?:=|:)/g)]
      .map(m=>m[1]);
    const known=new Set([...imports,...declarations,...localVariables,"fetch"]);
    return [...new Set([...input.matchAll(/\bawait\s+([A-Za-z_$]\w*)\s*\(/g)]
      .map(m=>m[1]).filter(name=>!known.has(name)))].sort();
  };
  assert.deepEqual(unresolved(source),[],
    "a missing function import must fail CI before the Worker can deploy");
  const broken=source.replace(/  startProductActionAuthenticated,\r?\n/,"");
  assert.notEqual(broken,source,"mutation example must remove an actual imported symbol");
  assert.deepEqual(unresolved(broken),["startProductActionAuthenticated"],
    "regression test must detect the same undeclared import pattern as PR #427");
});

test("device transport source has no D1, operator bearer, websocket queue, pairing or remote artifact authority", () => {
  const source = fs.readFileSync(SRC, "utf8");
  for (const forbidden of [
    "D1Database", "env.DB", "ORDAX_OPERATOR_TOKEN", "operatorAuthorized",
    "WebSocket", "pairing_secret", "/v3/artifacts/", "R2Bucket",
  ]) assert.equal(source.includes(forbidden), false, forbidden);
  for (const required of [
    "authenticateProductDevice", "recordProductHeartbeatAuthenticated", "claimProductActionAuthenticated",
    "startProductActionAuthenticated", "renewProductActionLeaseAuthenticated", "progressProductActionAuthenticated",
    "reportProductAction", "result_canonical_b64",
  ]) assert.equal(source.includes(required), true, required);
});

test("start uses an imported, single atomic SQL RPC instead of a missing binder", () => {
  const migration = fs.readFileSync(path.resolve(HERE,
    "../supabase/migrations/20261121004000_product_atomic_action_start_v1.sql"), "utf8");
  const store = fs.readFileSync(path.resolve(HERE,
    "../cloudflare/src/product_postgres_store.ts"), "utf8");
  const source = fs.readFileSync(SRC, "utf8");
  const handler = source.split("async function startAuthenticated(")[1]?.split("\nasync function lease(")[0];
  assert.ok(handler);
  assert.match(handler, /await startProductActionAuthenticated\(env/);
  assert.match(handler, /runtimeKind:\s*provenance\?\.runtimeKind\s*\?\?\s*null/);
  assert.match(handler, /agentVersion:\s*provenance\?\.agentVersion\s*\?\?\s*null/);
  assert.doesNotMatch(source, /bindProductActionRuntimeProvenance/);
  assert.match(store, /callRpc<JsonObject>\(env, "ordax_authenticated_start_product_action_v1"/);
  assert.doesNotMatch(store, /ordax_start_product_action_v1: \{/);
  assert.doesNotMatch(store, /ordax_bind_product_action_runtime_provenance_v1: \{/);
  const authenticatedMigration = fs.readFileSync(path.resolve(HERE,
    "../supabase/migrations/20261121041000_product_authenticated_start_v1.sql"), "utf8");
  assert.match(authenticatedMigration, /public\.ordax_authenticate_product_device_v1\(/);
  assert.match(authenticatedMigration, /public\.ordax_start_product_action_atomic_v1\(/);
  assert.match(authenticatedMigration, /to ordax_edge_executor;/);
  assert.match(migration, /public\.ordax_start_product_action_v1\(/);
  assert.match(migration, /public\.ordax_bind_product_action_runtime_provenance_v1\(/);
  assert.match(migration, /exception when sqlstate 'P4103'/);
  assert.match(migration, /to ordax_edge_executor;/);
});

test("terminal report and Runtime provenance commit in one PostgreSQL transaction", () => {
  const migration = fs.readFileSync(path.resolve(HERE,
    "../supabase/migrations/20261121001500_product_atomic_terminal_report_v1.sql"), "utf8");
  const store = fs.readFileSync(path.resolve(HERE,
    "../cloudflare/src/product_postgres_store.ts"), "utf8");
  const source = fs.readFileSync(SRC, "utf8");
  assert.match(migration, /create or replace function public\.ordax_report_product_action_atomic_v1\(/i);
  assert.match(migration, /public\.ordax_report_product_action_v1\(/);
  assert.match(migration, /public\.ordax_bind_product_action_runtime_provenance_v1\(/);
  assert.match(migration, /exception when sqlstate 'P4101'/);
  assert.match(migration, /grant execute on function public\.ordax_report_product_action_atomic_v1\([\s\S]*?to ordax_edge_executor;/);
  assert.match(migration, /revoke all on function public\.ordax_report_product_action_atomic_v1\([\s\S]*?from public, anon, authenticated, service_role, ordax_edge_executor;/);
  const authenticated = fs.readFileSync(path.resolve(HERE,
    "../supabase/migrations/20261121070000_product_authenticated_report_v1.sql"), "utf8");
  assert.match(authenticated, /public\.ordax_authenticate_product_device_v1\(/);
  assert.match(authenticated, /public\.ordax_report_product_action_atomic_v1\(/);
  assert.match(store, /ordax_authenticated_report_product_action_v1: \{/);
  assert.match(store, /callRpc<JsonObject>\(env, "ordax_authenticated_report_product_action_v1"/);
  assert.match(source, /runtimeKind: provenance\?\.runtimeKind \?\? null/);
  assert.match(source, /agentVersion: provenance\?\.agentVersion \?\? null/);
  const terminalReportOnly = source.split("async function report(")[1]?.split("\n\nfunction exactKeys")[0];
  assert.ok(terminalReportOnly, "terminal report handler must remain present");
  assert.doesNotMatch(terminalReportOnly, /await bindProductActionRuntimeProvenance\(/);
  assert.match(terminalReportOnly, /await reportProductActionAuthenticated\(env/);
  assert.match(terminalReportOnly, /tokenSha256: await sha256Hex\(credentials.rawToken\)/);
  assert.match(terminalReportOnly, /const auth = await authenticateDeviceRequest\(request, env\)/);
  assert.match(terminalReportOnly, /invalid_device_token.*401/);
});

test("Device heartbeat performs one authenticated atomic SQL RPC", () => {
  const source = fs.readFileSync(SRC, "utf8");
  const store = fs.readFileSync(path.resolve(HERE,
    "../cloudflare/src/product_postgres_store.ts"), "utf8");
  const atomic = fs.readFileSync(path.resolve(HERE,
    "../supabase/migrations/20261121002500_product_atomic_heartbeat_v1.sql"), "utf8");
  const authenticated = fs.readFileSync(path.resolve(HERE,
    "../supabase/migrations/20261121034000_product_authenticated_heartbeat_v1.sql"), "utf8");
  const heartbeatSource = source.split("async function heartbeatAuthenticated(")[1]?.split("\n\n/**")[0];
  assert.ok(heartbeatSource);
  assert.match(heartbeatSource, /await recordProductHeartbeatAuthenticated\(env/);
  assert.match(heartbeatSource, /tokenSha256: await sha256Hex\(credentials.rawToken\)/);
  assert.match(heartbeatSource, /const auth = await authenticateDeviceRequest\(request, env\)/,
    "invalid payloads must still authenticate before HTTP 400");
  assert.doesNotMatch(heartbeatSource,
    /await recordProductHeartbeat\(|await recordProductPresence\(|await recordProductCapacity\(/);
  assert.match(store, /ordax_authenticated_product_heartbeat_v1/);
  assert.match(store, /callRpc<\{ok: boolean; recorded\?: boolean; error\?: string\}>\(/);
  assert.match(authenticated, /public\.ordax_authenticate_product_device_v1\(/);
  assert.match(authenticated, /return public\.ordax_record_product_heartbeat_v1\(/);
  assert.match(authenticated, /to ordax_edge_executor;/);
  assert.match(atomic, /public\.ordax_record_product_presence_v1\(/);
  assert.match(atomic, /public\.ordax_record_product_capacity_v1\(/);
  assert.match(atomic, /exception when sqlstate 'P4102'/);
});


test("all heartbeat SQL paths use one canonical superset signature", () => {
  const store = fs.readFileSync(path.resolve(HERE,
    "../cloudflare/src/product_postgres_store.ts"), "utf8");
  const rpcNames = [
    "ordax_record_product_presence_v1",
    "ordax_record_product_heartbeat_v1",
    "ordax_authenticated_product_heartbeat_v1",
    "ordax_authenticated_product_heartbeat_v2",
  ];
  const metadataKeys = [
    '"p_instance_id"', '"p_catalog_digest"',
    '"p_desktop_session_account_authenticated"', '"p_desktop_session_pin_unlocked"',
    '"p_desktop_session_subject_fingerprint"', '"p_desktop_session_attested_at"',
  ];
  for (const name of rpcNames) {
    const block = store.split("  " + name + ": {")[1]?.split("\n  },")[0];
    assert.ok(block, name + " RPC spec must exist");
    for (const key of metadataKeys) assert.ok(block.includes(key), name + " lacks " + key);
    const castsLine = block.split("\n").find(line => line.trim().startsWith("casts:"));
    assert.ok(castsLine, name + " casts must exist");
    assert.ok(castsLine.trim().endsWith(
      '"uuid", "text", "boolean", "boolean", "text", "timestamptz"],',
    ), name + " must bind the full metadata superset in canonical type order");
  }
  const explicitNullPayloads = store.match(
    /p_instance_id:\s*null,\s*p_catalog_digest:\s*null,\s*p_desktop_session_account_authenticated:\s*null,\s*p_desktop_session_pin_unlocked:\s*null,\s*p_desktop_session_subject_fingerprint:\s*null,\s*p_desktop_session_attested_at:\s*null/g,
  ) ?? [];
  assert.equal(explicitNullPayloads.length, 1,
    "non-authenticated internal paths must explicitly bind optional metadata as null");
  const authenticated = store.split("export async function recordProductHeartbeatAuthenticated(")[1]
    ?.split("\nexport async function recordProductHeartbeat(")[0];
  assert.ok(authenticated);
  assert.ok(authenticated.includes("instanceId?: string | null"));
  assert.ok(authenticated.includes("catalogDigest?: string | null"));
  assert.ok(authenticated.includes("desktopSession?: DesktopSessionAttestation | null"));
  assert.ok(authenticated.includes("p_instance_id: input.instanceId ?? null"));
  assert.ok(authenticated.includes("p_desktop_session_account_authenticated: input.desktopSession?.accountAuthenticated ?? null"));
});

test("heartbeat keeps one canonical digest and sends a bounded registry only on change", () => {
  const source = fs.readFileSync(SRC, "utf8");
  const contract = fs.readFileSync(PRESENCE_CONTRACT, "utf8");
  assert.equal(contract.includes('body.capabilities_digest'), true);
  assert.equal(source.includes('readBoundedJsonObject(request, 196 * 1024)'), true);
  assert.equal(source.includes('canonicalHeartbeatCapabilities(body.capabilities)'), true);
  assert.equal(source.includes('LEGACY_HEARTBEAT_MAX_CAPABILITIES'), false);
  assert.equal(source.includes('LEGACY_HEARTBEAT_MAX_NAME_CODEPOINTS'), false);
  assert.equal(source.includes('capabilityDigest,'), true);
  assert.equal(source.includes('capabilities: values'), false);
  assert.equal(source.includes('env.DB'), false);
});

test("canonical heartbeat accepts only digest-based Native and desktop payloads", () => {
  const digest = "ab".repeat(32);
  assert.equal(canonicalDeviceHeartbeatDigest({
    status: "online", agent_version: "1.31.0", capabilities_digest: digest,
  }), digest);
  assert.equal(canonicalDeviceHeartbeatDigest({
    status: "busy", agent_version: "1.31.0", runtime_kind: "ordax-os",
    capabilities_digest: digest.toUpperCase(),
  }), digest);
});

test("Desktop heartbeat metadata allowlist and instance pair reject partial or malformed identity", () => {
  const digest = "ab".repeat(32);
  const instance = "11111111-1111-4111-8111-111111111111";
  assert.deepEqual(parseDesktopInstance({}), { instanceId: null, catalogDigest: null });
  assert.deepEqual(parseDesktopInstance({ instance_id: null, catalog_digest: null }), {
    instanceId: null, catalogDigest: null,
  });
  assert.deepEqual(parseDesktopInstance({ instance_id: instance, catalog_digest: digest }), {
    instanceId: instance, catalogDigest: digest,
  });
  assert.equal(parseDesktopInstance({ instance_id: instance }), null);
  assert.equal(parseDesktopInstance({ catalog_digest: digest }), null);
  assert.equal(parseDesktopInstance({ instance_id: "bad", catalog_digest: digest }), null);
  assert.equal(parseDesktopInstance({ instance_id: instance, catalog_digest: "A".repeat(64) }), null);

  const session = {
    account_authenticated: true,
    pin_unlocked: false,
    subject_fingerprint: "c".repeat(64),
    attested_at: new Date().toISOString(),
  };
  assert.equal(canonicalDeviceHeartbeatDigest({
    status: "online", agent_version: "1.31.0", capabilities_digest: digest,
    instance_id: instance, catalog_digest: digest, desktop_session: session,
  }), digest);
  assert.equal(canonicalDeviceHeartbeatDigest({
    status: "online", agent_version: "1.31.0", capabilities_digest: digest,
    desktop_session: session, unexpected_authority: true,
  }), null);
});

test("unauthenticated capability arrays and forged authority fields fail closed", () => {
  const digest = "a".repeat(64);
  const variants = [
    {},
    { status: "online", agent_version: "1.30.3", capabilities: ["a", "b"] },
    { capabilities: [] },
    { capabilities_digest: "x" },
    { capabilities_digest: 5 },
    { capabilities_digest: [] },
    { capabilities_digest: digest, device_id: "spoof" },
    { capabilities_digest: digest, owner_user_id: "spoof" },
    { capabilities_digest: digest, grant: { allow: true } },
    { capabilities_digest: digest, runtime_kind: "desktop-agent", extra: true },
  ];
  for (const body of variants) {
    assert.equal(canonicalDeviceHeartbeatDigest(body), null, JSON.stringify(body).slice(0, 150));
  }
  assert.deepEqual(canonicalHeartbeatCapabilities(["agent.status","ordax.surface.status"]),
    ["agent.status","ordax.surface.status"]);
  for (const malformed of [[],["z","a"],["agent.status","agent.status"],
      ["computer.windows",null],["bad control"],"no-array"]) {
    assert.equal(canonicalHeartbeatCapabilities(malformed),null);
  }
  // A digest without matching canonical names is rejected by the device
  // transport BEFORE the authenticated SQL heartbeat.
  assert.match(fs.readFileSync(SRC, "utf8"), /sha256Hex\(JSON\.stringify\(actions\)\) !== capabilityDigest/);
});
test("PostgreSQL report JSONB rejects NUL recursively without rejecting text escaped for display", () => {
  const nul = String.fromCharCode(0);
  assert.equal(isProductReportJsonbSafe({ ok: true, data: { stdout: "line" + nul + "tail" } }), false);
  assert.equal(isProductReportJsonbSafe({ nested: [{ [nul]: "value" }] }), false);
  assert.equal(isProductReportJsonbSafe({ nested: [null, "safe", "\\u0000"] }), true);
  assert.equal(isProductReportJsonbSafe({ stdout: "C:\\\\Users\\\\Work" }), true);
});

test("device claim and lease use one strict numeric duration contract without JSON coercion", () => {
  assert.equal(canonicalDeviceLeaseSeconds(undefined), 120, "omitted duration retains canonical default");
  for (const [input, expected] of [[30, 30], [120, 120], [300, 300]] as const) {
    assert.equal(canonicalDeviceLeaseSeconds(input), expected);
  }
  for (const input of [null, "", "120", "300", "0", false, true, {}, [], [120],
    0, 29, 301, -1, 30.5, Infinity, -Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(canonicalDeviceLeaseSeconds(input), null,
      "malformed claim/lease value must fail before PostgreSQL: " + JSON.stringify(input));
  }
  const source = fs.readFileSync(SRC, "utf8");
  assert.equal((source.match(/canonicalDeviceLeaseSeconds\(body!?\.lease_seconds\)/g) ?? []).length, 2,
    "claim and renew must share one numeric parser instead of copy/pasted coercions");
  assert.doesNotMatch(source, /Number\(body!?\.lease_seconds\)/);
});

test("device progress rejects malformed percentages and messages instead of recording forged telemetry", () => {
  assert.deepEqual(canonicalDeviceActionProgress({
    stage: " building ", message: "Compiling", progress_percent: 0,
  }), { stage: "building", message: "Compiling", percent: 0 });
  assert.deepEqual(canonicalDeviceActionProgress({
    stage: "running", message: null, progress_percent: 100,
  }), { stage: "running", message: null, percent: 100 });
  assert.deepEqual(canonicalDeviceActionProgress({ stage: "running" }),
    { stage: "running", message: null, percent: null },
    "omitted optional telemetry remains absent, never silently zero");
  for (const malformed of [
    null, {}, { stage: "" }, { stage: " " }, { stage: "x".repeat(97) },
    ...[true, false, "1", "", {}, [], [12], 101, -1, 0.5, Infinity, NaN].map(value =>
      ({ stage: "running", progress_percent: value })),
    ...[true, false, 123, 0, {}, [], ["message"], "x".repeat(513)].map(value =>
      ({ stage: "running", message: value })),
  ]) {
    assert.equal(canonicalDeviceActionProgress(malformed as any), null,
      "malformed progress must not be written: " + JSON.stringify(malformed).slice(0, 180));
  }
  const source = fs.readFileSync(SRC, "utf8");
  assert.match(source, /const progress = canonicalDeviceActionProgress\(body\)/);
  assert.doesNotMatch(source, /Number\(body\.progress_percent\)|String\(body\.message\)/);
});


test("Project binding intent projection exposes only bounded Device-local coordination state", () => {
  const device = "22222222-2222-4222-8222-222222222222";
  const intent = "55555555-5555-4555-8555-555555555555";
  const project = "44444444-4444-4444-8444-444444444444";
  const space = "33333333-3333-4333-8333-333333333333";
  const raw = {
    ok: true,
    device_id: device,
    intents: [{
      intent_id: intent,
      project_id: project,
      space_id: space,
      repository_full_name: "OrdaXSystems/OrdaX-Platform",
      expires_at: "2026-11-14T00:00:00.000Z",
      owner_user_id: "drop",
      installation_id: "drop",
      repository_id: "drop",
      allowed_capabilities: ["drop"],
    }],
  };
  assert.deepEqual(deviceProjectBindingIntentsResponse(raw, device), {
    ok: true,
    schema: "ordax.device-project-binding-intents/1",
    device_id: device,
    intents: [{
      intent_id: intent,
      project_id: project,
      space_id: space,
      repository_full_name: "ordaxsystems/ordax-platform",
      expires_at: "2026-11-14T00:00:00.000Z",
    }],
  });
  for (const invalid of [
    { ...raw, device_id: space },
    { ...raw, intents: [{ ...raw.intents[0], intent_id: "bad" }] },
    { ...raw, intents: [{ ...raw.intents[0], repository_full_name: "bad path/repo/x" }] },
    { ...raw, intents: Array.from({ length: 17 }, () => raw.intents[0]) },
    { ...raw, intents: [raw.intents[0], raw.intents[0]] },
  ]) {
    assert.throws(() => deviceProjectBindingIntentsResponse(invalid as any, device),
      /product_postgres_invalid_response/);
  }
});

test("Project binding confirmation projection cannot manufacture grants or local paths", () => {
  const device = "22222222-2222-4222-8222-222222222222";
  const intent = "55555555-5555-4555-8555-555555555555";
  const raw = {
    ok: true,
    binding_id: "66666666-6666-4666-8666-666666666666",
    project_id: "44444444-4444-4444-8444-444444444444",
    space_id: "33333333-3333-4333-8333-333333333333",
    device_id: device,
    state: "active",
    next_state: "ready_without_grants",
    local_project_ref: "drop",
    allowed_capabilities: ["drop"],
    grant_id: "drop",
  };
  const result = deviceProjectBindingConfirmationResponse(raw, device, intent);
  assert.deepEqual(result, {
    ok: true,
    schema: "ordax.device-project-binding-confirmed/1",
    intent_id: intent,
    binding_id: raw.binding_id,
    project_id: raw.project_id,
    space_id: raw.space_id,
    device_id: device,
    state: "active",
    next_state: "ready_without_grants",
  });
  assert.equal("local_project_ref" in result, false);
  assert.equal("allowed_capabilities" in result, false);
  assert.equal("grant_id" in result, false);
  assert.equal("grant_profile" in result, false);

  for (const error of [
    "project_device_binding_confirmation_invalid",
    "project_device_binding_intent_not_active",
    "project_device_binding_authority_changed",
    "github_repository_changed",
    "project_device_binding_conflict",
  ]) {
    assert.deepEqual(deviceProjectBindingConfirmationResponse(
      { ok: false, error }, device, intent,
    ), { ok: false, error });
  }
});

test("Project binding transport is independently gated and accepts only opaque project-N refs", () => {
  const source = fs.readFileSync(SRC, "utf8");
  assert.match(source, /OWNER_PROJECT_DEVICE_BINDING_ENABLED/);
  assert.match(source, /LOCAL_PROJECT_REF_RE = \/\^project-\[1-9\]\[0-9\]\*\$\//);
  assert.match(source, /project-binding-intents/);
  assert.match(source, /project-binding-confirm/);
  assert.match(source, /exactKeys\(body, \["intent_id", "local_project_ref", "confirm"\]\)/);
  assert.match(source, /body\.confirm !== "bind_local_project"/);
  assert.doesNotMatch(source, /local_project_path|workspace_path|repository_id.*project-binding-confirm/);
});

test("heartbeat digest accepts Desktop instance identity keys", () => {
  const digest = "ab".repeat(32);
  const instance = "11111111-1111-4111-8111-111111111111";
  assert.equal(canonicalDeviceHeartbeatDigest({
    status: "online", agent_version: "1.31.0", capabilities_digest: digest,
    instance_id: instance, catalog_digest: digest,
  }), digest);
  assert.equal(canonicalDeviceHeartbeatDigest({
    status: "online", capabilities_digest: digest,
    instance_id: instance, catalog_digest: digest, forged: true,
  }), null);
});

test("Desktop instance identity parses only as a complete, well-formed pair", () => {
  const digest = "ab".repeat(32);
  const instance = "11111111-1111-4111-8111-111111111111";
  assert.deepEqual(parseDesktopInstance({}), { instanceId: null, catalogDigest: null });
  assert.deepEqual(parseDesktopInstance({ instance_id: instance, catalog_digest: digest }),
    { instanceId: instance, catalogDigest: digest });
  // Canonical contract (#479): the catalog digest is strict lowercase hex;
  // an uppercase digest is malformed, never normalized.
  assert.equal(parseDesktopInstance({ instance_id: instance.toUpperCase(), catalog_digest: digest.toUpperCase() }), null);
  for (const body of [
    { instance_id: instance },
    { catalog_digest: digest },
    { instance_id: "not-a-uuid", catalog_digest: digest },
    { instance_id: instance, catalog_digest: "zz" },
    { instance_id: 5, catalog_digest: digest },
  ]) {
    assert.equal(parseDesktopInstance(body), null, JSON.stringify(body).slice(0, 120));
  }
});
