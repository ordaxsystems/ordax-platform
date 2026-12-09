import assert from "node:assert/strict";
import test from "node:test";
import { handleOrdaxMcp } from "../cloudflare/src/mcp_http.ts";
import {
  createSystemContextActionRouter,
  selectSystemContextTarget,
  planSystemContextSections,
  extractSystemContextSection,
  SYSTEM_CONTEXT_MAX_REPOSITORIES,
} from "../cloudflare/src/product_mcp_system_context.ts";

const DEVICE_ID = "14cef8f4-3c06-4b1b-9e3a-42c74ef7dec5";
const SECOND_DEVICE_ID = "22222222-2222-4222-8222-222222222222";
const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const CLIENT_ID = "33333333-3333-4333-8333-333333333333";
const REQUEST_IDS = {
  metrics: "44444444-4444-4444-8444-444444444444",
  catalog: "55555555-5555-4555-8555-555555555555",
  projects: "66666666-6666-4666-8666-666666666666",
};
const EFFECT_ID = "77777777-7777-4777-8777-777777777777";

function grantGroup(profileKey: string, capabilities: string[], extra: Record<string, unknown> = {}) {
  return {
    grant_group_id: "internal",
    profile_key: profileKey,
    space_id: null,
    project_id: null,
    valid_until: null,
    capabilities: capabilities.map((capability) => ({ capability, access_mode: "read" })),
    ...extra,
  };
}

function rawTarget(overrides: Record<string, unknown> = {}) {
  return {
    device_id: DEVICE_ID,
    device_name: "DESKTOP-4UFL03B",
    online: true,
    last_seen_at: "2026-12-09T10:00:00.000Z",
    device_kind: "desktop",
    channel: "development",
    client_connected: false,
    runtime_kind: "desktop-agent",
    agent_version: "1.32.0",
    instance_id: "207ca1e5-e4a2-4641-941f-ea8d94ffd634",
    catalog_digest: "9dc66cfd11a05ba64258c1dc7a2b2268414ebdb01ef1f7da4051e9255d69240a",
    desktop_session: {
      account_authenticated: true,
      pin_unlocked: true,
      subject_fingerprint: "82dabb49717ceea849155fa64de52157d0f3862910e070ab4ae5df24eeb77a72",
      attested_at: "2026-12-09T10:00:00.000Z",
    },
    grant_groups: [
      grantGroup("device-system-metrics-read", ["computer.system_metrics"]),
      grantGroup("repository-catalog-read", ["workspace.repository_catalog", "projects.list"]),
    ],
    runtime_capabilities: [
      // Sorted: runtimeCapabilityAvailability fails closed on unsorted reports.
      "computer.system_metrics", "projects.list", "workspace.repository_catalog",
    ],
    // Private fields that must never leak into a system-context response.
    private_token: "must-not-leak",
    files: ["C:/private"],
    ...overrides,
  };
}

const FULL_CATALOG = { ok: true, targets: [rawTarget()] };

test("selectSystemContextTarget requires exactly one target without device_id", () => {
  assert.deepEqual(selectSystemContextTarget([], null), { ok: false, error: "system_context_no_targets" });
  assert.deepEqual(selectSystemContextTarget(null, null), { ok: false, error: "system_context_no_targets" });
  assert.deepEqual(
    selectSystemContextTarget([rawTarget(), { ...rawTarget(), device_id: SECOND_DEVICE_ID }], null),
    { ok: false, error: "system_context_device_id_required" },
  );
  assert.deepEqual(
    selectSystemContextTarget([rawTarget()], "00000000-0000-4000-8000-000000000000"),
    { ok: false, error: "system_context_device_not_found" },
  );
  const single = selectSystemContextTarget([rawTarget()], null);
  assert.equal(single.ok, true);
  if (single.ok) assert.equal(single.target.device_id, DEVICE_ID);
  const explicit = selectSystemContextTarget(
    [rawTarget(), { ...rawTarget(), device_id: SECOND_DEVICE_ID }], SECOND_DEVICE_ID.toUpperCase(),
  );
  assert.equal(explicit.ok, true);
  if (explicit.ok) assert.equal(explicit.target.device_id, SECOND_DEVICE_ID);
});

test("planSystemContextSections follows the canonical grant predicates", () => {
  assert.deepEqual(planSystemContextSections(FULL_CATALOG, DEVICE_ID), {
    telemetry: true, repositories: true, projects: true, missing: [],
  });
  // A connected app with no explicit grant groups is allowed by the
  // canonical predicates (client_connected path).
  const connected = { ok: true, targets: [rawTarget({ client_connected: true, grant_groups: [] })] };
  assert.deepEqual(planSystemContextSections(connected, DEVICE_ID), {
    telemetry: true, repositories: true, projects: true, missing: [],
  });
  // Only the catalog profile: telemetry is missing with its one-tap hint.
  const catalogOnly = { ok: true, targets: [rawTarget({
    grant_groups: [grantGroup("repository-catalog-read", ["workspace.repository_catalog", "projects.list"])],
  })] };
  assert.deepEqual(planSystemContextSections(catalogOnly, DEVICE_ID), {
    telemetry: false,
    repositories: true,
    projects: true,
    missing: [{
      section: "telemetry",
      capability: "computer.system_metrics",
      required_profile: "device-system-metrics-read",
    }],
  });
  // An expired metrics grant does not count.
  const expired = { ok: true, targets: [rawTarget({
    grant_groups: [
      grantGroup("device-system-metrics-read", ["computer.system_metrics"], { valid_until: "2020-01-01T00:00:00.000Z" }),
      grantGroup("repository-catalog-read", ["workspace.repository_catalog", "projects.list"]),
    ],
  })] };
  const expiredPlan = planSystemContextSections(expired, DEVICE_ID);
  assert.equal(expiredPlan.telemetry, false);
  assert.equal(expiredPlan.repositories, true);
  // A project-scoped group never authorizes a device read.
  const projectScoped = { ok: true, targets: [rawTarget({
    grant_groups: [
      grantGroup("device-system-metrics-read", ["computer.system_metrics"], { space_id: "88888888-8888-4888-8888-888888888888" }),
      grantGroup("repository-catalog-read", ["workspace.repository_catalog", "projects.list"]),
    ],
  })] };
  assert.equal(planSystemContextSections(projectScoped, DEVICE_ID).telemetry, false);
  // A write-mode capability does not satisfy a read section.
  const writeMode = { ok: true, targets: [rawTarget({
    grant_groups: [{
      grant_group_id: "internal", profile_key: "device-system-metrics-read",
      space_id: null, project_id: null, valid_until: null,
      capabilities: [{ capability: "computer.system_metrics", access_mode: "write" }],
    }],
  })] };
  assert.equal(planSystemContextSections(writeMode, DEVICE_ID).telemetry, false);
  // full-computer-control does not grant telemetry (exact profile only),
  // but it does grant the catalog sections.
  const fullComputer = { ok: true, targets: [rawTarget({
    grant_groups: [
      grantGroup("full-computer-control", ["computer.system_metrics", "workspace.repository_catalog", "projects.list"]),
    ],
  })] };
  const fullPlan = planSystemContextSections(fullComputer, DEVICE_ID);
  assert.equal(fullPlan.telemetry, false);
  assert.equal(fullPlan.repositories, true);
  assert.equal(fullPlan.projects, true);
});

test("extractSystemContextSection keeps failures local to the section", () => {
  assert.deepEqual(
    extractSystemContextSection({
      ok: true, pending: false, request_id: REQUEST_IDS.metrics,
      action: { name: "computer.system_metrics", status: "succeeded", result: { cpu: 1 } },
    }),
    { ok: true, request_id: REQUEST_IDS.metrics, result: { cpu: 1 } },
  );
  assert.deepEqual(
    extractSystemContextSection({ ok: true, pending: true, request_id: REQUEST_IDS.metrics }),
    { ok: false, error: "action_pending", request_id: REQUEST_IDS.metrics },
  );
  assert.deepEqual(
    extractSystemContextSection({ ok: false, error: "product_device_busy", request_id: REQUEST_IDS.metrics }),
    { ok: false, error: "product_device_busy", request_id: REQUEST_IDS.metrics },
  );
  assert.deepEqual(
    extractSystemContextSection({
      ok: true, pending: false, request_id: REQUEST_IDS.metrics,
      action: { name: "computer.system_metrics", status: "failed", error_code: "product_device_offline" },
    }),
    { ok: false, error: "product_device_offline", request_id: REQUEST_IDS.metrics },
  );
  assert.deepEqual(extractSystemContextSection(null), { ok: false, error: "system_context_section_unavailable" });
});

test("extractSystemContextSection bounds the repository list", () => {
  const repositories = Array.from({ length: 250 }, (_, i) => ({ full_name: `org/repo-${i}` }));
  const extracted = extractSystemContextSection({
    ok: true, pending: false, request_id: REQUEST_IDS.catalog,
    action: {
      name: "workspace.repository_catalog", status: "succeeded",
      result: { ok: true, repositories },
    },
  });
  assert.equal(extracted.ok, true);
  if (extracted.ok) {
    const result = extracted.result as { repositories: unknown[]; total: number; truncated: boolean };
    assert.equal(result.repositories.length, SYSTEM_CONTEXT_MAX_REPOSITORIES);
    assert.equal(result.total, 250);
    assert.equal(result.truncated, true);
  }
  const small = extractSystemContextSection({
    ok: true, pending: false, request_id: REQUEST_IDS.catalog,
    action: {
      name: "workspace.repository_catalog", status: "succeeded",
      result: { ok: true, repositories: [{ full_name: "org/only" }] },
    },
  });
  assert.equal(small.ok, true);
  if (small.ok) {
    assert.deepEqual(small.result, { ok: true, repositories: [{ full_name: "org/only" }] });
  }
});

test("system-context router rejects unknown actions before any enqueue", async () => {
  const router = createSystemContextActionRouter({}, null, {});
  const response = await router(new Request("https://ordax.example/v3/product/actions", {
    method: "POST", headers: { "content-type": "application/json", authorization: "Bearer <redacted>" },
    body: JSON.stringify({
      device_id: DEVICE_ID, space_id: null, action: "computer.terminal_exec",
      project: null, arguments: { command: "whoami" },
    }),
  }));
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { ok: false, error: "product_device_action_invalid" });
});

function fakeRouterDeps() {
  return {
    authenticate: async () => ({
      ok: true, ownerUserId: OWNER_ID, clientKind: "product-mcp", clientId: CLIENT_ID,
    }),
    listTargets: async () => FULL_CATALOG,
    enqueue: async () => ({
      ok: true, request_id: REQUEST_IDS.metrics, effect_id: EFFECT_ID,
      status: "queued", replayed: false,
    }),
    operationId: () => "99999999-9999-4999-8999-999999999999",
  };
}

test("system-context router delegates each section to its canonical handler", async () => {
  const trusted = { ownerUserId: OWNER_ID, clientId: CLIENT_ID, deviceId: null };
  const router = createSystemContextActionRouter({}, trusted, fakeRouterDeps());
  for (const action of ["computer.system_metrics", "workspace.repository_catalog", "projects.list"]) {
    const response = await router(new Request("https://ordax.example/v3/product/actions", {
      method: "POST", headers: { "content-type": "application/json", authorization: "Bearer <redacted>" },
      body: JSON.stringify({
        device_id: DEVICE_ID, space_id: null, action, project: null, arguments: {},
      }),
    }));
    assert.equal(response.status, 202, action);
    const payload = await response.json() as Record<string, unknown>;
    assert.equal(payload.ok, true);
    assert.equal(payload.device_id, DEVICE_ID);
    assert.equal(payload.request_id, REQUEST_IDS.metrics);
    assert.equal(payload.status, "queued");
  }
});

function systemContextCall(handlers: Record<string, unknown>, args: Record<string, unknown> = {}) {
  return handleOrdaxMcp(new Request("https://ordax.example/mcp", {
    method: "POST", headers: { "content-type": "application/json", authorization: "Bearer <redacted>" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ordax_system_context", arguments: args } }),
  }), handlers as never);
}

function actionRecord(requestId: string, action: string, result: unknown) {
  return {
    ok: true,
    action: {
      request_id: requestId, device_id: DEVICE_ID, space_id: null, action,
      project: null, project_id: null, status: "succeeded", effect_id: EFFECT_ID,
      result, error_code: null, execution_runtime_kind: null, execution_agent_version: null,
      created_at: "2026-12-09T10:00:00.000Z", started_at: "2026-12-09T10:00:01.000Z",
      finished_at: "2026-12-09T10:00:02.000Z",
    },
  };
}

test("ordax_system_context returns target, session, grants, telemetry and catalog in one call", async () => {
  const dispatched: string[] = [];
  const resultsByRequest: Record<string, unknown> = {
    [REQUEST_IDS.metrics]: actionRecord(REQUEST_IDS.metrics, "computer.system_metrics",
      { ok: true, cpu_percent: 12.5, cpu_count: 4 }),
    [REQUEST_IDS.catalog]: actionRecord(REQUEST_IDS.catalog, "workspace.repository_catalog",
      { ok: true, repositories: Array.from({ length: 250 }, (_, i) => ({ full_name: `org/repo-${i}` })) }),
    [REQUEST_IDS.projects]: actionRecord(REQUEST_IDS.projects, "projects.list",
      { ok: true, projects: [{ repository_full_name: "org/repo-0" }] }),
  };
  const requestByAction: Record<string, string> = {
    "computer.system_metrics": REQUEST_IDS.metrics,
    "workspace.repository_catalog": REQUEST_IDS.catalog,
    "projects.list": REQUEST_IDS.projects,
  };
  const response = await systemContextCall({
    session: async () => Response.json({ ok: true, session: { subject_id: OWNER_ID } }),
    targets: async () => Response.json(FULL_CATALOG),
    createAction: async (request: Request) => {
      const body = await request.json() as { action: string };
      dispatched.push(body.action);
      return Response.json({
        ok: true, device_id: DEVICE_ID, request_id: requestByAction[body.action],
        effect_id: EFFECT_ID, status: "queued", replayed: false,
      }, { status: 202 });
    },
    getAction: async (_request: Request, requestId: string) =>
      Response.json(resultsByRequest[requestId] ?? { ok: false, error: "not_found" }),
  });
  assert.equal(response.status, 200);
  const body = await response.json() as { result: { structuredContent: Record<string, any>; isError: boolean } };
  assert.equal(body.result.isError, false);
  const content = body.result.structuredContent;
  assert.equal(content.ok, true);
  assert.equal(content.device_id, DEVICE_ID);
  assert.equal(content.target.device_name, "DESKTOP-4UFL03B");
  assert.equal(content.target.online, true);
  assert.equal(content.desktop_session.account_authenticated, true);
  assert.equal(content.desktop_session.pin_unlocked, true);
  assert.equal(content.grants.length, 2);
  assert.equal(content.telemetry.ok, true);
  assert.equal(content.telemetry.result.cpu_percent, 12.5);
  assert.equal(content.repositories.ok, true);
  assert.equal(content.repositories.result.repositories.length, SYSTEM_CONTEXT_MAX_REPOSITORIES);
  assert.equal(content.repositories.result.total, 250);
  assert.equal(content.repositories.result.truncated, true);
  assert.equal(content.projects.ok, true);
  assert.deepEqual(content.missing, []);
  assert.deepEqual([...dispatched].sort(), [
    "computer.system_metrics", "projects.list", "workspace.repository_catalog",
  ]);
  assert.ok(!JSON.stringify(body).includes("must-not-leak"));
  assert.ok(!JSON.stringify(body).includes("C:/private"));
  assert.ok(!JSON.stringify(body).includes("internal"));
});

test("ordax_system_context omits ungranted sections and names the granting profile", async () => {
  const dispatched: string[] = [];
  const catalogOnly = { ok: true, targets: [rawTarget({
    grant_groups: [grantGroup("repository-catalog-read", ["workspace.repository_catalog", "projects.list"])],
  })] };
  const response = await systemContextCall({
    session: async () => Response.json({ ok: true, session: { subject_id: OWNER_ID } }),
    targets: async () => Response.json(catalogOnly),
    createAction: async (request: Request) => {
      const body = await request.json() as { action: string };
      dispatched.push(body.action);
      return Response.json({
        ok: true, device_id: DEVICE_ID, request_id: REQUEST_IDS.catalog,
        effect_id: EFFECT_ID, status: "queued", replayed: false,
      }, { status: 202 });
    },
    getAction: async () => Response.json(actionRecord(
      REQUEST_IDS.catalog, "workspace.repository_catalog", { ok: true, repositories: [] },
    )),
  });
  const body = await response.json() as { result: { structuredContent: Record<string, any>; isError: boolean } };
  assert.equal(body.result.isError, false);
  const content = body.result.structuredContent;
  assert.equal(content.ok, true);
  assert.equal(Object.hasOwn(content, "telemetry"), false);
  assert.deepEqual(content.missing, [{
    section: "telemetry",
    capability: "computer.system_metrics",
    required_profile: "device-system-metrics-read",
  }]);
  assert.ok(!dispatched.includes("computer.system_metrics"));
});

test("ordax_system_context never silently switches targets", async () => {
  let created = 0;
  const handlers = {
    session: async () => Response.json({ ok: true }),
    targets: async () => Response.json({
      ok: true, targets: [rawTarget(), { ...rawTarget(), device_id: SECOND_DEVICE_ID }],
    }),
    createAction: async () => {
      created++;
      return Response.json({ ok: false, error: "product_action_unavailable" }, { status: 503 });
    },
    getAction: async () => Response.json({ ok: false }),
  };
  const noId = await systemContextCall(handlers, {});
  const noIdBody = await noId.json() as { result: { structuredContent: Record<string, any>; isError: boolean } };
  assert.equal(noIdBody.result.isError, true);
  assert.equal(noIdBody.result.structuredContent.error, "system_context_device_id_required");
  const unknown = await systemContextCall(handlers, { device_id: "00000000-0000-4000-8000-000000000000" });
  const unknownBody = await unknown.json() as { result: { structuredContent: Record<string, any>; isError: boolean } };
  assert.equal(unknownBody.result.structuredContent.error, "system_context_device_not_found");
  assert.equal(created, 0);
});

test("ordax_system_context reports a pending section with its request_id", async () => {
  const response = await systemContextCall({
    session: async () => Response.json({ ok: true }),
    targets: async () => Response.json(FULL_CATALOG),
    createAction: async (request: Request) => {
      const body = await request.json() as { action: string };
      return Response.json({
        ok: true, device_id: DEVICE_ID,
        request_id: body.action === "computer.system_metrics" ? REQUEST_IDS.metrics : REQUEST_IDS.catalog,
        effect_id: EFFECT_ID, status: "queued", replayed: false,
      }, { status: 202 });
    },
    getAction: async (_request: Request, requestId: string) => Response.json({
      ok: true, pending: true, request_id: requestId,
      message: "Action is awaiting a verified status; check ordax_action_status with this request_id.",
    }),
  }, { wait_for_completion_ms: 0 });
  const body = await response.json() as { result: { structuredContent: Record<string, any>; isError: boolean } };
  assert.equal(body.result.isError, false);
  const content = body.result.structuredContent;
  assert.equal(content.ok, true);
  assert.equal(content.telemetry.ok, false);
  assert.equal(content.telemetry.error, "action_pending");
  assert.equal(content.telemetry.request_id, REQUEST_IDS.metrics);
});
