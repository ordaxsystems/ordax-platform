import assert from "node:assert/strict";
import test from "node:test";
import {
  catalogAllowsProjectsList,
  catalogAllowsRepositoryCatalog,
  createAttestedProjectsListHandler,
  createAttestedRepositoryCatalogHandler,
} from "../cloudflare/src/product_mcp_attested_repository_catalog.ts";

const OWNER = "11111111-1111-4111-8111-111111111111";
const DEVICE = "22222222-2222-4222-8222-222222222222";
const REQUEST = "33333333-3333-4333-8333-333333333333";
const EFFECT = "44444444-4444-4444-8444-444444444444";
const OPERATION = "55555555-5555-4555-8555-555555555555";
const CLIENT = "chatgpt-product-mcp";
const ENV = Object.freeze({});
const TRUSTED = Object.freeze({ ownerUserId: OWNER, clientId: CLIENT, deviceId: DEVICE });

const identity = async () => ({
  ok: true as const,
  ownerUserId: OWNER,
  clientKind: "product-mcp" as const,
  clientId: CLIENT,
  expiresAt: 2_000_000_000,
});

function request(deviceId = DEVICE, args: Record<string, unknown> = {}) {
  return new Request("https://mcp.example/v3/product/actions", {
    method: "POST",
    headers: { authorization: "Bearer test", "content-type": "application/json" },
    body: JSON.stringify({
      device_id: deviceId,
      space_id: null,
      action: "workspace.repository_catalog",
      project: null,
      arguments: args,
    }),
  });
}

function catalog(profile = "repository-catalog-read", access_mode: "read" | "write" = "read") {
  return {
    ok: true,
    targets: [{
      device_id: DEVICE,
      grant_groups: [{
        profile_key: profile,
        space_id: null,
        project_id: null,
        valid_until: null,
        capabilities: [{ capability: "workspace.repository_catalog", access_mode }],
      }],
    }],
  };
}

test("repository catalog requires exact least-privilege device grant", () => {
  assert.equal(catalogAllowsRepositoryCatalog(catalog(), DEVICE), true);
  assert.equal(catalogAllowsRepositoryCatalog(catalog("computer-observe"), DEVICE), false);
  assert.equal(catalogAllowsRepositoryCatalog(catalog("repository-catalog-read", "write"), DEVICE), false);
});

test("persistent mcp-connected-app grant authorizes only the exact repository read capability",()=>{
  assert.equal(catalogAllowsRepositoryCatalog(catalog("mcp-connected-app"),DEVICE),true);
  const wrong={ok:true,targets:[{device_id:DEVICE,grant_groups:[{profile_key:"mcp-connected-app",space_id:null,project_id:null,valid_until:null,capabilities:[{capability:"computer.terminal_exec",access_mode:"write"}]}]}]};
  assert.equal(catalogAllowsRepositoryCatalog(wrong,DEVICE),false);
});

test("connected OAuth MCP app can read repository catalog without a separate profile",()=>{
  assert.equal(catalogAllowsRepositoryCatalog({
    ok:true,targets:[{device_id:DEVICE,client_connected:true,grant_groups:[]}],
  },DEVICE),true);
  assert.equal(catalogAllowsRepositoryCatalog({
    ok:true,targets:[{device_id:DEVICE,client_connected:false,grant_groups:[]}],
  },DEVICE),false);
});
test("repository catalog enqueues read-only action for attested device", async () => {
  let observed: any = null;
  const handler = createAttestedRepositoryCatalogHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    now: () => 1_700_000_000_000,
    operationId: () => OPERATION,
  });

  const response = await handler(request());
  assert.equal(response.status, 202);
  assert.equal(observed.deviceId, DEVICE);
  assert.equal(observed.spaceId, null);
  assert.equal(observed.projectId, null);
  assert.equal(observed.capability, "workspace.repository_catalog");
  assert.equal(observed.accessMode, "read");
  assert.deepEqual(observed.payload, {});
  assert.equal(observed.idempotencyKey, `mcp-read-${OPERATION}`);
});

test("repository catalog denies ungranted targets and untyped arguments", async () => {
  let touched = false;
  const handler = createAttestedRepositoryCatalogHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => { touched = true; return catalog(); },
    enqueue: async () => { touched = true; throw new Error("must not enqueue"); },
  });

  const wrongDevice = await handler(request("66666666-6666-4666-8666-666666666666"));
  assert.equal(wrongDevice.status, 403);
  assert.deepEqual(await wrongDevice.json(), {
    ok: false, error: "product_grant_not_resolved",
    required_profile: "repository-catalog-read",
    owner_action: "authorize_in_ordax_owner_permissions",
    action_dispatched: false,
  });

  const extra = await handler(request(DEVICE, { query: "no" }));
  assert.equal(extra.status, 400);
  assert.equal((await extra.json()).error, "product_repository_catalog_action_invalid");
  assert.equal(touched, true);
});

test("repository discovery forwards waitUntil scheduler but never includes it in the canonical payload", async () => {
  const scheduled: Promise<void>[] = [];
  const scheduleWake = (wake: Promise<void>) => { scheduled.push(wake); };
  let input: any = null;
  const handler = createAttestedRepositoryCatalogHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(),
    enqueue: async (_env, value) => {
      input = value;
      value.scheduleWake?.(new Promise<void>(() => {}));
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    scheduleWake,
  });
  const response = await handler(request());
  assert.equal(response.status, 202);
  assert.equal(input.scheduleWake, scheduleWake);
  assert.equal(scheduled.length, 1);
  assert.equal(input.spaceId, null);
  assert.equal(input.projectId, null);
  assert.deepEqual(input.payload, {});
  assert.equal(Object.hasOwn(input.payload, "scheduleWake"), false);

  const noContext = createAttestedRepositoryCatalogHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(),
    enqueue: async (_env, value) => {
      assert.equal(Object.hasOwn(value, "scheduleWake"), false);
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await noContext(request())).status, 202);
});

test("repeated repository catalog reads enqueue fresh Runtime observations", async () => {
  const digest = "b".repeat(64);
  const keys: string[] = [];
  let operationCount = 0;
  const handler = createAttestedRepositoryCatalogHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(),
    enqueue: async (_env, input) => {
      keys.push(input.idempotencyKey);
      assert.equal(input.capability, "workspace.repository_catalog");
      assert.deepEqual(input.payload, {});
      const requestId = keys.length === 1 ? REQUEST : "88888888-8888-4888-8888-888888888888";
      return { ok: true, replayed: false,
        request_id: requestId, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => {
      const operation = [OPERATION, "77777777-7777-4777-8777-777777777777",
        "99999999-9999-4999-8999-999999999999"][operationCount];
      assert.ok(operation, "each repository read must allocate a fresh operation ID");
      operationCount += 1;
      return operation;
    },
  });
  const first = await handler(request(), digest);
  const retry = await handler(request(), digest);
  assert.equal(first.status, 202);
  assert.equal(retry.status, 202);
  assert.equal((await first.json()).request_id, REQUEST);
  assert.equal((await retry.json()).request_id, "88888888-8888-4888-8888-888888888888");
  assert.deepEqual(keys, [
    `mcp-read-${OPERATION}`,
    "mcp-read-77777777-7777-4777-8777-777777777777",
  ]);
  assert.equal(operationCount, 2);

  // Read-only catalog calls must work for MCP clients without OpenAI retry
  // metadata; each still receives a fresh operation ID and Runtime snapshot.
  const noCorrelation = await handler(request(), null);
  assert.equal(noCorrelation.status, 202);
  assert.equal((await noCorrelation.json()).request_id, "88888888-8888-4888-8888-888888888888");
  assert.equal(keys.length, 3);
  assert.equal(operationCount, 3);
});

test("second Owner device repository catalog respects its own read grant", async () => {
  const other = "66666666-6666-4666-8666-666666666666";
  let delivered: any = null;
  const handler = createAttestedRepositoryCatalogHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => ({ ok: true, targets: [
      { device_id: other, grant_groups: catalog().targets[0].grant_groups },
    ] }),
    enqueue: async (_env, input) => {
      delivered = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => OPERATION,
  });
  const response = await handler(request(other));
  assert.equal(response.status, 202);
  assert.equal((await response.json()).device_id, other);
  assert.equal(delivered.deviceId, other);
  assert.equal(delivered.capability, "workspace.repository_catalog");
});

test("projects list shares the repository catalog read preflight, not the catalog capability", () => {
  const listCatalog = {
    ok: true,
    targets: [{
      device_id: DEVICE,
      grant_groups: [{
        profile_key: "repository-catalog-read",
        space_id: null,
        project_id: null,
        valid_until: null,
        capabilities: [{ capability: "projects.list", access_mode: "read" }],
      }],
    }],
  };
  assert.equal(catalogAllowsProjectsList(listCatalog, DEVICE), true);
  assert.equal(catalogAllowsProjectsList(catalog(), DEVICE), false);
  assert.equal(catalogAllowsRepositoryCatalog(listCatalog, DEVICE), false);
});

function listRequest(deviceId = DEVICE) {
  return new Request("https://mcp.example/v3/product/actions", {
    method: "POST", headers: { authorization: "Bearer <redacted>", "content-type": "application/json" },
    body: JSON.stringify({
      device_id: deviceId, space_id: null,
      action: "projects.list", project: null, arguments: {},
    }),
  });
}

test("projects list enqueues a read-only action for the attested device", async () => {
  let observed: any = null;
  const handler = createAttestedProjectsListHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => ({
      ok: true,
      targets: [{
        device_id: DEVICE,
        grant_groups: [{
          profile_key: "repository-catalog-read",
          space_id: null,
          project_id: null,
          valid_until: null,
          capabilities: [{ capability: "projects.list", access_mode: "read" }],
        }],
      }],
    }),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    now: () => 1_700_000_000_000,
    operationId: () => OPERATION,
  });
  const response = await handler(listRequest());
  assert.equal(response.status, 202);
  assert.equal(observed.capability, "projects.list");
  assert.equal(observed.accessMode, "read");
  assert.deepEqual(observed.payload, {});
  assert.equal(observed.idempotencyKey, `mcp-read-${OPERATION}`);
});
