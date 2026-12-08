import assert from "node:assert/strict";
import test from "node:test";
import {
  catalogAllowsProjectAdmin,
  createAttestedProjectAdminHandler,
  validProjectAdminArguments,
} from "../cloudflare/src/product_mcp_attested_project_admin.ts";

const OWNER = "11111111-1111-4111-8111-111111111111";
const DEVICE = "22222222-2222-4222-8222-222222222222";
const REQUEST = "33333333-3333-4333-8333-333333333333";
const EFFECT = "44444444-4444-4444-8444-444444444444";
const OPERATION = "55555555-5555-4555-8555-555555555555";
const CLIENT = "chatgpt-product-mcp";
const ENV = Object.freeze({});
const TRUSTED = Object.freeze({ ownerUserId: OWNER, clientId: CLIENT, deviceId: DEVICE });
const RETRY = "c".repeat(64);

const identity = async () => ({
  ok: true as const, ownerUserId: OWNER, clientKind: "product-mcp" as const,
  clientId: CLIENT, expiresAt: 2_000_000_000,
});
function actionRequest(action: string, args: Record<string, unknown> = {}, deviceId = DEVICE) {
  return new Request("https://mcp.example/v3/product/actions", {
    method: "POST", headers: { authorization: "Bearer <redacted>", "content-type": "application/json" },
    body: JSON.stringify({
      device_id: deviceId, space_id: null,
      action, project: null, arguments: args,
    }),
  });
}
function adminCatalog(action: string, profile = "project-workspace-admin") {
  return {
    ok: true,
    targets: [{
      device_id: DEVICE,
      client_connected: true,
      grant_groups: [{
        profile_key: profile,
        space_id: null,
        project_id: null,
        valid_until: null,
        capabilities: [{ capability: action, access_mode: "write" }],
      }],
    }],
  };
}

test("project admin arguments are explicit, strict and bounded", () => {
  assert.equal(validProjectAdminArguments("workspace.project_create", { slug: "demo" }), true);
  assert.equal(validProjectAdminArguments("workspace.project_create", {
    slug: "demo", name: "Demo", apps: ["blender"], set_default: true, git_init: true, readme: false,
  }), true);
  assert.equal(validProjectAdminArguments("workspace.project_create", { slug: "demo", apps: ["blender", "unity", "blender"] }), false);
  assert.equal(validProjectAdminArguments("workspace.project_create", { slug: "../escape" }), false);
  assert.equal(validProjectAdminArguments("workspace.project_create", { slug: "demo", blender_scripts_dir: "x" }), false);
  assert.equal(validProjectAdminArguments("workspace.bind_project", { slug: "demo", relative_path: "projects/demo" }), true);
  assert.equal(validProjectAdminArguments("workspace.bind_project", { slug: "demo", relative_path: "../outside" }), false);
  assert.equal(validProjectAdminArguments("workspace.bind_project", { slug: "demo", relative_path: "/abs/path" }), false);
  assert.equal(validProjectAdminArguments("workspace.bind_project", { slug: "demo", relative_path: "C:\\abs" }), false);
  assert.equal(validProjectAdminArguments("workspace.bind_project", { slug: "demo" }), false);
  assert.equal(validProjectAdminArguments("workspace.project_create", { slug: "" }), false);
  assert.equal(validProjectAdminArguments("project.text_write", { path: "/a", content: "x" }), false);
});

test("project admin preflight requires the explicit admin profile; connected OAuth does not authorize writes", () => {
  assert.equal(catalogAllowsProjectAdmin(adminCatalog("workspace.project_create"), DEVICE, "workspace.project_create"), true);
  assert.equal(catalogAllowsProjectAdmin(adminCatalog("workspace.project_create"), DEVICE, "workspace.bind_project"), false);
  assert.equal(catalogAllowsProjectAdmin(adminCatalog("workspace.project_create", "full-computer-control"), DEVICE, "workspace.project_create"), false);
  assert.equal(catalogAllowsProjectAdmin(adminCatalog("workspace.project_create", "repository-catalog-read"), DEVICE, "workspace.project_create"), false);
  const readOnly = adminCatalog("workspace.project_create");
  (readOnly.targets[0].grant_groups[0].capabilities[0] as any).access_mode = "read";
  assert.equal(catalogAllowsProjectAdmin(readOnly, DEVICE, "workspace.project_create"), false);
});

test("project create enqueues a write with verified retry correlation", async () => {
  let observed: any = null;
  const handler = createAttestedProjectAdminHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => adminCatalog("workspace.project_create"),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    now: () => 1_700_000_000_000,
  });
  const response = await handler(actionRequest("workspace.project_create", { slug: "demo" }), RETRY);
  assert.equal(response.status, 202);
  assert.equal(observed.capability, "workspace.project_create");
  assert.equal(observed.accessMode, "write");
  assert.equal(observed.spaceId, null);
  assert.equal(observed.projectId, null);
  assert.deepEqual(observed.payload, { slug: "demo" });
  assert.equal(observed.idempotencyKey, `mcp-project-admin-write-${RETRY}`);

  const noDigest = await handler(actionRequest("workspace.project_create", { slug: "demo" }), null);
  assert.equal(noDigest.status, 400);
  assert.equal((await noDigest.json()).error, "product_mcp_retry_correlation_invalid");

  const badDigest = await handler(actionRequest("workspace.project_create", { slug: "demo" }), "short");
  assert.equal(badDigest.status, 400);
  assert.equal((await badDigest.json()).error, "product_mcp_retry_correlation_invalid");
});

test("project admin denies ungranted targets and untyped arguments", async () => {
  let touched = false;
  const handler = createAttestedProjectAdminHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => { touched = true; return adminCatalog("workspace.project_create"); },
    enqueue: async () => { touched = true; throw new Error("must not enqueue"); },
  });
  const wrongDevice = await handler(actionRequest("workspace.project_create", { slug: "demo" }, "66666666-6666-4666-8666-666666666666"), RETRY);
  assert.equal(wrongDevice.status, 403);
  assert.deepEqual(await wrongDevice.json(), {
    ok: false, error: "product_grant_not_resolved",
    required_profile: "project-workspace-admin",
    owner_action: "authorize_in_ordax_owner_permissions",
    action_dispatched: false,
  });
  const badSlug = await handler(actionRequest("workspace.project_create", { slug: "../escape" }), RETRY);
  assert.equal(badSlug.status, 400);
  assert.equal((await badSlug.json()).error, "product_project_admin_action_invalid");
  assert.equal(touched, true);
});
