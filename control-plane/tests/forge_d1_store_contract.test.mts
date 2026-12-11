import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const root = new URL("../cloudflare/", import.meta.url);
const store = fs.readFileSync(new URL("dev/forge_d1_store.ts", root), "utf8");
const schema = fs.readFileSync(new URL("d1-dev/migrations/0006_forge_gateway.sql", root), "utf8");
const worker = fs.readFileSync(new URL("dev/ordax-mcp-d1-dev.mjs", root), "utf8");

test("Forge D1 adapter exports all twelve operations without PostgreSQL transport", () => {
  const exports = [
    "registerForgeInstance","updateForgePresence","resolveForgeMcpInstance",
    "listForgeMcpInstances","selectForgeMcpInstance","pruneForgeMcpInstances",
    "enqueueForgeAction","claimForgeAction","startForgeAction","renewForgeAction",
    "reportForgeAction","getForgeAction",
  ];
  for (const name of exports) assert.ok(store.includes("export async function " + name + "("), name);
  assert.ok(!store.toLowerCase().includes("postgres"));
  assert.ok(!store.includes("supabase.rpc"));
  assert.ok(worker.includes("authenticateProductMcpClientRequest"));
  assert.ok(worker.includes('const PRODUCT_FORGE_RPC_PATH = "/v3/forge/rpc"'));
});

test("Forge D1 schema preserves owner binding, per-client idempotency and lease state", () => {
  for (const table of ["product_forge_instances","product_forge_mcp_bindings","product_forge_action_requests"])
    assert.ok(schema.includes("CREATE TABLE " + table + " ("), table);
  assert.ok(schema.includes("UNIQUE(owner_user_id,client_id,idempotency_key)"));
  for (const field of ["effect_id","attempt_id","lease_id","agent_instance_id","boot_id","lease_expires_at_ms"])
    assert.ok(store.includes(field), field);
  assert.ok(store.includes("execution_outcome_unconfirmed"));
  assert.ok(schema.includes("json_array_length(catalog_json) BETWEEN 1 AND 128"));
});

test("Forge dispatcher derives identity only from the verified bearer", () => {
  for (const op of [
    "mcp_resolve","mcp_instances_list","mcp_instance_select","mcp_instances_prune","mcp_enqueue","mcp_get",
    "native_register","native_presence","native_claim","native_start","native_renew","native_report",
  ]) assert.ok(worker.includes('"' + op + '"'), op);
  assert.ok(worker.includes("const identity = await authenticateProductMcpClientRequest(request, env)"));
  assert.ok(worker.includes("ownerUserId: identity.ownerUserId.toLowerCase(), clientId: identity.clientId"));
  assert.ok(worker.includes('exactKeys(body,["operation","payload"])'));
});
