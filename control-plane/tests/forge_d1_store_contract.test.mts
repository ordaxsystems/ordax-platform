import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const root = new URL("../cloudflare/", import.meta.url);
const store = fs.readFileSync(new URL("dev/forge_d1_store.ts", root), "utf8");
const schema = fs.readFileSync(new URL("d1-dev/migrations/0006_forge_gateway.sql", root), "utf8");
const worker = fs.readFileSync(new URL("dev/ordax-mcp-d1-dev.mjs", root), "utf8");

test("Forge D1 adapter exports the complete 12-operation gateway without PostgreSQL transport", () => {
  const exports = [
    "registerForgeInstance","updateForgePresence","resolveForgeMcpInstance",
    "listForgeMcpInstances","selectForgeMcpInstance","pruneForgeMcpInstances",
    "enqueueForgeAction","claimForgeAction","startForgeAction","renewForgeAction",
    "reportForgeAction","getForgeAction",
  ];
  for (const name of exports) assert.match(store, new RegExp("export async function " + name + "\\b"), name);
  assert.doesNotMatch(store, /postgres|supabase\\.rpc|fetch\\(/i);
  assert.match(worker, /authenticateProductMcpClientRequest/);
  assert.match(worker, /PRODUCT_FORGE_RPC_PATH/);
});

test("Forge D1 schema preserves ownership, per-client idempotency and lease state", () => {
  for (const table of ["product_forge_instances","product_forge_mcp_bindings","product_forge_action_requests"])
    assert.match(schema, new RegExp("CREATE TABLE " + table + "\\b"));
  assert.match(schema, /UNIQUE\\(owner_user_id,client_id,idempotency_key\\)/);
  for (const field of ["effect_id","attempt_id","lease_id","agent_instance_id","boot_id","lease_expires_at_ms","execution_outcome_unconfirmed"])
    assert.match(store, new RegExp(field));
  assert.match(schema, /catalog_json[\\s\\S]*json_array_length\\(catalog_json\\) BETWEEN 1 AND 128/);
});

test("Forge dispatcher exposes only the 12 canonical operations and rejects body-supplied identity", () => {
  for (const op of [
    "mcp_resolve","mcp_instances_list","mcp_instance_select","mcp_instances_prune","mcp_enqueue","mcp_get",
    "native_register","native_presence","native_claim","native_start","native_renew","native_report",
  ]) assert.match(worker, new RegExp('"' + op + '"'));
  assert.match(worker, /const principal = \\{ issuer: env\\.PRODUCT_AUTH_ISSUER, ownerUserId: identity\\.ownerUserId, clientId: identity\\.clientId \\}/);
  assert.match(worker, /exactKeys\\(body,\\["operation","payload"\\]\\)/);
});
