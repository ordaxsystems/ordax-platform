import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { mergedToolDefinitions } from "../cloudflare/src/mcp_http.ts";
import { createCanonicalProductMcpGateway, PRODUCT_MCP_DIRECT_TOOLS } from "../cloudflare/src/product_mcp_entry.ts";
import { OWNER_MCP_GRANT_PROFILES } from "../cloudflare/src/product_owner_grant_profiles.ts";

const MCP_HTTP_SOURCE = await readFile(
  new URL("../cloudflare/src/mcp_http.ts", import.meta.url), "utf8",
);

/** Parse the TOOLS inventory straight from source: name -> action (null for
 * hub-local tools). The catalog contract is enforced on the strings the
 * server actually ships, not on a hand-maintained copy. */
function parseToolInventory(source: string): Map<string, string | null> {
  const start = source.indexOf("const TOOLS: ToolSpec[] = [");
  assert.ok(start >= 0, "TOOLS inventory not found in mcp_http.ts");
  const end = source.indexOf("];", start);
  const inventory = source.slice(start, end);
  const tools = new Map<string, string | null>();
  for (const line of inventory.split("\n")) {
    const name = line.match(/\{ name: "([^"]+)"/)?.[1];
    if (!name) continue;
    assert.ok(!tools.has(name), `duplicate tool definition: ${name}`);
    const action = line.match(/action: "([^"]+)"/)?.[1] ?? null;
    tools.set(name, action);
  }
  return tools;
}

const TOOLS = parseToolInventory(MCP_HTTP_SOURCE);

/** Tools defined in the inventory but deliberately not on the direct Product
 * MCP surface. Any addition or removal here must be a deliberate surface
 * decision, not drift. */
// MCP catalog surface: since P0 #3 the direct Product surface is the
  // whole definition inventory. A spec without a direct route is a
  // deliberate surface decision, not silent drift.
  const DEFINED_NOT_DIRECT: string[] = [];

test("catalog inventory has one canonical name per action (no aliases)", () => {
  // 114 = 110 base + computer_text_read_batch + computer_system_metrics
  // (integration front: both dispatch distinct actions, both direct)
  // + forge_host_restart + ordax_system_context (hub-local composite read).
  assert.equal(TOOLS.size, 114);
  const byAction = new Map<string, string>();
  for (const [name, action] of TOOLS) {
    if (action === null) continue;
    assert.ok(!byAction.has(action), `action ${action} has two names: ${byAction.get(action)} and ${name}`);
    byAction.set(action, name);
  }
  assert.equal(byAction.size, 108);
  // Hub-local tools carry no dispatched action.
  assert.deepEqual(
    [...TOOLS].filter(([, action]) => action === null).map(([name]) => name).sort(),
    ["ordax_action_list", "ordax_action_status", "ordax_profile", "ordax_session", "ordax_system_context", "ordax_targets"],
  );
  // Scope variants are distinct capabilities, not duplicate names for one
  // action. computer_* is device-scoped; the bare name is project-scoped.
  const pairs: [string, string][] = [
    ["computer_terminal_exec", "terminal_exec"],
    ["computer_process_status", "process_status"],
    ["computer_process_list", "process_list"],
    ["computer_process_logs", "process_logs"],
    ["computer_process_start", "process_start"],
    ["computer_process_write_stdin", "process_write_stdin"],
    ["computer_process_stop", "process_stop"],
  ];
  for (const [device, project] of pairs) {
    assert.ok(TOOLS.has(device) && TOOLS.has(project), `${device} / ${project}`);
    assert.notEqual(TOOLS.get(device), TOOLS.get(project),
      `${device} (${TOOLS.get(device)}) must dispatch a different action than ${project} (${TOOLS.get(project)})`);
  }
  assert.equal(TOOLS.get("computer_terminal_exec"), "computer.terminal_exec");
  assert.equal(TOOLS.get("terminal_exec"), "terminal.exec");
  assert.equal(TOOLS.get("computer_process_start"), "computer.process_start");
  assert.equal(TOOLS.get("process_start"), "process.start");
});

test("direct surface is the whole inventory; defined-but-not-exposed set is exact", () => {
  // 114 = the whole definition inventory since P0 #3 (112) + forge_host_restart + ordax_system_context.
  assert.equal(PRODUCT_MCP_DIRECT_TOOLS.size, 114);
  for (const name of PRODUCT_MCP_DIRECT_TOOLS) {
    assert.ok(TOOLS.has(name), `direct tool ${name} has no definition in TOOLS`);
  }
  const notDirect = [...TOOLS.keys()].filter((name) => !PRODUCT_MCP_DIRECT_TOOLS.has(name)).sort();
  assert.deepEqual(notDirect, DEFINED_NOT_DIRECT);
  // Defined-but-not-exposed tools are real capabilities for allowlist-less
  // surfaces (relay/central scoped handlers), not dead specs: every one
  // dispatches an action.
  for (const name of DEFINED_NOT_DIRECT) {
    assert.ok(typeof TOOLS.get(name) === "string", `${name} must keep its dispatched action`);
  }
});

test("scope variants keep their grants: removing either side strands a profile", () => {
  const capabilities = (profile: string): string[] =>
    [...(OWNER_MCP_GRANT_PROFILES[profile]?.capabilities ?? [])].map((item) => item.capability).sort();
  assert.deepEqual(capabilities("device-native-process"), [
    "computer.process_list", "computer.process_logs", "computer.process_start",
    "computer.process_status", "computer.process_stop", "computer.process_write_stdin",
  ]);
  assert.deepEqual(capabilities("project-native-process"), [
    "process.list", "process.logs", "process.start",
    "process.status", "process.stop", "process.write_stdin",
  ]);
  assert.deepEqual(capabilities("device-native-terminal"), ["computer.terminal_exec"]);
  assert.deepEqual(capabilities("project-native-terminal"), ["terminal.exec"]);
  // Every granted capability above is exercised by exactly one advertised
  // direct-surface tool; the grant profiles reference capabilities, never
  // tool names, so the catalog and the grants stay in step. The project
  // snapshot capability has no direct MCP tool by design (relay/central
  // only); every other granted capability must have one.
  const NO_DIRECT_TOOL = new Set(["workspace.project_snapshot"]);
  for (const profile of ["device-native-process", "project-native-process",
    "device-native-terminal", "project-native-terminal",
    "project-workspace-read", "project-workspace-write", "project-git",
    "repository-catalog-read", "system-context", "project-workspace-admin", "app-intelligence-read"]) {
    for (const action of capabilities(profile)) {
      if (NO_DIRECT_TOOL.has(action)) continue;
      const tool = [...TOOLS].find(([, itemAction]) => itemAction === action)?.[0];
      assert.ok(tool, `no tool dispatches granted capability ${action}`);
      assert.ok(PRODUCT_MCP_DIRECT_TOOLS.has(tool), `tool ${tool} for ${action} must stay on the direct surface`);
    }
  }
});

test("mergedToolDefinitions appends the projection and fails closed on collision", () => {
  const merged = mergedToolDefinitions(
    PRODUCT_MCP_DIRECT_TOOLS,
    [{ name: "forge_connection_status" }, { name: "forge_app_status" }],
  );
  assert.equal(merged.length, PRODUCT_MCP_DIRECT_TOOLS.size + 2);
  assert.equal(merged[PRODUCT_MCP_DIRECT_TOOLS.size].name, "forge_connection_status");
  assert.equal(merged[merged.length - 1].name, "forge_app_status");
  assert.throws(
    () => mergedToolDefinitions(PRODUCT_MCP_DIRECT_TOOLS, [{ name: "computer_process_start" }]),
    /MCP tool catalog collision/,
  );
  assert.throws(
    () => mergedToolDefinitions(PRODUCT_MCP_DIRECT_TOOLS, [{ name: "forge_x" }, { name: "forge_x" }]),
    /MCP tool catalog collision/,
  );
  assert.throws(
    () => mergedToolDefinitions(PRODUCT_MCP_DIRECT_TOOLS, [{ name: "computer_terminal_exec" }]),
    /MCP tool catalog collision/,
  );
  assert.throws(
    () => mergedToolDefinitions(PRODUCT_MCP_DIRECT_TOOLS, [{ name: "not_a_forge_tool" }]),
    /MCP tool catalog collision/,
  );
});

const ENV = Object.freeze({
  PRODUCT_AUTH_ISSUER: "https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1",
  PRODUCT_AUTH_AUDIENCE: "authenticated",
  PRODUCT_AUTH_JWKS_URL: "https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1/.well-known/jwks.json",
  POSTGRES: { connectionString: "postgresql://localhost:6543/example" },
});
const FORGE_ENV = Object.freeze({ ...ENV, FORGE_SUPABASE_PUBLISHABLE_KEY: "sb_publishable_test" });
const MCP_URL = "https://mcp.ordax.com.br/mcp";
const FORGE_META_TOOLS = [
  "forge_connection_status",
  "forge_action_status",
  "forge_instances_list",
  "forge_instance_select",
  "forge_catalog_tools",
  "forge_tool_dispatch",
];
function fakeHandlers() {
  return {
    session: async () => Response.json({ ok: true, session: { subject_id: "server-subject" } }),
    targets: async () => Response.json({ ok: true, targets: [] }),
    getAction: async () => Response.json({ ok: false, error: "not_found" }, { status: 404 }),
  };
}
const listRequest = (id: number) => new Request(MCP_URL, {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/list" }),
});
const callRequest = (id: number, name: string, args: Record<string, unknown> = {}) => new Request(MCP_URL, {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }),
});
function forgeAdapter(tools: unknown[], calls: string[]) {
  return async (request: Request) => {
    const body = await request.json() as { method?: string; id?: unknown };
    calls.push(String(body.method));
    if (body.method === "tools/list") {
      return Response.json({ jsonrpc: "2.0", id: body.id, result: { tools } });
    }
    return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "Method not found" } });
  };
}

test("tools/list and ordax_session agree on the merged catalog when Forge is projected", async () => {
  const calls: string[] = [];
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, fakeHandlers(), fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined,
    forgeAdapter(FORGE_META_TOOLS.map((name) => ({ name })), calls),
  );
  const listing = await (await gateway(listRequest(41))).json() as any;
  const listedNames = listing.result.tools.map((tool: { name: string }) => tool.name);
  assert.equal(listedNames.length, PRODUCT_MCP_DIRECT_TOOLS.size + FORGE_META_TOOLS.length);
  assert.deepEqual(listedNames.slice(PRODUCT_MCP_DIRECT_TOOLS.size), FORGE_META_TOOLS);
  for (const name of FORGE_META_TOOLS) assert.ok(listedNames.includes(name), name);

  const session = await (await gateway(callRequest(42, "ordax_session"))).json() as any;
  const content = session.result.structuredContent;
  assert.equal(content.ok, true);
  assert.equal(content.mcp_tool_count, listedNames.length);
  assert.deepEqual(content.mcp_tool_names, listedNames);
  assert.deepEqual(content.forge_tool_projection, { state: "projected", tool_count: FORGE_META_TOOLS.length });
  assert.match(content.mcp_tool_surface_revision, /^catalog-v1-[0-9a-f]{64}$/);
  assert.deepEqual(calls, ["tools/list", "tools/list"]);
});

test("without Forge transport both views agree on the product catalog alone", async () => {
  let routed = 0;
  const gateway = createCanonicalProductMcpGateway(
    ENV, fakeHandlers(), fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined,
    async () => { routed++; return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } }); },
  );
  const listing = await (await gateway(listRequest(43))).json() as any;
  const listedNames = listing.result.tools.map((tool: { name: string }) => tool.name);
  assert.equal(listedNames.length, PRODUCT_MCP_DIRECT_TOOLS.size);
  assert.ok(!listedNames.some((name: string) => name.startsWith("forge_") && name !== "forge_status" && name !== "forge_host_restart"));
  const session = await (await gateway(callRequest(44, "ordax_session"))).json() as any;
  const content = session.result.structuredContent;
  assert.equal(content.mcp_tool_count, PRODUCT_MCP_DIRECT_TOOLS.size);
  assert.deepEqual(content.mcp_tool_names, listedNames);
  assert.deepEqual(content.forge_tool_projection, { state: "not_configured", tool_count: 0 });
  assert.equal(routed, 0, "no Forge projection fetch without Forge transport");
});

test("Forge catalog failure fails both views closed with the same error", async () => {
  const failing = async (request: Request) => {
    const body = await request.json() as { method?: string; id?: unknown };
    if (body.method === "tools/list") return Response.json({ ok: false }, { status: 503 });
    return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "Method not found" } });
  };
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, fakeHandlers(), fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined, failing,
  );
  for (const response of [await gateway(listRequest(45)), await gateway(callRequest(46, "ordax_session"))]) {
    assert.equal(response.status, 503);
    const payload = await response.json() as any;
    assert.equal(payload.error.code, -32603);
    assert.equal(payload.error.message, "MCP catalog source unavailable");
  }
});

test("Forge catalog collision fails both views closed with the same error", async () => {
  const colliding = forgeAdapter([{ name: "computer_process_start" }], []);
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, fakeHandlers(), fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined, colliding,
  );
  for (const response of [await gateway(listRequest(47)), await gateway(callRequest(48, "ordax_session"))]) {
    assert.equal(response.status, 503);
    const payload = await response.json() as any;
    assert.equal(payload.error.code, -32603);
    assert.equal(payload.error.message, "MCP tool catalog collision");
  }
});

test("non-catalog tool calls never fetch the Forge projection", async () => {
  const calls: string[] = [];
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, fakeHandlers(), fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined,
    forgeAdapter(FORGE_META_TOOLS.map((name) => ({ name })), calls),
  );
  const response = await gateway(callRequest(49, "ordax_targets"));
  assert.equal(response.status, 200);
  assert.deepEqual(calls, []);
});

test("restricted allowlist agrees on both views with the projection", async () => {
  const calls: string[] = [];
  const allowed = new Set(["ordax_session", "ordax_targets"]);
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, fakeHandlers(), fetch, allowed, {}, undefined,
    forgeAdapter([{ name: "forge_connection_status" }, { name: "forge_app_status" }], calls),
  );
  const listing = await (await gateway(listRequest(50))).json() as any;
  const listedNames = listing.result.tools.map((tool: { name: string }) => tool.name);
  assert.deepEqual(listedNames,
    ["ordax_session", "ordax_targets", "forge_connection_status", "forge_app_status"]);
  const session = await (await gateway(callRequest(51, "ordax_session"))).json() as any;
  assert.deepEqual(session.result.structuredContent.mcp_tool_names, listedNames);
  assert.equal(session.result.structuredContent.mcp_tool_count, 4);
  assert.deepEqual(session.result.structuredContent.forge_tool_projection,
    { state: "projected", tool_count: 2 });
});
