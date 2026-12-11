import assert from "node:assert/strict";
import test from "node:test";
import { mcpCatalogRevision, handleOrdaxMcp, ORDAX_MCP_OPERATIONAL_PROTOCOL, ORDAX_MCP_INSTRUCTIONS } from "../cloudflare/src/mcp_http.ts";

test("MCP revision is a deterministic digest of tool schemas and annotations", async () => {
  const catalog = [
    {
      name: "computer_process_start",
      description: "Start device process",
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
      inputSchema: { type: "object", required: ["device_id", "argv"] },
    },
  ];
  const initial = await mcpCatalogRevision(catalog);
  assert.match(initial, /^catalog-v1-[0-9a-f]{64}$/);
  assert.equal(initial, await mcpCatalogRevision(catalog));
  assert.notEqual(initial, await mcpCatalogRevision([
    ...catalog,
    { name: "computer_process_stop", inputSchema: { type: "object" } },
  ]));
  assert.notEqual(initial, await mcpCatalogRevision([
    { ...catalog[0], annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false } },
  ]));
  assert.notEqual(initial, await mcpCatalogRevision([
    { ...catalog[0], inputSchema: { type: "object", required: ["device_id", "argv", "cwd"] } },
  ]));
});


test("operational guidance is one versioned projection, without dispatch", async () => {
  let dispatched = 0;
  const handlers = {
    session: async () => Response.json({ ok: true }),
    targets: async () => { throw new Error("unexpected target lookup"); },
    createAction: async () => { dispatched++; return Response.json({ ok: false }); },
    getAction: async () => { throw new Error("unexpected receipt lookup"); },
  };
  const call = async (method: string, params: Record<string, unknown> = {}) => {
    const response = await handleOrdaxMcp(new Request("https://ordax.example/mcp", {
      method: "POST", headers: { "content-type": "application/json", authorization: "Bearer fixture" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }), handlers);
    return (await response.json()).result;
  };
  const catalog = await call("tools/list");
  const actionList = catalog.tools.find((tool: { name: string }) => tool.name === "ordax_action_list");
  assert.ok(actionList, "ordax_action_list must be advertised");
  assert.deepEqual(actionList.inputSchema.required, ["device_id"]);
  assert.ok(actionList.inputSchema.properties.device_id, "action history must require the explicit device");

  const init = await call("initialize", { protocolVersion: "2025-03-26" });
  assert.equal(init.instructions, ORDAX_MCP_INSTRUCTIONS);
  const session = await call("tools/call", { name: "ordax_session", arguments: {} });
  assert.deepEqual(session.structuredContent.operational_protocol, ORDAX_MCP_OPERATIONAL_PROTOCOL);
  assert.equal(ORDAX_MCP_OPERATIONAL_PROTOCOL.revision, "ordax.mcp.operational-protocol/6");
  assert.equal(ORDAX_MCP_OPERATIONAL_PROTOCOL.guidance_only, true);
  const ruleIds = new Set(ORDAX_MCP_OPERATIONAL_PROTOCOL.rules.map(rule => rule.id));
  for (const id of ["long_tasks", "recovery", "receipts", "progress", "remote", "completion", "schema_refresh", "grant_refresh", "continuous_evolution", "boundaries"]) {
    assert.ok(ruleIds.has(id), `missing operational rule: ${id}`);
  }
  assert.match(ORDAX_MCP_INSTRUCTIONS, /ORDAX_MISSION_SPEC/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /ORDAX_MISSION_RESUME_REF/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /ORDAX_MISSION_IDEMPOTENCY_KEY/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /start request was accepted/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /duplicate active\/unreconciled processes/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /Remote Desktop Commander/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /verification_required/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /primary authorized executor/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /single public MCP entry for any signed Product MCP client/);
  assert.doesNotMatch(ORDAX_MCP_INSTRUCTIONS, /ADR-033 defines OrdaX MCP/);
  assert.doesNotMatch(ORDAX_MCP_INSTRUCTIONS, /For ChatGPT, ADR-033/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /never register a second public Forge MCP endpoint/i);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /live Forge App-owned typed tool catalog/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /Platform owns the public MCP protocol/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /Forge App owns the Forge product/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /Runtime owns local device execution/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /do not duplicate them in Runtime SQLite/i);
  assert.doesNotMatch(ORDAX_MCP_INSTRUCTIONS, /independent Forge MCP/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /connected MCP tool input schema/);
  assert.match(ORDAX_MCP_INSTRUCTIONS, /refresh or reconnect the Forge MCP catalog/);
  assert.equal(dispatched, 0);
});
