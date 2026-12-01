import assert from "node:assert/strict";
import test from "node:test";
import { handleOrdaxMcp } from "../cloudflare/src/mcp_http.ts";

const OWNER = "11111111-1111-4111-8111-111111111111";
const CLIENT = "22222222-2222-4222-8222-222222222222";

const forgeProjectTool = {
  name: "forge_projects_list",
  description: "List accessible Forge projects.",
  inputSchema: { type: "object", properties: {}, required: [], additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};

const session = async () => Response.json({
  ok: true,
  session: { subject_id: OWNER, client_id: CLIENT, client_kind: "product-mcp" },
});
const handlers = (overrides: Record<string, unknown> = {}) => ({
  session,
  targets: async () => Response.json({ ok: true, targets: [] }),
  createAction: async () => Response.json({ ok: false, error: "unexpected_product_action" }, { status: 400 }),
  getAction: async () => Response.json({ ok: false, error: "not_found" }, { status: 404 }),
  listDynamicTools: async () => [forgeProjectTool],
  callDynamicTool: async () => ({
    content: [{ type: "text", text: JSON.stringify({ ok: true, source: "forge-app" }) }],
    structuredContent: { ok: true, source: "forge-app" },
  }),
  ...overrides,
});

function rpc(body: unknown): Request {
  return new Request("https://mcp.ordax.com.br/mcp", {
    method: "POST",
    headers: { authorization: "Bearer test", "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

test("canonical tools/list merges the live Forge App catalog without duplicating OrdaX tools", async () => {
  const response = await handleOrdaxMcp(rpc({
    jsonrpc: "2.0", id: 1, method: "tools/list", params: {},
  }), handlers({
    listDynamicTools: async () => [
      forgeProjectTool,
      { ...forgeProjectTool, name: "forge_status" },
    ],
  }));
  assert.equal(response.status, 200);
  const payload = await response.json() as any;
  const names = payload.result.tools.map((tool: any) => tool.name);
  assert.equal(names.filter((name: string) => name === "forge_projects_list").length, 1);
  assert.equal(names.filter((name: string) => name === "forge_status").length, 1);
});

test("canonical tools/call dispatches an App-owned Forge method through the internal handler", async () => {
  let received: any = null;
  const response = await handleOrdaxMcp(rpc({
    jsonrpc: "2.0", id: "forge-call-1", method: "tools/call",
    params: { name: "forge_projects_list", arguments: {} },
  }), handlers({
    callDynamicTool: async (_request: Request, message: any) => {
      received = message;
      return {
        content: [{ type: "text", text: JSON.stringify({ ok: true, source: "forge-app" }) }],
        structuredContent: { ok: true, source: "forge-app" },
      };
    },
  }));
  assert.equal(response.status, 200);
  const payload = await response.json() as any;
  assert.equal(received.params.name, "forge_projects_list");
  assert.equal(payload.result.structuredContent.source, "forge-app");
  assert.equal(payload.result.isError, undefined);
});

test("an unknown non-Forge method cannot use the dynamic App bridge", async () => {
  let dispatched = false;
  const response = await handleOrdaxMcp(rpc({
    jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: "unknown_tool", arguments: {} },
  }), handlers({
    callDynamicTool: async () => {
      dispatched = true;
      return { structuredContent: { ok: true } };
    },
  }));
  const payload = await response.json() as any;
  assert.equal(payload.error.code, -32601);
  assert.equal(dispatched, false);
});
