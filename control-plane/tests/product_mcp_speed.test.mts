import assert from "node:assert/strict";
import test from "node:test";
import {
  handleOrdaxMcp,
  listToolsPage,
  encodeToolsListCursor,
  decodeToolsListCursor,
  TOOLS_LIST_PAGE_SIZE,
} from "../cloudflare/src/mcp_http.ts";

const acceptedId = "11111111-1111-4111-8111-111111111111";
const device = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

const sessionHandlers = {
  session: async () => Response.json({ ok: true }),
  targets: async () => Response.json({ ok: true, targets: [] }),
  createAction: async () => Response.json({ ok: true, request_id: acceptedId }),
  getAction: async () => Response.json({ ok: false }, { status: 404 }),
};

async function toolsList(params?: Record<string, unknown>) {
  const response = await handleOrdaxMcp(new Request("https://ordax.example/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", ...(params ? { params } : {}) }),
  }), sessionHandlers);
  return response.json() as Promise<any>;
}

async function callQueuedAction(handlers: any, waitMs: number) {
  const response = await handleOrdaxMcp(new Request("https://ordax.example/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: {
      name: "git_status", arguments: { device_id: "device-1", project: "review", wait_for_completion_ms: waitMs },
    } }),
  }), handlers);
  const { result } = await response.json();
  return result;
}

// --- tools/list: backward compatibility ---

test("tools/list without params returns the full catalog exactly as before", async () => {
  const { result } = await toolsList();
  // Unfiltered handler catalog; the live gateway filters it to 92 via its
  // allowlist. Assert shape, not a frozen count.
  assert.ok(result.tools.length > 90);
  assert.equal(Object.hasOwn(result, "nextCursor"), false);
  assert.equal(result.tools[0].name, "ordax_session");
  assert.ok(result.tools[0].inputSchema);
});

test("tools/list summary:false without paging is the current full list", async () => {
  const { result } = await toolsList({ summary: false });
  const { result: full } = await toolsList();
  assert.deepEqual(result, full);
  assert.ok(result.tools[0].inputSchema);
});

test("tools/list summary returns names and descriptions only", async () => {
  const { result } = await toolsList({ summary: true });
  const { result: full } = await toolsList();
  assert.equal(result.tools.length, full.tools.length);
  assert.equal(Object.hasOwn(result, "nextCursor"), false);
  for (const tool of result.tools) {
    assert.deepEqual(Object.keys(tool).sort(), ["description", "name", "title"]);
  }
});

// --- tools/list: cursor pagination ---

test("tools/list pages walk the full catalog in order without duplicates", async () => {
  const seen: string[] = [];
  let cursor: string | undefined;
  let pages = 0;
  do {
    const { result } = await toolsList(cursor ? { cursor } : { pageSize: TOOLS_LIST_PAGE_SIZE });
    assert.ok(result.tools.length > 0 && result.tools.length <= TOOLS_LIST_PAGE_SIZE);
    for (const tool of result.tools) seen.push(tool.name);
    cursor = result.nextCursor;
    pages++;
    assert.ok(pages <= 10, "pagination must terminate");
  } while (cursor);
  const { result: full } = await toolsList();
  assert.equal(pages, Math.ceil(full.tools.length / TOOLS_LIST_PAGE_SIZE));
  assert.equal(seen.length, full.tools.length);
  assert.equal(new Set(seen).size, full.tools.length);
  assert.deepEqual(seen, full.tools.map((tool: any) => tool.name));
});

test("tools/list summary pages keep the slim shape on every page", async () => {
  const { result } = await toolsList({ pageSize: 10, summary: true });
  assert.equal(result.tools.length, 10);
  assert.ok(typeof result.nextCursor === "string");
  for (const tool of result.tools) {
    assert.deepEqual(Object.keys(tool).sort(), ["description", "name", "title"]);
  }
  const { result: next } = await toolsList({ cursor: result.nextCursor });
  assert.equal(next.tools.length, 10);
  assert.deepEqual(Object.keys(next.tools[0]).sort(), ["description", "name", "title"]);
  assert.notEqual(next.tools[0].name, result.tools[0].name);
});

test("tools/list rejects a malformed cursor, page size and unknown params", async () => {
  for (const params of [
    { cursor: "not-a-cursor!!!" },
    { cursor: encodeToolsListCursor({ offset: 0, summary: false, pageSize: 0 }) },
    { pageSize: 0 },
    { pageSize: 201 },
    { pageSize: "25" },
    { summary: "yes" },
    { limit: 10 },
  ]) {
    const { error } = await toolsList(params);
    assert.equal(error.code, -32602, JSON.stringify(params));
  }
});

test("tools/list cursor round-trips its offset, summary flag and page size", () => {
  const cursor = { offset: 50, summary: true, pageSize: 25 };
  assert.deepEqual(decodeToolsListCursor(encodeToolsListCursor(cursor)), cursor);
  assert.equal(decodeToolsListCursor(""), null);
  assert.equal(decodeToolsListCursor(42), null);
  assert.equal(decodeToolsListCursor("!!!"), null);
});

test("listToolsPage returns null for invalid params and the full list by default", () => {
  const definitions = [{ name: "a" }, { name: "b" }, { name: "c" }];
  assert.deepEqual(listToolsPage(definitions, {}), { tools: definitions });
  assert.equal(listToolsPage(definitions, { cursor: "bad" }), null);
  assert.equal(listToolsPage(definitions, { pageSize: 0 }), null);
  assert.deepEqual(listToolsPage(definitions, { pageSize: 2 }), {
    tools: [{ name: "a" }, { name: "b" }],
    nextCursor: encodeToolsListCursor({ offset: 2, summary: false, pageSize: 2 }),
  });
});

// --- poll: request-local authorization cache ---

test("fresh queued enqueue skips the redundant first SQL read when no hint arrives", async () => {
  let reads = 0;
  const result = await callQueuedAction({
    session: async () => Response.json({ ok: true }),
    targets: async () => Response.json({ ok: true, targets: [] }),
    createAction: async () => Response.json({ ok: true, request_id: acceptedId, status: "queued" }),
    verifiedActionDeviceId: device,
    waitForCompletion: async () => "unavailable",
    getAction: async () => {
      reads++;
      return Response.json({ ok: true, action: {
        request_id: acceptedId, device_id: device, action: "git.status",
        status: "queued", result: null,
      } });
    },
  }, 200);
  assert.equal(reads, 1, "one fresh SQL read, not a t=0 re-read plus a delayed read");
  assert.equal(result.structuredContent.pending, true);
  assert.equal(result.structuredContent.action.status, "queued");
});

test("poll cache never serves a state: the projection still comes from fresh SQL", async () => {
  let reads = 0;
  const result = await callQueuedAction({
    session: async () => Response.json({ ok: true }),
    targets: async () => Response.json({ ok: true, targets: [] }),
    createAction: async () => Response.json({ ok: true, request_id: acceptedId, status: "queued" }),
    verifiedActionDeviceId: device,
    waitForCompletion: async () => "unavailable",
    getAction: async () => {
      reads++;
      return Response.json({ ok: true, action: {
        request_id: acceptedId, device_id: device, action: "git.status",
        status: "succeeded", result: { ok: true },
      } });
    },
  }, 2000);
  assert.equal(reads, 1);
  assert.equal(result.structuredContent.pending, false);
  assert.equal(result.structuredContent.action.status, "succeeded");
});
