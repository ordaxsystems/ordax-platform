import assert from "node:assert/strict";
import test from "node:test";

import { handleOrdaxMcp, verifiedMcpRetryDigest } from "../cloudflare/src/mcp_http.ts";

const CLIENT = "11111111-1111-4111-8111-111111111111";
const SESSION = "chatgpt-session-abcdefgh";
const sessionPayload = { session: { client_id: CLIENT } };

const params = (name: string, args: Record<string, unknown>) => ({
  name,
  arguments: args,
  _meta: { "openai/session": SESSION },
});

test("MCP retry correlation distinguishes sequential JSON-RPC id reuse", async () => {
  const first = await verifiedMcpRetryDigest(
    sessionPayload, 1, params("computer_directory_create", {
      device_id: "22222222-2222-4222-8222-222222222222",
      path: "C:/one",
      parents: true,
    }),
  );
  const differentTool = await verifiedMcpRetryDigest(
    sessionPayload, 1, params("computer_terminal_exec", {
      device_id: "22222222-2222-4222-8222-222222222222",
      argv: ["cmd", "/c", "echo", "two"],
    }),
  );
  const differentPayload = await verifiedMcpRetryDigest(
    sessionPayload, 1, params("computer_directory_create", {
      device_id: "22222222-2222-4222-8222-222222222222",
      path: "C:/two",
      parents: true,
    }),
  );

  assert.match(first ?? "", /^[a-f0-9]{64}$/);
  assert.notEqual(first, differentTool);
  assert.notEqual(first, differentPayload);
  assert.notEqual(differentTool, differentPayload);
});

test("MCP retry correlation remains stable for the exact semantic retry", async () => {
  const first = await verifiedMcpRetryDigest(
    sessionPayload, "7", params("computer_terminal_exec", {
      device_id: "22222222-2222-4222-8222-222222222222",
      argv: ["cmd", "/c", "echo", "stable"],
      timeout_seconds: 30,
    }),
  );
  const reordered = await verifiedMcpRetryDigest(
    sessionPayload, "7", params("computer_terminal_exec", {
      timeout_seconds: 30,
      argv: ["cmd", "/c", "echo", "stable"],
      device_id: "22222222-2222-4222-8222-222222222222",
    }),
  );
  const numericId = await verifiedMcpRetryDigest(
    sessionPayload, 7, params("computer_terminal_exec", {
      device_id: "22222222-2222-4222-8222-222222222222",
      argv: ["cmd", "/c", "echo", "stable"],
      timeout_seconds: 30,
    }),
  );

  const changedWaitOnly = await verifiedMcpRetryDigest(
    sessionPayload, "7", params("computer_terminal_exec", {
      device_id: "22222222-2222-4222-8222-222222222222",
      argv: ["cmd", "/c", "echo", "stable"],
      timeout_seconds: 30,
      wait_for_completion_ms: 20000,
    }),
  );

  assert.equal(first, reordered);
  assert.equal(first, changedWaitOnly, "response wait policy cannot create a second device effect");
  assert.notEqual(first, numericId, "JSON-RPC id type remains part of retry identity");
});

test("initialize issues a standard MCP session header for external clients", async () => {
  let observedDigest: string | null | undefined;
  const handlers = {
    session: async () => Response.json({ ok: true, session: { client_id: CLIENT } }),
    createAction: async (_request: Request, retryDigest?: string | null) => {
      observedDigest = retryDigest;
      return Response.json({
        ok: true, device_id: "22222222-2222-4222-8222-222222222222",
        request_id: "33333333-3333-4333-8333-333333333333", status: "queued",
      }, { status: 202 });
    },
  };
  const response = await handleOrdaxMcp(new Request("https://mcp.example/mcp", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "claude", version: "1" } },
    }),
  }), handlers as any);
  assert.equal(response.status, 200);
  assert.match(response.headers.get("Mcp-Session-Id") ?? "", /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
  assert.equal(response.headers.get("Mcp-Protocol-Version"), "2025-06-18");

  // The client must echo the issued session ID; the gateway then derives the
  // stable retry digest for a non-OpenAI tools/call envelope.
  const sessionId = response.headers.get("Mcp-Session-Id")!;
  const callResponse = await handleOrdaxMcp(new Request("https://mcp.example/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", "Mcp-Session-Id": sessionId },
    body: JSON.stringify({
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "computer_access_status", arguments: {
        device_id: "22222222-2222-4222-8222-222222222222", wait_for_completion_ms: 0,
      } },
    }),
  }), handlers as any);
  assert.equal(callResponse.status, 200);
  assert.match(observedDigest ?? "", /^[a-f0-9]{64}$/);
});

test("standard MCP session IDs provide retry correlation for non-OpenAI clients", async () => {
  const genericParams = {
    name: "computer_terminal_exec",
    arguments: {
      device_id: "22222222-2222-4222-8222-222222222222",
      argv: ["cmd", "/c", "echo", "claude"],
    },
  };
  const first = await verifiedMcpRetryDigest(
    sessionPayload, 1, genericParams, "claude-mcp-session-1234567890",
  );
  const retry = await verifiedMcpRetryDigest(
    sessionPayload, 1, genericParams, "claude-mcp-session-1234567890",
  );
  const otherSession = await verifiedMcpRetryDigest(
    sessionPayload, 1, genericParams, "different-mcp-session-123456789",
  );
  assert.match(first ?? "", /^[a-f0-9]{64}$/);
  assert.equal(first, retry);
  assert.notEqual(first, otherSession);
});

test("MCP retry correlation still requires verified client/session metadata", async () => {
  assert.equal(await verifiedMcpRetryDigest(
    { session: { client_id: "not-a-uuid" } }, 1,
    params("computer_access_status", { device_id: "22222222-2222-4222-8222-222222222222" }),
  ), null);
  assert.equal(await verifiedMcpRetryDigest(
    sessionPayload, 1, {
      name: "computer_access_status",
      arguments: { device_id: "22222222-2222-4222-8222-222222222222" },
      _meta: { "openai/session": "bad" },
    },
  ), null);
});

test("removed Forge native namespace is ignored by retry correlation", async () => {
  const base = {
    name: "computer_terminal_exec",
    arguments: {
      device_id: "22222222-2222-4222-8222-222222222222",
      argv: ["cmd", "/c", "echo", "native"],
    },
  };
  const nativeOnly = { ...base, _meta: { "ordax/native-session": "N".repeat(43) } };
  // No standard session id either: a native value alone correlates nothing.
  assert.equal(await verifiedMcpRetryDigest(sessionPayload, 1, nativeOnly), null);
  // With a standard MCP session id, the digest comes from the session id —
  // the native value contributes nothing and cannot change the digest.
  const withSession = await verifiedMcpRetryDigest(
    sessionPayload, 1, nativeOnly, "claude-mcp-session-1234567890",
  );
  const withoutNative = await verifiedMcpRetryDigest(
    sessionPayload, 1, base, "claude-mcp-session-1234567890",
  );
  assert.match(withSession ?? "", /^[a-f0-9]{64}$/);
  assert.equal(withSession, withoutNative);
  // A native value next to a ChatGPT marker does not deny or override it:
  // the legacy marker still correlates until its 2027-03-31 cut, and the
  // native value is simply ignored.
  const chatgptOnly = { ...base, _meta: { "openai/session": SESSION } };
  const chatgptPlusNative = {
    ...base,
    _meta: { "openai/session": SESSION, "ordax/native-session": "N".repeat(43) },
  };
  assert.equal(
    await verifiedMcpRetryDigest(sessionPayload, 1, chatgptPlusNative),
    await verifiedMcpRetryDigest(sessionPayload, 1, chatgptOnly),
  );
});
