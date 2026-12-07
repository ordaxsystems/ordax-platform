import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  centralSessionMarker, openCentralSessionFromMcp, resolveCentralSessionFromMcp,
} from "../cloudflare/src/product_central_device_session.ts";
import { env, owner, token, withIssuer } from "./product_mcp_test_fixtures.mts";

// 2026-12-07: the "openai/session" and "ordax/native-session" admission
// namespaces were removed (owner order; PR #467's compatibility decision
// superseded). Admission is generic-only: any signed Product MCP OAuth
// client is admitted on its own client_id. These tests prove the removed
// namespaces no longer open, select or distinguish a session.
const FORGE_CLIENT = "6a94ae80-a59c-4f48-a32c-2e15da34374f";
const OTHER_CLIENT = "202fd3e1-b058-4531-8750-82c57e4b6ca0";
const DEVICE = "22222222-2222-4222-8222-222222222222";
const NONCE = "N".repeat(43);
const legacyRequest = (jwt: string, meta: Record<string, unknown>) =>
  new Request("https://mcp.ordax.com.br/mcp", {
    method: "POST", headers: {
      authorization: "Bearer " + jwt, "content-type": "application/json",
    },
    body: JSON.stringify({
      jsonrpc: "2.0", id: "no-legacy-test", method: "tools/call",
      params: {
        name: "ordax_session",
        arguments: { device_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" },
        _meta: meta,
      },
    }),
  });

test("removed vendor namespaces never produce a session marker", async () => {
  await withIssuer(async () => {
    const jwt = await token({ client_id: FORGE_CLIENT });
    for (const meta of [
      { "ordax/native-session": NONCE },
      { "openai/session": "original-chatgpt-session-123" },
      { "ordax/native-session": NONCE, "openai/session": "chatgpt-marker-123456" },
      {},
    ]) {
      assert.equal(
        await centralSessionMarker(legacyRequest(jwt, meta), env),
        "product-mcp-v1:" + FORGE_CLIENT,
        JSON.stringify(meta),
      );
    }
  });
});

test("Forge OAuth client opens a Central session on generic admission, nonce ignored", async () => {
  await withIssuer(async () => {
    const jwt = await token({ client_id: FORGE_CLIENT });
    let input: any = null;
    const result = await openCentralSessionFromMcp(legacyRequest(jwt, { "ordax/native-session": NONCE }), env, {
      open: async (_env, body) => {
        input = body;
        return {
          ok: true, status: "awaiting_owner", device_id: DEVICE,
          challenge_id: "33333333-3333-4333-8333-333333333333",
          expires_at: new Date(Date.now() + 60_000).toISOString(),
        };
      },
    });
    assert.equal(result.status, 202);
    assert.deepEqual(input, {
      ownerUserId: owner, clientId: FORGE_CLIENT,
      sessionSha256: createHash("sha256").update("product-mcp-v1:" + FORGE_CLIENT).digest("hex"),
    });
    assert.equal(Object.prototype.hasOwnProperty.call(input, "deviceId"), false);
    assert.equal((await result.json()).status, "awaiting_owner");
  });
});

test("no Forge instance binding or native rollout flag is consulted for admission", async () => {
  await withIssuer(async () => {
    const jwt = await token({ client_id: FORGE_CLIENT });
    // The old native path called resolveForgeMcpInstance and required
    // FORGE_NATIVE_DELEGATION_ENABLED. Neither exists anymore: admission
    // takes no authorizeNativeClient dependency and no native flag.
    const { PRODUCT_GENERIC_MCP_SESSION_ENABLED: _removed, ...noFlag } = env as any;
    const denied = await openCentralSessionFromMcp(legacyRequest(jwt, { "ordax/native-session": NONCE }), noFlag, {
      open: async () => { throw Error("flag-gated generic admission must deny first"); },
    });
    assert.equal(denied.status, 409);
    assert.equal((await denied.json()).error, "central_session_marker_required");
    // With the generic flag on, the same request opens without any native
    // authorization callback at all.
    let opened = 0;
    const allowed = await openCentralSessionFromMcp(legacyRequest(jwt, { "ordax/native-session": NONCE }), env, {
      open: async () => {
        opened++;
        return { ok: true, status: "bound", device_id: DEVICE };
      },
    });
    assert.equal(allowed.status, 200);
    assert.equal(opened, 1);
  });
});

test("a legacy marker cannot make one OAuth client open another client's session", async () => {
  await withIssuer(async () => {
    const foreign = await token({ client_id: OTHER_CLIENT });
    const forge = await token({ client_id: FORGE_CLIENT });
    // Any signed client is admitted — but only for its OWN client_id. A
    // foreign client presenting the Forge nonce opens its own generic
    // session, never the Forge client's.
    let input: any = null;
    const response = await openCentralSessionFromMcp(legacyRequest(foreign, { "ordax/native-session": NONCE }), env, {
      open: async (_env, body) => {
        input = body;
        return { ok: true, status: "bound", device_id: DEVICE };
      },
    });
    assert.equal(response.status, 200);
    assert.equal(input.clientId, OTHER_CLIENT);
    assert.equal(
      input.sessionSha256,
      createHash("sha256").update("product-mcp-v1:" + OTHER_CLIENT).digest("hex"),
    );
    // A malformed legacy nonce is ignored, not a denial: the Forge client
    // still opens its own generic session.
    let opens = 0;
    for (const req of [
      legacyRequest(forge, { "ordax/native-session": "short" }),
      legacyRequest(forge, { "ordax/native-session": "A".repeat(42) + "!" }),
    ]) {
      const opened = await openCentralSessionFromMcp(req, env, {
        open: async () => {
          opens++;
          return { ok: true, status: "bound", device_id: DEVICE };
        },
      });
      assert.equal(opened.status, 200);
    }
    assert.equal(opens, 2);
    // With no signed OAuth token at all, legacy markers admit nothing.
    let denied = 0;
    const unsigned = await openCentralSessionFromMcp(new Request("https://mcp.ordax.com.br/mcp", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: {
          name: "ordax_session", arguments: {},
          _meta: { "ordax/native-session": NONCE },
        },
      }),
    }), env, {
      open: async () => {
        denied++;
        throw Error("unauthorized challenge");
      },
    });
    assert.equal(unsigned.status, 409);
    assert.equal(denied, 0);
  });
});

test("legacy marker never converts an unbound session into a device authorization", async () => {
  await withIssuer(async () => {
    const jwt = await token({ client_id: FORGE_CLIENT });
    let resolved = 0;
    const result = await resolveCentralSessionFromMcp(legacyRequest(jwt, { "ordax/native-session": NONCE }), env, {
      resolve: async (_env, input) => {
        resolved++;
        assert.equal(input.clientId, FORGE_CLIENT);
        assert.equal(
          input.sessionSha256,
          createHash("sha256").update("product-mcp-v1:" + FORGE_CLIENT).digest("hex"),
        );
        return { ok: false, error: "central_session_unbound" };
      },
    });
    assert.equal(resolved, 1);
    assert.deepEqual(result, { ok: false, error: "central_session_unbound" });
  });
});
