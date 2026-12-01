import assert from "node:assert/strict";
import test from "node:test";
import { createCanonicalProductMcpGateway } from "../cloudflare/src/product_mcp_entry.ts";

const ENV = Object.freeze({
  PRODUCT_AUTH_ISSUER: "https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1",
  PRODUCT_AUTH_AUDIENCE: "authenticated",
  PRODUCT_AUTH_JWKS_URL: "https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1/.well-known/jwks.json",
  POSTGRES: { connectionString: "postgresql://localhost:6543/example" },
});

test("the former Forge MCP path is retired with the canonical OrdaX endpoint", async () => {
  const gateway = createCanonicalProductMcpGateway(ENV);
  const response = await gateway(new Request("https://forge-mcp.ordax.com.br/mcp", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  }));
  assert.equal(response.status, 410);
  const body = await response.json() as any;
  assert.equal(body.error, "forge_mcp_endpoint_retired");
  assert.equal(body.canonical_endpoint, "https://mcp.ordax.com.br/mcp");
});

test("the old Forge hostname still routes native executor paths, not an MCP registration", async () => {
  const gateway = createCanonicalProductMcpGateway(ENV);
  const response = await gateway(new Request("https://forge-mcp.ordax.com.br/v1/forge/instance/presence", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  }));
  // No valid OAuth identity is supplied: the native gateway must deny the
  // operation itself rather than treating the hostname as a retired MCP path.
  assert.notEqual(response.status, 410);
  assert.ok(response.status === 401 || response.status === 403);
});
