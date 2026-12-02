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
  assert.equal(body.error, "forge_mcp_host_retired");
  assert.equal(body.canonical_endpoint, "https://mcp.ordax.com.br/mcp");
});

test("the legacy host retires MCP while temporarily accepting only authenticated native executor paths", async () => {
  const gateway = createCanonicalProductMcpGateway(ENV);
  const response = await gateway(new Request("https://forge-mcp.ordax.com.br/v1/forge/instance/presence", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  }));
  assert.ok(response.status === 401 || response.status === 403);
  const body = await response.json() as any;
  assert.notEqual(body.error, "forge_mcp_host_retired");
});

test("the legacy hostname rejects every non-MCP, non-native path", async () => {
  const gateway = createCanonicalProductMcpGateway(ENV);
  const response = await gateway(new Request("https://forge-mcp.ordax.com.br/unrecognized", {
    method: "POST", headers: { "content-type": "application/json" }, body: "{}",
  }));
  assert.equal(response.status, 410);
  const body = await response.json() as any;
  assert.equal(body.error, "forge_mcp_host_retired");
});

test("native Forge executor routes use the canonical OrdaX hostname and still require OAuth", async () => {
  const gateway = createCanonicalProductMcpGateway(ENV);
  const response = await gateway(new Request("https://mcp.ordax.com.br/v1/forge/instance/presence", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  }));
  assert.ok(response.status === 401 || response.status === 403);
  const body = await response.json() as any;
  assert.notEqual(body.error, "forge_mcp_host_retired");
});
