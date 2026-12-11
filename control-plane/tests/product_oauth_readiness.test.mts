import assert from "node:assert/strict";
import test from "node:test";
import { checkProductOAuthDiscovery } from "../cloudflare/src/product_oauth_readiness.ts";
import { createCanonicalProductMcpGateway } from "../cloudflare/src/product_mcp_entry.ts";

const ISSUER = "https://identity.ordax.test/auth/v1";
const DISCOVERY_URL = "https://identity.ordax.test/.well-known/oauth-authorization-server/auth/v1";
const metadata = () => ({
  issuer: ISSUER,
  authorization_endpoint: ISSUER + "/oauth/authorize",
  token_endpoint: ISSUER + "/oauth/token",
  registration_endpoint: ISSUER + "/oauth/clients",
  code_challenge_methods_supported: ["S256"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  response_types_supported: ["code"],
  token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
});
const response = (object: unknown, status = 200) => Response.json(object, { status });
const env = {
  PRODUCT_AUTH_ISSUER: ISSUER,
  PRODUCT_AUTH_AUDIENCE: "authenticated",
  PRODUCT_AUTH_JWKS_URL: ISSUER + "/.well-known/jwks.json",
  POSTGRES: { connectionString: "postgresql://localhost:6543/example" },
};
const handlers = {
  session: async () => response({ ok: true, session: { subject_id: "server-subject" } }),
  targets: async () => response({ ok: true, targets: [] }),
  getAction: async () => response({ ok: false, error: "not_found" }, 404),
};

test("ready uses canonical discovery URL with 5s deadline and rejects redirects", async () => {
  let calls = 0;
  const fake = (async (url: RequestInfo | URL, options?: RequestInit) => {
    calls++;
    assert.equal(url, DISCOVERY_URL);
    assert.equal(options?.redirect, "manual");
    assert.equal(options?.method, "GET");
    assert.equal(options?.headers && (options.headers as Record<string,string>).accept, "application/json");
    assert.ok(options?.signal instanceof AbortSignal);
    return response(metadata());
  }) as typeof fetch;
  assert.deepEqual(await checkProductOAuthDiscovery(ISSUER, fake), { ok: true, error: null });
  const run = createCanonicalProductMcpGateway(env, handlers, fake, undefined, {},
    async () => ({ ok: true, error: null }));
  const result = await run(new Request("https://platform.example/ready"));
  assert.equal(result.status, 200);
  assert.deepEqual(await result.json(), {
    ok: true,
    service: "ordax-platform-mcp",
    oauth_discovery_ready: true,
    postgres_ready: true,
    conversation_topology: "direct_oauth_mcp_client",
    model_relay: false,
    supports_attested_remote_reads: true,
    supports_remote_actions: true,
  });
  assert.equal(calls, 2);
});

test("unavailable OAuth authorization server does not turn configured variables into working OAuth", async () => {
  const unavailable = (async () => response({ code: 404, error_code: "feature_disabled" }, 404)) as typeof fetch;
  assert.deepEqual(await checkProductOAuthDiscovery(ISSUER, unavailable), {
    ok: false, error: "oauth_discovery_unavailable", upstream_http_status: 404,
  });
  const run = createCanonicalProductMcpGateway(env, handlers, unavailable);
  const status = await run(new Request("https://platform.example/ready"));
  assert.equal(status.status, 503);
  assert.deepEqual(await status.json(), {
    ok: false,
    service: "ordax-platform-mcp",
    oauth_discovery_ready: false,
    postgres_ready: null,
    conversation_topology: "direct_oauth_mcp_client",
    model_relay: false,
    supports_attested_remote_reads: false,
    supports_remote_actions: false,
    error: "oauth_discovery_unavailable",
    upstream_http_status: 404,
  });
  assert.equal(status.headers.get("cache-control"), "no-store");
  const health = await run(new Request("https://platform.example/health"));
  assert.equal(health.status, 200);
  assert.equal((await health.json()).auth_configured, true);
});

test("unconfigured and malformed issuer never initiate external fetch", async () => {
  let calls = 0;
  const fake = (async () => { calls++; throw new Error("unexpected external call"); }) as typeof fetch;
  const noConfig = createCanonicalProductMcpGateway({}, handlers, fake);
  const result = await noConfig(new Request("https://platform.example/ready"));
  assert.equal(result.status, 503);
  assert.equal((await result.json()).error, "platform_mcp_unconfigured");
  assert.deepEqual(await checkProductOAuthDiscovery("http://mcp.ordax.com.br", fake), {
    ok: false, error: "oauth_issuer_invalid",
  });
  assert.equal(calls, 0);
});

test("issuer, DCR, public PKCE and endpoint origins must match the canonical OAuth Server", async () => {
  for (const change of [
    { issuer: "https://another.supabase.co/auth/v1" },
    { registration_endpoint: "https://evil.example/auth/v1/oauth/clients" },
    { registration_endpoint: ISSUER + "/oauth/clients?secret=1" },
    { authorization_endpoint: "http://identity.ordax.test/auth/v1/oauth/authorize" },
    { token_endpoint: ISSUER + "//oauth/token" },
    { code_challenge_methods_supported: ["plain"] },
    { grant_types_supported: ["refresh_token"] },
    { response_types_supported: ["token"] },
    { token_endpoint_auth_methods_supported: ["client_secret_basic"] },
    { registration_endpoint: undefined },
  ]) {
    const fake = (async () => response({ ...metadata(), ...change })) as typeof fetch;
    const res = await checkProductOAuthDiscovery(ISSUER, fake);
    assert.equal(res.ok, false, JSON.stringify(change));
    assert.equal(res.error, "oauth_discovery_invalid");
  }
});

test("network errors, 302 responses, JSON parse errors and oversized bodies fail without credentials", async () => {
  for (const fake of [
    (async () => { throw new Error("private network diagnostics"); }) as typeof fetch,
    (async () => response({ redirect: true }, 302)) as typeof fetch,
    (async () => new Response("not json", { status: 200 })) as typeof fetch,
    (async () => new Response("x".repeat(65537), { status: 200 })) as typeof fetch,
    (async () => new Response("{}", { status: 200, headers: { "content-length": "999999" } })) as typeof fetch,
  ]) {
    const res = await checkProductOAuthDiscovery(ISSUER, fake);
    assert.equal(res.ok, false);
    assert.ok(["oauth_discovery_unavailable","oauth_discovery_invalid"].includes(String(res.error)));
  }
});

test("Worker readiness distinguishes failed fetch from unreadable metadata without exposing internal details", async () => {
  const failures = [
    {
      fetcher: (async () => { throw new Error("private token=supersecret"); }) as typeof fetch,
      stage: "fetch",
    },
    {
      fetcher: (async () => new Response("not valid JSON", { status: 200 })) as typeof fetch,
      stage: "read_metadata",
    },
    {
      fetcher: (async () => new Response("x".repeat(65537), { status: 200 })) as typeof fetch,
      stage: "read_metadata",
    },
  ];
  for (const { fetcher, stage } of failures) {
    const result = await checkProductOAuthDiscovery(ISSUER, fetcher);
    assert.deepEqual(result, {
      ok: false, error: "oauth_discovery_unavailable", failure_stage: stage,
    });
    const gateway = createCanonicalProductMcpGateway(env, handlers, fetcher);
    const reply = await gateway(new Request("https://platform.example/ready"));
    assert.equal(reply.status, 503);
    const body = await reply.json();
    assert.equal(body.failure_stage, stage);
    assert.equal(body.error, "oauth_discovery_unavailable");
    assert.equal(body.supports_attested_remote_reads, false);
    assert.equal(body.supports_remote_actions, false);
    assert.doesNotMatch(JSON.stringify(body), /supersecret|private token/i);
  }
});

test("HTTP denial is separate from upstream transport failure", async () => {
  const fetcher = (async () => response({ error: "secret response" }, 403)) as typeof fetch;
  const result = await checkProductOAuthDiscovery(ISSUER, fetcher);
  assert.deepEqual(result, {
    ok: false, error: "oauth_discovery_unavailable", upstream_http_status: 403,
  });
  assert.equal("failure_stage" in result, false);
});

test("Cloudflare-safe redirect=manual never follows a third-party OAuth discovery redirect", async () => {
  let called = false;
  const fake = (async (_url: RequestInfo | URL, options?: RequestInit) => {
    called = true;
    assert.equal(options?.redirect, "manual");
    return new Response(null, {
      status: 302, headers: { location: "https://evil.example/collect" },
    });
  }) as typeof fetch;
  const answer = await checkProductOAuthDiscovery(ISSUER, fake);
  assert.equal(called, true);
  assert.deepEqual(answer, {
    ok: false, error: "oauth_discovery_unavailable", upstream_http_status: 302,
  });
});

test("a first-party root HTTPS issuer uses standard OAuth authorization-server discovery", async () => {
  const issuer = "https://mcp.ordax.com.br";
  const expectedDiscovery = "https://mcp.ordax.com.br/.well-known/oauth-authorization-server";
  const firstPartyMetadata = {
    issuer,
    authorization_endpoint: issuer + "/authorize",
    token_endpoint: issuer + "/oauth/token",
    registration_endpoint: issuer + "/oauth/register",
    client_id_metadata_document_supported: true,
    code_challenge_methods_supported: ["S256"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    response_types_supported: ["code"],
    token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
    authorization_response_iss_parameter_supported: true,
    resource_parameter_supported: true,
  };
  let calls = 0;
  const fake = (async (url: RequestInfo | URL, options?: RequestInit) => {
    calls++;
    assert.equal(url, expectedDiscovery);
    assert.equal(options?.redirect, "manual");
    return response(firstPartyMetadata);
  }) as typeof fetch;
  assert.deepEqual(await checkProductOAuthDiscovery(issuer, fake), { ok: true, error: null });
  assert.equal(calls, 1);
});

test("a path-based first-party issuer keeps metadata and endpoints inside its own origin scope", async () => {
  const issuer = "https://identity.ordax.com.br/oauth";
  const expectedDiscovery = "https://identity.ordax.com.br/.well-known/oauth-authorization-server/oauth";
  const pathMetadata = {
    issuer,
    authorization_endpoint: issuer + "/authorize",
    token_endpoint: issuer + "/token",
    registration_endpoint: issuer + "/register",
    code_challenge_methods_supported: ["S256"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    response_types_supported: ["code"],
    token_endpoint_auth_methods_supported: ["none"],
  };
  const fake = (async (url: RequestInfo | URL) => {
    assert.equal(url, expectedDiscovery);
    return response(pathMetadata);
  }) as typeof fetch;
  assert.deepEqual(await checkProductOAuthDiscovery(issuer, fake), { ok: true, error: null });

  const escapedEndpoint = (async () => response({
    ...pathMetadata,
    token_endpoint: "https://identity.ordax.com.br/other/token",
  })) as typeof fetch;
  assert.deepEqual(await checkProductOAuthDiscovery(issuer, escapedEndpoint), {
    ok: false, error: "oauth_discovery_invalid",
  });
});

test("issuer values with credentials, query, fragment, encoded separators or non-canonical paths fail before fetch", async () => {
  let calls = 0;
  const fake = (async () => { calls++; throw new Error("unexpected fetch"); }) as typeof fetch;
  for (const issuer of [
    "https://user:pass@mcp.ordax.com.br",
    "https://mcp.ordax.com.br?tenant=1",
    "https://mcp.ordax.com.br/#fragment",
    "https://mcp.ordax.com.br/auth%2fv1",
    "https://mcp.ordax.com.br/auth/../v1",
    "https://mcp.ordax.com.br/",
  ]) {
    assert.deepEqual(await checkProductOAuthDiscovery(issuer, fake), {
      ok: false, error: "oauth_issuer_invalid",
    }, issuer);
  }
  assert.equal(calls, 0);
});
