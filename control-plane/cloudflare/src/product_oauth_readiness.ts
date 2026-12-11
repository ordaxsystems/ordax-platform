/**
 * OAuth 2.1 discovery readiness for the configured first-party Product issuer.
 *
 * The issuer is configuration, not a vendor identity. Readiness verifies public
 * metadata only; it never creates users, registers clients, grants device access,
 * reads secrets or authorizes a model/Runtime.
 */
const MAX_METADATA_BYTES = 64 * 1024;
const DISCOVERY_PATH = "/.well-known/oauth-authorization-server";

export type ProductOAuthDiscovery = Readonly<{
  ok: boolean;
  error: "oauth_issuer_invalid" | "oauth_discovery_unavailable" | "oauth_discovery_invalid" | null;
  upstream_http_status?: number;
  /** Diagnostic phase only; never return exception messages or upstream bodies. */
  failure_stage?: "fetch" | "read_metadata";
}>;

function canonicalIssuerUrl(value: string): URL | null {
  if (typeof value !== "string" || value.length < 8 || value.length > 2048) return null;
  try {
    const issuer = new URL(value);
    if (issuer.protocol !== "https:"
        || issuer.username !== ""
        || issuer.password !== ""
        || issuer.search !== ""
        || issuer.hash !== ""
        || issuer.pathname.includes("//")
        || (issuer.pathname !== "/" && issuer.pathname.endsWith("/"))) {
      return null;
    }
    const segments = issuer.pathname.split("/").filter(Boolean);
    if (segments.some((segment) =>
      segment === "." || segment === ".." || /%2f|%5c|%2e/i.test(segment))) {
      return null;
    }
    const canonical = issuer.origin + (issuer.pathname === "/" ? "" : issuer.pathname);
    return value === canonical ? issuer : null;
  } catch {
    return null;
  }
}

function discoveryUrlForIssuer(issuer: URL): string {
  const issuerPath = issuer.pathname === "/" ? "" : issuer.pathname;
  return new URL(DISCOVERY_PATH + issuerPath, issuer.origin).toString();
}

function validEndpoint(value: unknown, issuer: URL): boolean {
  if (typeof value !== "string" || value.length > 2048) return false;
  try {
    const endpoint = new URL(value);
    const issuerPathPrefix = issuer.pathname === "/" ? "/" : issuer.pathname + "/";
    return endpoint.protocol === "https:"
      && endpoint.origin === issuer.origin
      && endpoint.username === "" && endpoint.password === ""
      && endpoint.search === "" && endpoint.hash === ""
      && endpoint.pathname.startsWith(issuerPathPrefix)
      && !endpoint.pathname.includes("//")
      && !/%2f|%5c|%2e/i.test(endpoint.pathname);
  } catch {
    return false;
  }
}

function validMetadata(value: unknown, issuer: URL): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const metadata = value as Record<string, unknown>;
  const issuerValue = issuer.origin + (issuer.pathname === "/" ? "" : issuer.pathname);
  const hasDcr = validEndpoint(metadata.registration_endpoint, issuer);
  const hasCimd = metadata.client_id_metadata_document_supported === true;
  return metadata.issuer === issuerValue
    && validEndpoint(metadata.authorization_endpoint, issuer)
    && validEndpoint(metadata.token_endpoint, issuer)
    // DCR remains a compatibility path; new MCP clients may use CIMD instead.
    && (hasDcr || hasCimd)
    && Array.isArray(metadata.code_challenge_methods_supported)
    && metadata.code_challenge_methods_supported.includes("S256")
    && Array.isArray(metadata.grant_types_supported)
    && metadata.grant_types_supported.includes("authorization_code")
    && metadata.grant_types_supported.includes("refresh_token")
    && Array.isArray(metadata.response_types_supported)
    && metadata.response_types_supported.includes("code")
    && Array.isArray(metadata.token_endpoint_auth_methods_supported)
    && metadata.token_endpoint_auth_methods_supported.includes("none")
    // RFC 9207 mix-up protection is required when the issuer advertises the field.
    && (metadata.authorization_response_iss_parameter_supported === undefined
      || metadata.authorization_response_iss_parameter_supported === true)
    && (metadata.resource_parameter_supported === undefined
      || metadata.resource_parameter_supported === true);
}

async function boundedMetadata(response: Response): Promise<unknown> {
  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (!Number.isSafeInteger(declared) || declared < 0 || declared > MAX_METADATA_BYTES) {
      throw new Error("oauth_discovery_oversized");
    }
  }
  if (!response.body) throw new Error("oauth_discovery_empty");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let count = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      count += value.byteLength;
      if (count > MAX_METADATA_BYTES) throw new Error("oauth_discovery_oversized");
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  const bytes = new Uint8Array(count);
  let offset = 0;
  for (const part of chunks) {
    bytes.set(part, offset);
    offset += part.byteLength;
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

export async function checkProductOAuthDiscovery(
  issuerValue: string,
  fetchDiscovery: typeof fetch = fetch,
): Promise<ProductOAuthDiscovery> {
  const issuer = canonicalIssuerUrl(issuerValue);
  if (!issuer) return { ok: false, error: "oauth_issuer_invalid" };

  const url = discoveryUrlForIssuer(issuer);
  // Distinguish a network/runtime failure from an unreadable metadata body.
  // No exception text, upstream response body, user data or tokens are exposed.
  let response: Response;
  try {
    response = await fetchDiscovery(url, {
      method: "GET",
      redirect: "manual",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    return { ok: false, error: "oauth_discovery_unavailable", failure_stage: "fetch" };
  }
  if (response.status !== 200 || !response.ok) {
    return { ok: false, error: "oauth_discovery_unavailable", upstream_http_status: response.status };
  }
  let metadata: unknown;
  try {
    metadata = await boundedMetadata(response);
  } catch {
    return { ok: false, error: "oauth_discovery_unavailable", failure_stage: "read_metadata" };
  }
  if (!validMetadata(metadata, issuer)) {
    return { ok: false, error: "oauth_discovery_invalid" };
  }
  return { ok: true, error: null };
}
