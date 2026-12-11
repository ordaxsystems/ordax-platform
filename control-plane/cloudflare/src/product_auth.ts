import { readBoundedJsonObject } from "./request_json.ts";
import { canonicalRemoteClient, isCanonicalUuid } from "./product_remote_grant_contract.ts";

export interface ProductAuthEnv {
  PRODUCT_AUTH_ISSUER?: string;
  PRODUCT_AUTH_AUDIENCE?: string;
  PRODUCT_AUTH_JWKS_URL?: string;
  /** The single first-party Owner OAuth client; never an MCP model input. */
  PRODUCT_OWNER_OAUTH_CLIENT_ID?: string;
}

export type ProductIdentity =
  | {
      ok: true;
      subjectId: string;
      issuer: string;
      audience: string | string[];
      expiresAt: number;
      clientId: string | null;
      role: string | null;
    }
  | {
      ok: false;
      error: string;
      status: number;
    };

type JsonRecord = Record<string, unknown>;

/**
 * An acting Product MCP client must present a Supabase OAuth access token.
 * Its top-level client_id is signed by the canonical issuer; neither the
 * request nor its payload can select a client kind/id.
 *
 * This boundary is not wired into legacy D1 handlers until the coordinated
 * Product endpoint cutover tracked by #42.
 */
export type VerifiedProductMcpClient =
  | {
      ok: true;
      ownerUserId: string;
      clientKind: "product-mcp";
      clientId: string;
      expiresAt: number;
    }
  | {
      ok: false;
      error: string;
      status: number;
    };

const PRODUCT_SUBJECT_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}$/;
const JWT_ALGORITHMS = new Set(["RS256", "ES256"]);
const CLOCK_SKEW_SECONDS = 60;
const MAX_JWKS_RESPONSE_BYTES = 128 * 1024;
const MAX_JWKS_KEYS = 64;

// Reuse public keys only within this isolate and for a bounded period.
// Do not cache token verification outcomes or authorize stale signatures.
const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const JWKS_ROTATION_RETRY_MS = 30 * 1000;
const jwksLastRotationProbe = new Map<string, number>();
type JwksCacheEntry = { keys: JsonWebKey[]; expiresAt: number };
const jwksCache = new Map<string, JwksCacheEntry>();
const jwksPending = new Map<string, Promise<JsonWebKey[] | null>>();

async function fetchJwksKeys(url: string): Promise<JsonWebKey[] | null> {
  const response = await fetch(url, {
    method: "GET",
    headers: { accept: "application/json" },
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) return null;
  const body = await readBoundedJsonObject(response, MAX_JWKS_RESPONSE_BYTES);
  if (!body || !Array.isArray(body.keys) || body.keys.length > MAX_JWKS_KEYS) return null;
  // Never share mutable provider objects with callers.
  return body.keys.filter((key: unknown): key is JsonWebKey =>
    isRecord(key) && typeof key.kty === "string" && typeof key.kid === "string");
}

async function cachedJwksKeys(url: string, forceRefresh = false): Promise<JsonWebKey[] | null> {
  const pending = jwksPending.get(url);
  if (pending) return pending;
  const current = jwksCache.get(url);
  if (!forceRefresh && current && Date.now() < current.expiresAt) return current.keys;
  const loading = fetchJwksKeys(url).then((keys) => {
    if (keys) {
      // TTL starts after a successful fetch; failures are never cached.
      jwksCache.set(url, { keys, expiresAt: Date.now() + JWKS_CACHE_TTL_MS });
    }
    return keys;
  });
  jwksPending.set(url, loading);
  try {
    return await loading;
  } finally {
    if (jwksPending.get(url) === loading) jwksPending.delete(url);
  }
}


function isRecord(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function decodeBase64Url(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const padding = "=".repeat((4 - (value.length % 4)) % 4);
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/") + padding;
  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  } catch {
    return null;
  }
}

function decodeJsonPart(value: string): JsonRecord | null {
  const bytes = decodeBase64Url(value);
  if (!bytes) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(bytes));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function audienceMatches(value: unknown, expected: string): value is string | string[] {
  return value === expected
    || (Array.isArray(value) && value.every((item) => typeof item === "string") && value.includes(expected));
}

async function importVerificationKey(jwk: JsonWebKey, alg: string): Promise<CryptoKey> {
  if (alg === "RS256") {
    return crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
  }
  if (alg === "ES256") {
    return crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  }
  throw new Error("unsupported_jwt_algorithm");
}

// JWK JSON may be cached for a bounded period, but token/permission outcomes
// must never be cached. Cache only immutable imported public verification keys.
// WeakMap identity tracks the currently fetched JWKS objects: a rotation/refresh
// replaces the objects and therefore imports new keys without retaining old ones.
const verificationKeyImports = new WeakMap<JsonWebKey, Map<string, Promise<CryptoKey>>>();

function importedVerificationKey(jwk: JsonWebKey, alg: string): Promise<CryptoKey> {
  let perAlgorithm = verificationKeyImports.get(jwk);
  if (!perAlgorithm) {
    perAlgorithm = new Map();
    verificationKeyImports.set(jwk, perAlgorithm);
  }
  const existing = perAlgorithm.get(alg);
  if (existing) return existing;
  const loading = importVerificationKey(jwk, alg);
  perAlgorithm.set(alg, loading);
  // Failed imports must never poison the cache; the next verification may retry.
  void loading.catch(() => {
    if (perAlgorithm?.get(alg) === loading) perAlgorithm.delete(alg);
  });
  return loading;
}

async function verifySignature(
  alg: string,
  key: CryptoKey,
  signingInput: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (alg === "RS256") {
    return crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      signature,
      signingInput,
    );
  }
  if (alg === "ES256") {
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      signature,
      signingInput,
    );
  }
  return false;
}

async function loadJwk(env: ProductAuthEnv, kid: string, alg: string): Promise<JsonWebKey | null> {
  const jwksUrl = env.PRODUCT_AUTH_JWKS_URL ?? "";
  let parsed: URL;
  try {
    parsed = new URL(jwksUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;

  const url = parsed.toString();
  let keys = await cachedJwksKeys(url);
  if (!keys) return null;
  const findKey = (candidates: JsonWebKey[]) => candidates.find((raw) =>
    raw.kid === kid && (raw.alg == null || raw.alg === alg)) ?? null;
  const matched = findKey(keys);
  if (matched) return matched;
  // A previously unseen kid can indicate signing-key rotation. Refresh
  // once rather than rejecting until the existing TTL expires.
  if (jwksCache.has(url)
      && Date.now() - (jwksLastRotationProbe.get(url) ?? 0) >= JWKS_ROTATION_RETRY_MS) {
    jwksLastRotationProbe.set(url, Date.now());
    keys = await cachedJwksKeys(url, true);
    if (keys) return findKey(keys);
  }
  return null;
}

export function productAuthConfigured(env: ProductAuthEnv): boolean {
  const issuer = env.PRODUCT_AUTH_ISSUER ?? "";
  const audience = env.PRODUCT_AUTH_AUDIENCE ?? "";
  const jwksUrl = env.PRODUCT_AUTH_JWKS_URL ?? "";
  if (!issuer || !audience || !jwksUrl) return false;
  try {
    const issuerUrl = new URL(issuer);
    const jwks = new URL(jwksUrl);
    return issuerUrl.protocol === "https:" && jwks.protocol === "https:";
  } catch {
    return false;
  }
}

type ProductTokenClaimsFailure =
  | "issuer_mismatch"
  | "audience_mismatch"
  | "subject_invalid"
  | "expiration_missing_or_expired"
  | "not_yet_valid"
  | "client_id_type_invalid"
  | "request_scoped_token_expired";

/** Log only a bounded reason and Cloudflare request correlation ID.
 * Never log JWTs, claim values, subjects, client IDs or authorization headers.
 */
function logProductTokenClaimsRejection(
  request: Request,
  reason: ProductTokenClaimsFailure,
): void {
  console.warn("product_auth_claims_rejected", {
    reason,
    ray_id: request.headers.get("cf-ray"),
  });
}

export async function authenticateProductRequest(
  request: Request,
  env: ProductAuthEnv,
): Promise<ProductIdentity> {
  if (!productAuthConfigured(env)) {
    return { ok: false, error: "product_auth_unconfigured", status: 503 };
  }

  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith("Bearer ") || authorization.length > 16_384) {
    return { ok: false, error: "product_auth_required", status: 401 };
  }
  const token = authorization.slice(7);
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    return { ok: false, error: "product_token_invalid", status: 401 };
  }

  const header = decodeJsonPart(parts[0]);
  const payload = decodeJsonPart(parts[1]);
  const signature = decodeBase64Url(parts[2]);
  if (!header || !payload || !signature) {
    return { ok: false, error: "product_token_invalid", status: 401 };
  }

  const alg = typeof header.alg === "string" ? header.alg : "";
  const kid = typeof header.kid === "string" ? header.kid : "";
  if (!JWT_ALGORITHMS.has(alg) || !kid || kid.length > 256) {
    return { ok: false, error: "product_token_algorithm_invalid", status: 401 };
  }

  const issuer = env.PRODUCT_AUTH_ISSUER as string;
  const audience = env.PRODUCT_AUTH_AUDIENCE as string;
  const subjectId = typeof payload.sub === "string" ? payload.sub : "";
  const exp = typeof payload.exp === "number" && Number.isFinite(payload.exp) ? payload.exp : 0;
  const nbf = typeof payload.nbf === "number" && Number.isFinite(payload.nbf) ? payload.nbf : null;
  const now = Math.floor(Date.now() / 1000);

  let claimsFailure: ProductTokenClaimsFailure | null = null;
  if (payload.iss !== issuer) claimsFailure = "issuer_mismatch";
  else if (!audienceMatches(payload.aud, audience)) claimsFailure = "audience_mismatch";
  else if (!PRODUCT_SUBJECT_RE.test(subjectId)) claimsFailure = "subject_invalid";
  else if (exp <= now - CLOCK_SKEW_SECONDS) claimsFailure = "expiration_missing_or_expired";
  else if (nbf !== null && nbf > now + CLOCK_SKEW_SECONDS) claimsFailure = "not_yet_valid";

  if (claimsFailure) {
    logProductTokenClaimsRejection(request, claimsFailure);
    return { ok: false, error: "product_token_claims_invalid", status: 401 };
  }

  let jwk: JsonWebKey | null = null;
  try {
    jwk = await loadJwk(env, kid, alg);
  } catch {
    return { ok: false, error: "product_jwks_unavailable", status: 503 };
  }
  if (!jwk) {
    return { ok: false, error: "product_signing_key_not_found", status: 401 };
  }

  try {
    const key = await importedVerificationKey(jwk, alg);
    const signingInput = new TextEncoder().encode(parts[0] + "." + parts[1]);
    const valid = await verifySignature(alg, key, signingInput, signature);
    if (!valid) {
      return { ok: false, error: "product_signature_invalid", status: 401 };
    }
  } catch {
    return { ok: false, error: "product_signature_invalid", status: 401 };
  }

  // A signed but malformed OAuth claim must not become null and thereby
  // impersonate a first-party account session at Owner endpoints.
  if (Object.prototype.hasOwnProperty.call(payload, "client_id")
      && payload.client_id !== null
      && typeof payload.client_id !== "string") {
    logProductTokenClaimsRejection(request, "client_id_type_invalid");
    return { ok: false, error: "product_token_claims_invalid", status: 401 };
  }

  return {
    ok: true,
    subjectId,
    issuer,
    audience: payload.aud as string | string[],
    expiresAt: exp,
    // Read claims only AFTER signature verification. Never use headers, query
    // strings, user_metadata or unverified JWT content for RPC authority.
    clientId: typeof payload.client_id === "string" ? payload.client_id : null,
    role: typeof payload.role === "string" ? payload.role : null,
  };
}

/**
 * A single Owner principal gate for privileged /v3/owner/* handlers and
 * the Owner-only account usage aggregate at /v3/product/usage. Authorization
 * is distinct from a signed Product MCP client token: only the normal account
 * session or the explicitly pinned first-party Owner PKCE client may act.
 * PostgreSQL remains the sole grant/Space/project authority after this gate.
 */
export function authorizeProductOwnerIdentity(
  identity: ProductIdentity,
  env: ProductAuthEnv,
): { ok: true; ownerUserId: string } | { ok: false; error: string; status: number } {
  if (!identity.ok) return identity;
  if (identity.role !== "authenticated" || !isCanonicalUuid(identity.subjectId))
    return { ok: false, error: "product_owner_identity_invalid", status: 403 };
  if (identity.clientId !== null) {
    const pinned = (env.PRODUCT_OWNER_OAUTH_CLIENT_ID ?? "").trim().toLowerCase();
    if (!isCanonicalUuid(pinned) || !isCanonicalUuid(identity.clientId)
        || identity.clientId.toLowerCase() !== pinned)
      return { ok: false, error: "owner_primary_session_required", status: 403 };
  }
  return { ok: true, ownerUserId: identity.subjectId };
}

/**
 * Derive an OAuth-bound MCP client identity for the future PostgreSQL
 * boundary. A normal user session without signed client_id must fail closed.
 * Client id must never come from an action body or a forwarded header.
 */
export async function authenticateProductMcpClientRequest(
  request: Request,
  env: ProductAuthEnv,
): Promise<VerifiedProductMcpClient> {
  const identity = await authenticateProductRequest(request, env);
  if (!identity.ok) return identity;
  if (identity.role !== "authenticated" || !isCanonicalUuid(identity.subjectId)) {
    return { ok: false, error: "product_mcp_client_identity_invalid", status: 403 };
  }
  const client = canonicalRemoteClient(identity.subjectId, "product-mcp", identity.clientId);
  if (!client || client.p_client_id === null) {
    return { ok: false, error: "product_mcp_oauth_client_required", status: 403 };
  }
  return {
    ok: true,
    ownerUserId: identity.subjectId,
    clientKind: "product-mcp",
    clientId: client.p_client_id,
    expiresAt: identity.expiresAt,
  };
}

/**
 * Product ACCOUNT session only: the issuer signs owner identity, not a
 * delegation of MCP client permissions. Enrollment and Studio login consume
 * this same verified owner boundary. MCP tools continue requiring an additional
 * signed OAuth client_id in authenticateProductMcpClientRequest.
 */
/** Reuse one signed OAuth proof only inside a single incoming MCP request.
 * Cloned internal transport requests have the same bearer, not a new identity.
 * A different bearer/environment always gets independent verification; expiry
 * is rechecked before every reuse. No isolate/global token cache is created. */
export function requestScopedProductMcpAuthenticator(
  source: Request, env: ProductAuthEnv,
): typeof authenticateProductMcpClientRequest {
  const authorization = source.headers.get("authorization");
  let checked: Promise<VerifiedProductMcpClient> | undefined;
  return async (candidate, candidateEnv) => {
    if (!authorization || candidateEnv !== env
        || candidate.headers.get("authorization") !== authorization) {
      return authenticateProductMcpClientRequest(candidate, candidateEnv);
    }
    const identity = await (checked ??= authenticateProductMcpClientRequest(source, env));
    if (identity.ok && identity.expiresAt <= Math.floor(Date.now() / 1000) - CLOCK_SKEW_SECONDS) {
      logProductTokenClaimsRejection(source, "request_scoped_token_expired");
      return { ok: false, error: "product_token_claims_invalid", status: 401 };
    }
    return identity;
  };
}

export async function productOwnerAccountSession(
  request: Request, env: ProductAuthEnv,
): Promise<Response> {
  const identity = await authenticateProductRequest(request, env);
  if (!identity.ok) {
    return Response.json({ ok: false, error: identity.error }, { status: identity.status,
      headers: { "cache-control": "no-store" } });
  }
  if (identity.role !== "authenticated" || !isCanonicalUuid(identity.subjectId)) {
    return Response.json({ ok: false, error: "product_owner_identity_invalid" },
      { status: 403, headers: { "cache-control": "no-store" } });
  }
  return Response.json({ ok: true, session: {
    subject_id: identity.subjectId,
    issuer: identity.issuer,
    audience: identity.audience,
    expires_at_unix: identity.expiresAt,
  } }, { headers: { "cache-control": "no-store" } });
}
