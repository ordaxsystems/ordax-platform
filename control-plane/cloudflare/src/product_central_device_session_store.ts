import { openPostgresSession } from "./data_postgres_driver.ts";
import {
  ProductPostgresError,
  type ProductPostgresEnv,
} from "./product_postgres_store.ts";
import { isCanonicalUuid } from "./product_remote_grant_contract.ts";

type JsonObject = Record<string, unknown>;

export type CentralDeviceSessionOpenResult = Readonly<{
  ok: boolean;
  status?: "pending" | "bound" | "awaiting_owner";
  device_id?: string;
  challenge_id?: string;
  request_id?: string;
  expires_at?: string;
  error?: string;
}>;

export type CentralDeviceSessionPollResult = Readonly<{
  ok: boolean;
  pending?: boolean;
  challenge_id?: string;
  expires_at?: string;
  error?: string;
}>;

export type CentralDeviceSessionResolveResult = Readonly<{
  ok: boolean;
  device_id?: string;
  request_id?: string;
  expires_at?: string;
  // The waiting Owner ticket, when the backend names one. Never a grant,
  // device choice or Runtime attestation; only a correlation reference the
  // client may show the Owner for confirmation.
  challenge_id?: string;
  error?: string;
}>;

const CLIENT = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,159}$/;
const HEX64 = /^[0-9a-f]{64}$/;

const RPCS = {
  ordax_open_central_device_session_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_session_sha256"],
    casts: ["uuid", "text", "text"],
  },
  ordax_poll_central_device_session_v1: {
    keys: ["p_device_id", "p_token_sha256"],
    casts: ["uuid", "text"],
  },
  ordax_confirm_central_device_session_v1: {
    keys: ["p_device_id", "p_token_sha256", "p_challenge_id"],
    casts: ["uuid", "text", "uuid"],
  },
  ordax_resolve_central_device_session_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_session_sha256"],
    casts: ["uuid", "text", "text"],
  },
  ordax_owner_central_session_targets_v1: {
    keys: ["p_owner_user_id", "p_client_id"],
    casts: ["uuid", "text"],
  },
  ordax_owner_list_central_selections_v1: {
    keys: ["p_owner_user_id", "p_client_id"],
    casts: ["uuid", "text"],
  },
  ordax_owner_select_central_device_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_challenge_id", "p_device_id"],
    casts: ["uuid", "text", "uuid", "uuid"],
  },
  ordax_owner_get_central_dev_target_v1: {
    keys: ["p_owner_user_id", "p_client_id"],
    casts: ["uuid", "text"],
  },
  ordax_owner_set_central_dev_target_v1: {
    keys: ["p_owner_user_id", "p_client_id", "p_device_id"],
    casts: ["uuid", "text", "uuid"],
  },
} as const;

type RpcName = keyof typeof RPCS;

function connectionString(env: ProductPostgresEnv): string {
  const raw = (env.POSTGRES?.connectionString ?? "").trim();
  if (!raw) throw new ProductPostgresError("product_postgres_unconfigured", 503);
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") throw new Error("scheme");
  } catch {
    throw new ProductPostgresError("product_postgres_unconfigured", 503);
  }
  return raw;
}

async function call<T>(env: ProductPostgresEnv, rpc: RpcName, values: JsonObject): Promise<T> {
  const spec = RPCS[rpc];
  const client = openPostgresSession(connectionString(env));
  const args = spec.casts.map((cast, index) => `$${index + 1}::${cast}`).join(", ");
  const query = `select public.${rpc}(${args}) as result`;
  try {
    const bound = spec.keys.map(key => values[key]);
    await client.connect();
    const response = await client.query(query, bound);
    const rows = response.rows;
    const row = rows[0] as { result?: T } | undefined;
    if (!row || !Object.prototype.hasOwnProperty.call(row, "result")) {
      throw new ProductPostgresError("product_postgres_invalid_response", 502);
    }
    return row.result as T;
  } catch (error) {
    if (error instanceof ProductPostgresError) throw error;
    throw new ProductPostgresError("product_postgres_unavailable", 503);
  } finally {
    try { await client.end(); } catch { /* Hyperdrive owns upstream pooling. */ }
  }
}

function validClient(clientId: string): boolean {
  return CLIENT.test(clientId);
}

function validHash(value: string): boolean {
  return HEX64.test(value);
}

function ensureOpenInput(ownerUserId: string, clientId: string, sessionSha256: string): void {
  if (!isCanonicalUuid(ownerUserId) || !validClient(clientId) || !validHash(sessionSha256)) {
    throw new ProductPostgresError("central_session_invalid", 400);
  }
}

export async function openCentralDeviceSession(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string; sessionSha256: string },
): Promise<CentralDeviceSessionOpenResult> {
  ensureOpenInput(input.ownerUserId, input.clientId, input.sessionSha256);
  return call(env, "ordax_open_central_device_session_v1", {
    p_owner_user_id: input.ownerUserId,
    p_client_id: input.clientId,
    p_session_sha256: input.sessionSha256,
  });
}

export async function pollCentralDeviceSession(
  env: ProductPostgresEnv,
  input: { deviceId: string; tokenSha256: string },
): Promise<CentralDeviceSessionPollResult> {
  if (!isCanonicalUuid(input.deviceId) || !validHash(input.tokenSha256)) {
    throw new ProductPostgresError("product_device_unauthorized", 401);
  }
  return call(env, "ordax_poll_central_device_session_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
  });
}

export async function confirmCentralDeviceSession(
  env: ProductPostgresEnv,
  input: { deviceId: string; tokenSha256: string; challengeId: string },
): Promise<CentralDeviceSessionOpenResult> {
  if (!isCanonicalUuid(input.deviceId) || !validHash(input.tokenSha256)
    || !isCanonicalUuid(input.challengeId)) {
    throw new ProductPostgresError("central_session_challenge_invalid", 400);
  }
  return call(env, "ordax_confirm_central_device_session_v1", {
    p_device_id: input.deviceId,
    p_token_sha256: input.tokenSha256,
    p_challenge_id: input.challengeId,
  });
}

export async function resolveCentralDeviceSession(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string; sessionSha256: string },
): Promise<CentralDeviceSessionResolveResult> {
  ensureOpenInput(input.ownerUserId, input.clientId, input.sessionSha256);
  return call(env, "ordax_resolve_central_device_session_v1", {
    p_owner_user_id: input.ownerUserId,
    p_client_id: input.clientId,
    p_session_sha256: input.sessionSha256,
  });
}

/** Owner read-only preflight; SQL reuses the existing eligible-grant predicate. */
export async function inspectOwnerCentralSessionTargets(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string },
): Promise<Readonly<{ ok: boolean; state?: string; error?: string; eligible_device_count?: number }>> {
  if (!isCanonicalUuid(input.ownerUserId) || !validClient(input.clientId)) {
    throw new ProductPostgresError("owner_central_targets_invalid", 400);
  }
  return call(env, "ordax_owner_central_session_targets_v1", {
    p_owner_user_id: input.ownerUserId,
    p_client_id: input.clientId,
  });
}

/** Signed Owner can inspect pending choices created by an existing MCP marker. */
export async function listOwnerCentralSelections(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string },
): Promise<Readonly<{ ok: boolean; pending_selections?: readonly unknown[]; error?: string }>> {
  if (!isCanonicalUuid(input.ownerUserId) || !validClient(input.clientId)) {
    throw new ProductPostgresError("owner_central_selection_invalid", 400);
  }
  return call(env, "ordax_owner_list_central_selections_v1", {
    p_owner_user_id: input.ownerUserId, p_client_id: input.clientId,
  });
}

/** Mutates only the existing waiting challenge; Device attestation stays separate. */
export async function selectOwnerCentralDevice(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string; challengeId: string; deviceId: string },
): Promise<CentralDeviceSessionOpenResult> {
  if (!isCanonicalUuid(input.ownerUserId) || !validClient(input.clientId)
      || !isCanonicalUuid(input.challengeId) || !isCanonicalUuid(input.deviceId)) {
    throw new ProductPostgresError("owner_central_selection_invalid", 400);
  }
  return call(env, "ordax_owner_select_central_device_v1", {
    p_owner_user_id: input.ownerUserId, p_client_id: input.clientId,
    p_challenge_id: input.challengeId, p_device_id: input.deviceId,
  });
}


/** Optional Owner/Development target preference: no grants or session attestation. */
export async function getOwnerCentralDevTarget(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string },
): Promise<Readonly<{ ok: boolean; state?: "none" | "preferred" | "inactive"; device_id?: string | null; error?: string }>> {
  if (!isCanonicalUuid(input.ownerUserId) || !validClient(input.clientId)) {
    throw new ProductPostgresError("owner_dev_target_invalid", 400);
  }
  return call(env, "ordax_owner_get_central_dev_target_v1", {
    p_owner_user_id: input.ownerUserId, p_client_id: input.clientId,
  });
}

/** Explicit signed Owner choice, or null to clear; SQL revalidates consent,
 * device Development channel and its current non-discovery grant. */
export async function setOwnerCentralDevTarget(
  env: ProductPostgresEnv,
  input: { ownerUserId: string; clientId: string; deviceId: string | null },
): Promise<Readonly<{ ok: boolean; state?: "preferred" | "cleared"; device_id?: string | null; attested?: boolean; dispatch_authorized?: boolean; error?: string }>> {
  if (!isCanonicalUuid(input.ownerUserId) || !validClient(input.clientId)
      || (input.deviceId !== null && !isCanonicalUuid(input.deviceId))) {
    throw new ProductPostgresError("owner_dev_target_invalid", 400);
  }
  return call(env, "ordax_owner_set_central_dev_target_v1", {
    p_owner_user_id: input.ownerUserId, p_client_id: input.clientId,
    p_device_id: input.deviceId,
  });
}
