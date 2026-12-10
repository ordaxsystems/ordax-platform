/**
 * DEV D1 port of the product device enrollment and identity RPCs (#46-48).
 *
 * Canonical sources:
 * - ordax_enroll_product_device_v1 (20261007212500_product_owner_auth_eligibility_v1.sql)
 * - ordax_identify_product_device_v1 and ordax_authenticate_product_device_v1
 *   (20261007154000_product_device_identity_v1.sql)
 *
 * Identity always comes from the verified Supabase JWT: the enroll route
 * authenticates the owner with authenticateProductRequest and passes the
 * subject id; identify and authenticate use only the enrolled device token
 * and the machine binding, as the canonical handler does. The old
 * eligibility (product_owner_auth_eligibility) is kept fail-closed through
 * ownerEligible: an unknown, deleted, anonymous, unconfirmed, banned or
 * missing owner cannot enroll.
 *
 * D1 layout: the canonical credential table
 * (private.ordax_product_device_credentials) is folded into product_devices
 * (migration 0001 already stores token_sha256 and machine_binding_sha256 on
 * the device row; migration 0014 adds the partial UNIQUE index on
 * machine_binding_sha256 and the enrollment window columns). Revocation in
 * D1 is the device state: there is no per-credential revoked_at column, so
 * an enroll replay returns a revoked device to 'active', as the canonical
 * enroll clears revoked_at. There is no device_public_id column in D1;
 * device_id is the public handle.
 *
 * D1 adaptations (no advisory locks, no FOR UPDATE):
 * - A replay reads the device by machine_binding and then updates it. Two
 *   concurrent enrolls for the same machine binding can both read the same
 *   enrollment count and both write count + 1, so the 10-per-hour limit is
 *   exact only for sequential enrolls; the UNIQUE indexes on token and
 *   machine_binding are the backstop against duplicate credentials.
 * - A replay of a device whose owner is NULL adopts it for the enrolling
 *   owner. The canonical check (owner_user_id <> p_owner_user_id) does not
 *   reject a NULL owner, and the D1 CHECK requires an owner for any state
 *   other than pending_owner, so adoption is the only way the replay can
 *   return the device to 'active'.
 * - device_credential_missing is kept in the result type for contract
 *   compatibility, but it cannot occur in this layout: the credential lives
 *   on the device row, so a device found by machine_binding always carries
 *   its token.
 *
 * The optional now parameter exists for tests; production callers omit it
 * and the store uses Date.now().
 *
 * DEV only. No remote D1 migration or Worker redeploy is implied by this
 * file.
 */

import {
  isUuid,
  ownerEligible,
  type ProductD1Database,
} from "./product_d1_action_store.ts";

export type ProductDeviceKind =
  | "desktop"
  | "laptop"
  | "mobile"
  | "server"
  | "other";

export type ProductDeviceChannel = "stable" | "development";

export type ProductDeviceEnrollResult =
  | {
      ok: true;
      replayed: boolean;
      protocol: "cloudflare-v3";
      device_id: string;
    }
  | {
      ok: false;
      error:
        | "device_enrollment_invalid"
        | "product_owner_auth_ineligible"
        | "device_credential_missing"
        | "device_owner_mismatch"
        | "device_credential_conflict"
        | "enrollment_rate_limited";
    };

export type ProductDeviceIdentifyResult =
  | { ok: true; protocol: "cloudflare-v3"; device_id: string }
  | { ok: false; error: "device_token_invalid" };

const HEX64 = /^[0-9a-f]{64}$/;
const CONTROL_CHARACTER = /[\x00-\x1f\x7f]/;
const DEVICE_KINDS: ReadonlySet<string> = new Set([
  "desktop",
  "laptop",
  "mobile",
  "server",
  "other",
]);
const DEVICE_CHANNELS: ReadonlySet<string> = new Set([
  "stable",
  "development",
]);

/** One-hour enrollment window, at most 10 enrollments per machine binding. */
export const PRODUCT_DEVICE_ENROLLMENT_WINDOW_MS = 60 * 60 * 1000;
export const PRODUCT_DEVICE_ENROLLMENT_RATE_LIMIT = 10;

function isHex64(value: unknown): value is string {
  return typeof value === "string" && HEX64.test(value);
}

function invalid(): ProductDeviceEnrollResult {
  return { ok: false, error: "device_enrollment_invalid" };
}

type DeviceRow = {
  device_id: string;
  owner_user_id: string | null;
  token_sha256: string;
  enrollment_window_started_at_ms: number | null;
  enrollment_count: number;
};

export async function enrollProductDeviceD1(
  db: ProductD1Database,
  input: {
    ownerUserId: string;
    deviceName: string;
    deviceKind: string;
    channel: string;
    tokenSha256: string;
    machineBindingSha256: string;
    now?: number;
  },
): Promise<ProductDeviceEnrollResult> {
  const now = input.now ?? Date.now();
  const deviceName =
    typeof input.deviceName === "string" ? input.deviceName.trim() : "";
  if (
    !isUuid(input.ownerUserId) ||
    deviceName.length < 1 ||
    deviceName.length > 120 ||
    CONTROL_CHARACTER.test(input.deviceName) ||
    !DEVICE_KINDS.has(input.deviceKind) ||
    !DEVICE_CHANNELS.has(input.channel) ||
    !isHex64(input.tokenSha256) ||
    !isHex64(input.machineBindingSha256)
  ) {
    return invalid();
  }
  if (!(await ownerEligible(db, input.ownerUserId, now))) {
    return { ok: false, error: "product_owner_auth_ineligible" };
  }

  const existing = await db
    .prepare(
      "SELECT device_id, owner_user_id, token_sha256, " +
        "enrollment_window_started_at_ms, enrollment_count " +
        "FROM product_devices WHERE machine_binding_sha256 = ?",
    )
    .bind(input.machineBindingSha256)
    .first<DeviceRow>();
  if (existing) {
    if (
      existing.owner_user_id !== null &&
      existing.owner_user_id !== input.ownerUserId
    ) {
      return { ok: false, error: "device_owner_mismatch" };
    }
    const tokenTaken = await db
      .prepare(
        "SELECT device_id FROM product_devices " +
          "WHERE token_sha256 = ? AND device_id <> ?",
      )
      .bind(input.tokenSha256, existing.device_id)
      .first<{ device_id: string }>();
    if (tokenTaken) {
      return { ok: false, error: "device_credential_conflict" };
    }
    const inWindow =
      existing.enrollment_window_started_at_ms !== null &&
      existing.enrollment_window_started_at_ms >
        now - PRODUCT_DEVICE_ENROLLMENT_WINDOW_MS;
    const nextCount = inWindow ? existing.enrollment_count + 1 : 1;
    if (nextCount > PRODUCT_DEVICE_ENROLLMENT_RATE_LIMIT) {
      return { ok: false, error: "enrollment_rate_limited" };
    }
    await db
      .prepare(
        "UPDATE product_devices SET owner_user_id = ?, display_name = ?, " +
          "device_kind = ?, channel = ?, state = 'active', " +
          "token_sha256 = ?, enrollment_window_started_at_ms = ?, " +
          "enrollment_count = ?, updated_at_ms = ? WHERE device_id = ?",
      )
      .bind(
        input.ownerUserId,
        deviceName,
        input.deviceKind,
        input.channel,
        input.tokenSha256,
        inWindow ? existing.enrollment_window_started_at_ms : now,
        nextCount,
        now,
        existing.device_id,
      )
      .run();
    return {
      ok: true,
      replayed: true,
      protocol: "cloudflare-v3",
      device_id: existing.device_id,
    };
  }

  const tokenTaken = await db
    .prepare("SELECT device_id FROM product_devices WHERE token_sha256 = ?")
    .bind(input.tokenSha256)
    .first<{ device_id: string }>();
  if (tokenTaken) {
    return { ok: false, error: "device_credential_conflict" };
  }

  const deviceId = crypto.randomUUID();
  await db
    .prepare(
      "INSERT INTO product_devices(device_id, owner_user_id, display_name, " +
        "device_kind, channel, state, token_sha256, machine_binding_sha256, " +
        "enrollment_window_started_at_ms, enrollment_count, created_at_ms, " +
        "updated_at_ms) VALUES(?, ?, ?, ?, ?, 'active', ?, ?, ?, 1, ?, ?)",
    )
    .bind(
      deviceId,
      input.ownerUserId,
      deviceName,
      input.deviceKind,
      input.channel,
      input.tokenSha256,
      input.machineBindingSha256,
      now,
      now,
      now,
    )
    .run();
  return {
    ok: true,
    replayed: false,
    protocol: "cloudflare-v3",
    device_id: deviceId,
  };
}

export async function identifyProductDeviceD1(
  db: ProductD1Database,
  input: { tokenSha256: string; machineBindingSha256: string },
): Promise<ProductDeviceIdentifyResult> {
  const device = await db
    .prepare(
      "SELECT device_id FROM product_devices " +
        "WHERE token_sha256 = ? AND machine_binding_sha256 = ? " +
        "AND state = 'active'",
    )
    .bind(input.tokenSha256, input.machineBindingSha256)
    .first<{ device_id: string }>();
  if (!device) {
    return { ok: false, error: "device_token_invalid" };
  }
  return {
    ok: true,
    protocol: "cloudflare-v3",
    device_id: device.device_id,
  };
}

export async function authenticateProductDeviceD1(
  db: ProductD1Database,
  input: { deviceId: string; tokenSha256: string },
): Promise<boolean> {
  const device = await db
    .prepare(
      "SELECT device_id FROM product_devices " +
        "WHERE device_id = ? AND token_sha256 = ? AND state = 'active'",
    )
    .bind(input.deviceId, input.tokenSha256)
    .first<{ device_id: string }>();
  return device !== null;
}
