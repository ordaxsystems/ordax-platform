/**
 * Desktop login attestation (D2) — the single owner of the attestation shape.
 *
 * The OrdaX Desktop is the only producer: it reads its own account session
 * and local PIN session from its Native host loopback and publishes
 * `ordax.desktop-session/1` in desktop-health.json. The Runtime forwards the
 * block unchanged in its presence/heartbeat; the gateway stores it, projects
 * it on ordax_targets and, behind PRODUCT_DESKTOP_LOGIN_REQUIRED, requires a
 * fresh authenticated attestation before enqueueing device actions.
 *
 * The attestation carries no credential and no personal data: the account
 * subject arrives only as a SHA-256 fingerprint, the email never leaves the
 * Desktop. A missing attestation is "unknown" (null), never "logged in".
 */

export type DesktopSessionAttestation = Readonly<{
  accountAuthenticated: boolean;
  pinUnlocked: boolean;
  subjectFingerprint: string | null;
  attestedAt: string;
}>;

/** Worker flag that turns the Desktop login into a device-action prerequisite.
 *  Absent or any other value keeps device actions independent of the Desktop
 *  login state (observation only). */
export const DESKTOP_LOGIN_REQUIRED_FLAG = "PRODUCT_DESKTOP_LOGIN_REQUIRED";

/** An attestation older than this is stale for enqueue decisions. The Desktop
 *  re-attests every 60 s, so 10 minutes tolerates a slow machine while still
 *  bounding how long a logout takes to revoke MCP access. */
export const DESKTOP_SESSION_FRESHNESS_MS = 10 * 60 * 1000;

const SHA256_HEX = /^[0-9a-f]{64}$/;

function asFingerprint(value: unknown): string | null | undefined {
  if (value === null) return null;
  if (typeof value === "string" && SHA256_HEX.test(value)) return value;
  return undefined;
}

function asIsoTimestamp(value: unknown): string | undefined {
  if (typeof value === "string" && Number.isFinite(Date.parse(value)))
    return new Date(value).toISOString();
  return undefined;
}

/**
 * Canonical shape validation for a `desktop_session` value arriving from a
 * device (presence endpoint or heartbeat). Returns the normalized attestation
 * or null when absent. A malformed value is null, never a partial claim: the
 * caller decides whether null means "reject the write" (presence endpoint,
 * strict) or "store unknown" (never here — SQL nulls stale values instead).
 */
export function canonicalDesktopSession(value: unknown): DesktopSessionAttestation | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  if (Object.keys(record).length !== 4) return null;
  if (typeof record.account_authenticated !== "boolean"
    || typeof record.pin_unlocked !== "boolean") return null;
  const subjectFingerprint = asFingerprint(record.subject_fingerprint);
  if (subjectFingerprint === undefined) return null;
  const attestedAt = asIsoTimestamp(record.attested_at);
  if (attestedAt === undefined) return null;
  return {
    accountAuthenticated: record.account_authenticated,
    pinUnlocked: record.pin_unlocked,
    subjectFingerprint,
    attestedAt,
  };
}

export function desktopSessionFresh(
  attestation: DesktopSessionAttestation | null,
  nowMs: number,
): boolean {
  if (attestation === null) return false;
  const attestedMs = Date.parse(attestation.attestedAt);
  return Number.isFinite(attestedMs)
    && attestedMs <= nowMs + 5 * 60 * 1000
    && nowMs - attestedMs <= DESKTOP_SESSION_FRESHNESS_MS;
}
