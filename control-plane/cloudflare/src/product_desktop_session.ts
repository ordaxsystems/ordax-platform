/**
 * Desktop login attestation — canonical schema and freshness policy.
 *
 * The Desktop host is the producer. It sends only login/PIN booleans, a
 * SHA-256 subject fingerprint and an ISO timestamp; no credential, email or
 * raw account subject crosses the device transport boundary.
 *
 * This metadata is observational. It is not a grant and never changes
 * PostgreSQL authorization by itself. Device-action enforcement is separately
 * opt-in through PRODUCT_DESKTOP_LOGIN_REQUIRED.
 */

export type DesktopSessionAttestation = Readonly<{
  accountAuthenticated: boolean;
  pinUnlocked: boolean;
  subjectFingerprint: string | null;
  attestedAt: string;
}>;

export const DESKTOP_LOGIN_REQUIRED_FLAG = "PRODUCT_DESKTOP_LOGIN_REQUIRED";
export const DESKTOP_SESSION_FRESHNESS_MS = 10 * 60 * 1000;

const SHA256_HEX = /^[0-9a-f]{64}$/;

function asFingerprint(value: unknown): string | null | undefined {
  if (value === null) return null;
  if (typeof value === "string" && SHA256_HEX.test(value)) return value;
  return undefined;
}

function asIsoTimestamp(value: unknown): string | undefined {
  if (typeof value === "string" && Number.isFinite(Date.parse(value))) {
    try {
      return new Date(value).toISOString();
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Validates the exact desktop_session wire shape. Missing/null means unknown.
 * Callers handling optional heartbeat telemetry may store malformed values as
 * unknown, but strict presence writes must reject a non-null invalid object.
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
  if (attestation === null || !Number.isFinite(nowMs)) return false;
  const attestedMs = Date.parse(attestation.attestedAt);
  return Number.isFinite(attestedMs)
    && attestedMs <= nowMs + 5 * 60 * 1000
    && nowMs - attestedMs <= DESKTOP_SESSION_FRESHNESS_MS;
}
