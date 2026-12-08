import assert from "node:assert/strict";
import test from "node:test";
import {
  canonicalDesktopSession,
  desktopSessionFresh,
  DESKTOP_SESSION_FRESHNESS_MS,
} from "../cloudflare/src/product_desktop_session.ts";

const NOW = 1_700_000_000_000;
const SESSION = {
  account_authenticated: true,
  pin_unlocked: false,
  subject_fingerprint: "c".repeat(64),
  attested_at: new Date(NOW - 60_000).toISOString(),
};

test("canonicalDesktopSession accepts a complete attestation and nulls an absent one", () => {
  assert.deepEqual(canonicalDesktopSession(SESSION), {
    accountAuthenticated: true,
    pinUnlocked: false,
    subjectFingerprint: "c".repeat(64),
    attestedAt: new Date(NOW - 60_000).toISOString(),
  });
  assert.equal(canonicalDesktopSession(null), null);
  assert.equal(canonicalDesktopSession(undefined), null);
  // A logged-out Desktop is a valid attestation, not an unknown one.
  assert.deepEqual(canonicalDesktopSession({ ...SESSION, account_authenticated: false }), {
    accountAuthenticated: false,
    pinUnlocked: false,
    subjectFingerprint: "c".repeat(64),
    attestedAt: new Date(NOW - 60_000).toISOString(),
  });
  // No fingerprint when the account is anonymous.
  assert.equal(canonicalDesktopSession({ ...SESSION, subject_fingerprint: null })?.subjectFingerprint, null);
});

test("canonicalDesktopSession rejects anything that is not exactly the attestation shape", () => {
  for (const bad of [
    "logged-in",
    [],
    { ...SESSION, extra: true },
    { account_authenticated: true, pin_unlocked: false, subject_fingerprint: "c".repeat(64) },
    { ...SESSION, account_authenticated: "yes" },
    { ...SESSION, pin_unlocked: 0 },
    { ...SESSION, subject_fingerprint: "C".repeat(64) },
    { ...SESSION, subject_fingerprint: "c".repeat(63) },
    { ...SESSION, subject_fingerprint: 42 },
    { ...SESSION, attested_at: "not-a-date" },
    { ...SESSION, attested_at: 1_700_000_000_000 },
    // Personal data never belongs in an attestation.
    { ...SESSION, email: "owner@example.invalid" },
    { ...SESSION, subject: "owner-subject" },
  ]) assert.equal(canonicalDesktopSession(bad), null, JSON.stringify(bad).slice(0, 80));
});

test("desktopSessionFresh bounds the attestation to the 10-minute window", () => {
  assert.equal(DESKTOP_SESSION_FRESHNESS_MS, 10 * 60 * 1000);
  const attestation = canonicalDesktopSession(SESSION)!;
  assert.equal(desktopSessionFresh(attestation, NOW), true);
  assert.equal(desktopSessionFresh(null, NOW), false);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW - 11 * 60_000).toISOString() })!, NOW), false);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW - 9 * 60_000).toISOString() })!, NOW), true);
  // A logged-out attestation is fresh data, not a fresh login.
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, account_authenticated: false })!, NOW), true);
  // A small clock skew (up to 5 minutes) is tolerated; a far-future stamp is not.
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW + 4 * 60_000).toISOString() })!, NOW), true);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW + 6 * 60_000).toISOString() })!, NOW), false);
});
