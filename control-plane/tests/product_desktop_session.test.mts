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

test("canonical Desktop session accepts a complete attestation and nulls an absent one", () => {
  assert.deepEqual(canonicalDesktopSession(SESSION), {
    accountAuthenticated: true,
    pinUnlocked: false,
    subjectFingerprint: "c".repeat(64),
    attestedAt: new Date(NOW - 60_000).toISOString(),
  });
  assert.equal(canonicalDesktopSession(null), null);
  assert.equal(canonicalDesktopSession(undefined), null);
  assert.deepEqual(canonicalDesktopSession({ ...SESSION, account_authenticated: false }), {
    accountAuthenticated: false,
    pinUnlocked: false,
    subjectFingerprint: "c".repeat(64),
    attestedAt: new Date(NOW - 60_000).toISOString(),
  });
  assert.equal(canonicalDesktopSession({ ...SESSION, subject_fingerprint: null })?.subjectFingerprint, null);
});

test("Desktop session parser rejects partial, malformed and privacy-expanding payloads", () => {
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
    { ...SESSION, email: "owner@example.invalid" },
    { ...SESSION, subject: "owner-subject" },
  ]) {
    assert.equal(canonicalDesktopSession(bad), null, JSON.stringify(bad).slice(0, 100));
  }
});

test("Desktop session freshness is bounded and never treats logged-out state as authenticated", () => {
  assert.equal(DESKTOP_SESSION_FRESHNESS_MS, 10 * 60 * 1000);
  const attestation = canonicalDesktopSession(SESSION)!;
  assert.equal(desktopSessionFresh(attestation, NOW), true);
  assert.equal(desktopSessionFresh(null, NOW), false);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW - 11 * 60_000).toISOString() })!,
    NOW,
  ), false);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW - 9 * 60_000).toISOString() })!,
    NOW,
  ), true);
  const loggedOut = canonicalDesktopSession({ ...SESSION, account_authenticated: false })!;
  assert.equal(desktopSessionFresh(loggedOut, NOW), true);
  assert.equal(loggedOut.accountAuthenticated, false);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW + 4 * 60_000).toISOString() })!,
    NOW,
  ), true);
  assert.equal(desktopSessionFresh(
    canonicalDesktopSession({ ...SESSION, attested_at: new Date(NOW + 6 * 60_000).toISOString() })!,
    NOW,
  ), false);
});
