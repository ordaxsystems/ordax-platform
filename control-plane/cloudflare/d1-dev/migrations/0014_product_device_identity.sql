-- DEV D1 migration 0014: product device enrollment and identity (#46-48).
--
-- The canonical credential table (private.ordax_product_device_credentials,
-- 20261007154000_product_device_identity_v1.sql) is folded into
-- product_devices: migration 0001 already stores token_sha256 (UNIQUE) and
-- machine_binding_sha256 on the device row. This migration adds only what
-- enrollment needs and is missing there:
--
-- * a partial UNIQUE index on machine_binding_sha256 (the canonical
--   credential table has it UNIQUE; 0001 has no such index);
-- * the enrollment window columns of the canonical credential table
--   (enrollment_window_started_at / enrollment_count, 1h window, at most
--   10 enrollments per window).
--
-- Revocation in D1 is the device state (there is no per-credential
-- revoked_at column): an enroll replay returns a revoked device to
-- 'active', as the canonical enroll clears revoked_at. There is no
-- device_public_id column in D1; device_id is the public handle.
--
-- DEV only. No remote D1 migration is implied by this file.

CREATE UNIQUE INDEX product_devices_machine_binding_sha256_uq
  ON product_devices(machine_binding_sha256)
  WHERE machine_binding_sha256 IS NOT NULL;

ALTER TABLE product_devices
  ADD COLUMN enrollment_window_started_at_ms INTEGER;

ALTER TABLE product_devices
  ADD COLUMN enrollment_count INTEGER NOT NULL DEFAULT 1
    CHECK (enrollment_count BETWEEN 0 AND 1000);
