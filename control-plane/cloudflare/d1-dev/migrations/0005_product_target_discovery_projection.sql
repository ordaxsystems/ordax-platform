-- Separate the digest of the stored Runtime capability manifest from the
-- digest reported by the latest heartbeat. A stale manifest must never be
-- exposed as the current Runtime inventory.
ALTER TABLE product_device_presence
  ADD COLUMN capability_manifest_digest TEXT;

-- Discovery auto-consent is available only to public OAuth clients. The
-- bootstrap path must set this explicitly; unknown defaults deny discovery.
ALTER TABLE product_oauth_clients
  ADD COLUMN client_type TEXT NOT NULL DEFAULT 'unknown'
  CHECK(client_type IN ('public','confidential','unknown'));

CREATE INDEX product_oauth_clients_public_live_idx
  ON product_oauth_clients(client_type,deleted_at_ms);
