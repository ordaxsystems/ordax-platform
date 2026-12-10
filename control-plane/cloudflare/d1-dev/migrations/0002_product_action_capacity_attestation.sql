-- Separate attestation clock for Runtime concurrency capacity.
-- Presence may coalesce identical heartbeats for five minutes; online
-- capacity is nevertheless refreshed on every authenticated heartbeat and
-- independently expires after six minutes, exactly as the PostgreSQL contract.
ALTER TABLE product_device_presence
  ADD COLUMN remote_capacity_reported_at_ms INTEGER;
