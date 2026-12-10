-- Runtime capacity is an attested, time-bounded signal separate from
-- generic presence update time. Claim admission uses this timestamp so a
-- stale capacity report can never keep execution slots open indefinitely.
ALTER TABLE product_device_presence
  ADD COLUMN remote_capacity_reported_at_ms INTEGER;
