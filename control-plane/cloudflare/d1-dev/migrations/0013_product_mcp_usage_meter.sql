-- Product MCP usage metering (RPCs #43-#45): observational ledger only.
-- Mirrors 20261022071118_ordax_product_mcp_usage_meter_v1.sql and
-- 20261022201500_product_mcp_usage_self_read_v1.sql. No entitlement,
-- quota, or billing authority is created here.
CREATE TABLE product_mcp_usage_monthly (
  owner_user_id TEXT NOT NULL
    REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  usage_month TEXT NOT NULL
    CHECK(usage_month GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-01'
      AND substr(usage_month, 6, 2) BETWEEN '01' AND '12'),
  tool_name TEXT NOT NULL
    CHECK(length(tool_name) BETWEEN 2 AND 96
      AND tool_name GLOB '[a-z][a-z0-9._-]*'),
  tool_calls INTEGER NOT NULL DEFAULT 0 CHECK(tool_calls >= 0),
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY(owner_user_id, usage_month, tool_name)
);


CREATE TABLE product_mcp_usage_dedup (
  owner_user_id TEXT NOT NULL
    REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  client_id TEXT NOT NULL
    REFERENCES product_oauth_clients(client_id) ON DELETE CASCADE,
  usage_month TEXT NOT NULL
    CHECK(usage_month GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-01'
      AND substr(usage_month, 6, 2) BETWEEN '01' AND '12'),
  tool_name TEXT NOT NULL
    CHECK(length(tool_name) BETWEEN 2 AND 96
      AND tool_name GLOB '[a-z][a-z0-9._-]*'),
  request_fingerprint TEXT NOT NULL
    CHECK(length(request_fingerprint) = 64
      AND request_fingerprint NOT GLOB '*[^a-f0-9]*'),
  recorded_at_ms INTEGER NOT NULL,
  PRIMARY KEY(owner_user_id, client_id, usage_month, request_fingerprint)
);


CREATE INDEX product_mcp_usage_dedup_recorded_idx
  ON product_mcp_usage_dedup(recorded_at_ms);
