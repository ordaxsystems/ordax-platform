-- D1-owned predicates required by the canonical Product Owner/grant resolver.
-- Empty tables are fail-closed until a future D1 auth bootstrap populates them.
CREATE TABLE product_owner_auth_eligibility (
  owner_user_id TEXT PRIMARY KEY
    REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  deleted_at_ms INTEGER,
  is_anonymous INTEGER NOT NULL CHECK(is_anonymous IN (0,1)),
  confirmed_at_ms INTEGER,
  banned_until_ms INTEGER,
  account_exists INTEGER NOT NULL CHECK(account_exists IN (0,1)),
  verified_at_ms INTEGER NOT NULL
);

CREATE TABLE product_oauth_clients (
  client_id TEXT PRIMARY KEY CHECK(length(client_id) BETWEEN 8 AND 160),
  deleted_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX product_owner_auth_eligible_idx
  ON product_owner_auth_eligibility(owner_user_id,deleted_at_ms,is_anonymous,account_exists);
CREATE INDEX product_oauth_clients_live_idx
  ON product_oauth_clients(client_id,deleted_at_ms);
