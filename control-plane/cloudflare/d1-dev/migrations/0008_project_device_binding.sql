-- DEV D1 Project/Device binding authority. Additive migration: preserve existing
-- binding rows and Space-device grants; canonical identity remains Supabase Auth.
-- Existing bindings receive a generated stable ID and NULL local ref because
-- that opaque local catalog reference cannot be reconstructed from prior D1 data.
ALTER TABLE product_project_device_bindings RENAME TO product_project_device_bindings_legacy;
CREATE TABLE product_project_device_bindings (
  binding_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES product_projects(project_id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
  local_project_ref TEXT,
  state TEXT NOT NULL CHECK(state IN ('active','revoked')),
  allowed_capabilities TEXT NOT NULL CHECK(json_valid(allowed_capabilities) AND json_type(allowed_capabilities)='array'),
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  CHECK(local_project_ref IS NULL OR
    (length(local_project_ref) BETWEEN 9 AND 160 AND local_project_ref GLOB 'project-[1-9]*'
      AND local_project_ref NOT GLOB '*[^A-Za-z0-9_-]*'))
);
INSERT INTO product_project_device_bindings(
  binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms
)
SELECT lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||
  '-'||substr('89ab',abs(random())%4+1,1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6))),
  project_id,device_id,NULL,state,allowed_capabilities_json,created_at_ms,updated_at_ms
FROM product_project_device_bindings_legacy;
DROP TABLE product_project_device_bindings_legacy;
CREATE UNIQUE INDEX product_project_device_bindings_one_active_uq
  ON product_project_device_bindings(project_id,device_id) WHERE state='active';
CREATE UNIQUE INDEX product_project_device_bindings_local_ref_uq
  ON product_project_device_bindings(project_id,device_id,local_project_ref)
  WHERE local_project_ref IS NOT NULL;
CREATE INDEX product_project_device_bindings_device_idx
  ON product_project_device_bindings(device_id,state,project_id);

ALTER TABLE product_space_devices ADD COLUMN granted_by_user_id TEXT
  REFERENCES product_owners(owner_user_id) ON DELETE RESTRICT;
ALTER TABLE product_space_devices ADD COLUMN updated_at_ms INTEGER;
UPDATE product_space_devices
SET granted_by_user_id=(SELECT owner_user_id FROM product_spaces s WHERE s.space_id=product_space_devices.space_id),
    updated_at_ms=created_at_ms
WHERE granted_by_user_id IS NULL OR updated_at_ms IS NULL;

CREATE TABLE product_project_device_binding_intents (
  intent_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES product_owners(owner_user_id) ON DELETE CASCADE,
  space_id TEXT NOT NULL REFERENCES product_spaces(space_id) ON DELETE CASCADE,
  project_id TEXT NOT NULL,
  device_id TEXT NOT NULL REFERENCES product_devices(device_id) ON DELETE CASCADE,
  connection_id TEXT NOT NULL REFERENCES product_project_connections(connection_id) ON DELETE CASCADE,
  repository_id INTEGER NOT NULL,
  repository_full_name TEXT NOT NULL CHECK(length(repository_full_name) BETWEEN 3 AND 200
    AND repository_full_name=lower(repository_full_name)),
  expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  FOREIGN KEY(project_id,space_id) REFERENCES product_projects(project_id,space_id) ON DELETE CASCADE,
  CHECK(expires_at_ms>created_at_ms),
  CHECK(expires_at_ms<=created_at_ms+300000)
);
CREATE UNIQUE INDEX product_project_device_binding_intents_pending_uq
  ON product_project_device_binding_intents(project_id,device_id) WHERE consumed_at_ms IS NULL;
CREATE INDEX product_project_device_binding_intents_device_idx
  ON product_project_device_binding_intents(device_id,created_at_ms,intent_id)
  WHERE consumed_at_ms IS NULL;
