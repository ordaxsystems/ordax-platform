-- DEV D1 Project/Device binding authority. Preserve existing binding rows;
-- legacy rows receive a generated ID and NULL local ref because the opaque
-- local catalog reference cannot be reconstructed from prior D1 data.
CREATE UNIQUE INDEX product_projects_project_space_uq ON product_projects(project_id,space_id);
ALTER TABLE product_project_device_bindings RENAME TO product_project_device_bindings_migration_source;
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
    (length(local_project_ref) BETWEEN 9 AND 160 AND substr(local_project_ref,1,8)='project-'
      AND substr(local_project_ref,9) GLOB '[1-9]*'
      AND substr(local_project_ref,9) NOT GLOB '*[^0-9]*'))
);
INSERT INTO product_project_device_bindings(
 binding_id,project_id,device_id,local_project_ref,state,allowed_capabilities,created_at_ms,updated_at_ms
)
SELECT lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||
 '-'||substr('89ab',abs(random())%4+1,1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6))),
 project_id,device_id,NULL,state,allowed_capabilities_json,created_at_ms,updated_at_ms
FROM product_project_device_bindings_migration_source;
DROP TABLE product_project_device_bindings_migration_source;
CREATE UNIQUE INDEX product_project_device_bindings_one_active_uq
 ON product_project_device_bindings(project_id,device_id) WHERE state='active';
CREATE UNIQUE INDEX product_project_device_bindings_local_ref_uq
 ON product_project_device_bindings(project_id,device_id,local_project_ref) WHERE local_project_ref IS NOT NULL;
CREATE INDEX product_project_device_bindings_device_idx
 ON product_project_device_bindings(device_id,state,project_id);

ALTER TABLE product_space_devices ADD COLUMN granted_by_user_id TEXT
 REFERENCES product_owners(owner_user_id) ON DELETE RESTRICT;
ALTER TABLE product_space_devices ADD COLUMN updated_at_ms INTEGER;
-- The old D1 projection did not retain the grant actor. Do not fabricate it;
-- preserve NULL for historical rows while backfilling the recoverable timestamp.
UPDATE product_space_devices
SET updated_at_ms=created_at_ms
WHERE updated_at_ms IS NULL;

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

-- The existing Space-device rows are backfilled above. Triggers retain the
-- canonical non-null grant actor and update timestamp for every new write.
CREATE TRIGGER product_space_devices_require_authority_insert
BEFORE INSERT ON product_space_devices
WHEN NEW.granted_by_user_id IS NULL OR NEW.updated_at_ms IS NULL
BEGIN SELECT RAISE(ABORT,'space_device_authority_required'); END;
CREATE TRIGGER product_space_devices_require_authority_update
BEFORE UPDATE ON product_space_devices
WHEN NEW.updated_at_ms IS NULL OR
  (NEW.granted_by_user_id IS NULL AND
   (NEW.state IS NOT OLD.state OR NEW.access_mode IS NOT OLD.access_mode))
BEGIN SELECT RAISE(ABORT,'space_device_authority_required'); END;
