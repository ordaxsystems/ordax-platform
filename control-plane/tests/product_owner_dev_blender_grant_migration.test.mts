import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const migration = readFileSync(
  new URL("../supabase/migrations/20261130190000_owner_dev_full_computer_blender_v1.sql", import.meta.url),
  "utf8",
);

test("Blender inheritance is derived from the canonical active device channel", () => {
  assert.match(migration, /from public\.ordax_product_devices d[\s\S]*d\.device_id=p_device_id[\s\S]*d\.owner_user_id=p_owner_user_id[\s\S]*d\.state='active'/);
  assert.match(migration, /if p_profile_key = 'full-computer-control'[\s\S]*v_channel='development'/);
  assert.match(migration, /computer\.blender_status/);
  assert.match(migration, /computer\.blender_save/);
});

test("production and unknown devices never receive Blender through full-computer-control", () => {
  assert.match(migration, /where v_channel='development'[\s\S]*or p_capabilities\[i\] not in/);
  assert.match(migration, /computer\.blender_material_apply/);
  assert.match(migration, /computer\.blender_rig_create/);
});

test("migration does not silently expand previously approved grants", () => {
  assert.doesNotMatch(migration, /insert\s+into\s+public\.ordax_remote_capability_grants/i);
  assert.doesNotMatch(migration, /update\s+public\.ordax_remote_capability_grants/i);
  assert.match(migration, /public\.ordax_replace_remote_grant_group_v1/);
  assert.match(migration, /revoke all on function public\.ordax_replace_owner_mcp_grant_group_v1[\s\S]*from public,anon,authenticated,service_role;/);
  assert.match(migration, /grant execute on function public\.ordax_replace_owner_mcp_grant_group_v1[\s\S]*to ordax_edge_executor;/);
});
