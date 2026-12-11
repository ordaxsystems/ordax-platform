import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS = path.resolve(HERE, "../cloudflare/d1-dev/migrations");
const SPACE_MIGRATION = "0015_product_space_grant_scope.sql";

test("0015 adds exact Space grants and preserves every dependent authority row", () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("PRAGMA foreign_keys=ON");
    const baseline = fs.readdirSync(MIGRATIONS)
      .filter(name => /^\d{4}_.+\.sql$/.test(name) && name !== SPACE_MIGRATION)
      .sort();
    assert.equal(baseline.at(-1), "0014_product_device_identity.sql");
    for (const name of baseline) {
      db.exec(fs.readFileSync(path.join(MIGRATIONS, name), "utf8"));
    }

    const owner = "11111111-1111-4111-8111-111111111111";
    const client = "22222222-2222-4222-8222-222222222222";
    const device = "33333333-3333-4333-8333-333333333333";
    const space = "44444444-4444-4444-8444-444444444444";
    const project = "55555555-5555-4555-8555-555555555555";
    const group = "66666666-6666-4666-8666-666666666666";
    const grant = "77777777-7777-4777-8777-777777777777";
    const request = "88888888-8888-4888-8888-888888888888";
    const effect = "99999999-9999-4999-8999-999999999999";
    const labBinding = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const now = Date.now();

    db.prepare(
      "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
      "VALUES(?, 'https://issuer.example', 'owner-subject', 'active', ?, ?)",
    ).run(owner, now, now);
    db.prepare(
      "INSERT INTO product_devices(device_id,owner_user_id,display_name,device_kind,channel,state," +
      "token_sha256,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,'Test Desktop','desktop','development','active',?,?,?)",
    ).run(device, owner, "ab".repeat(32), now, now);
    db.prepare(
      "INSERT INTO product_spaces(space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,'Test Space','active',?,?)",
    ).run(space, owner, now, now);
    db.prepare(
      "INSERT INTO product_projects(project_id,space_id,owner_user_id,name,state,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'Test Project','active',?,?)",
    ).run(project, space, owner, now, now);

    db.prepare(
      "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,device_id,client_kind,client_id," +
      "scope_kind,profile_key,state,approved_by_user_id,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,'product-mcp',?,'device','computer-observe','active',?,?,?)",
    ).run(group, owner, device, client, owner, now, now);
    db.prepare(
      "INSERT INTO product_remote_grant_capabilities(grant_id,grant_group_id,capability,access_mode) " +
      "VALUES(?,?, 'computer.screen_info','read')",
    ).run(grant, group);
    db.prepare(
      "INSERT INTO product_action_requests(request_id,owner_user_id,device_id,grant_id,client_kind,client_id," +
      "capability,access_mode,payload_json,payload_sha256,idempotency_key,effect_id,status,expires_at_ms,created_at_ms) " +
      "VALUES(?,?,?,?,'product-mcp',?,'computer.screen_info','read','{}',?,? ,?,'succeeded',?,?)",
    ).run(request, owner, device, grant, client, "cd".repeat(32), "idempotency-001", effect, now + 60000, now);
    db.prepare(
      "INSERT INTO product_action_events(request_id,stage,message,progress_percent,created_at_ms) " +
      "VALUES(?,'completed','preserved event',100,?)",
    ).run(request, now);
    db.prepare(
      "INSERT INTO ordax_lab_project_authorities(binding_id,owner_user_id,client_id,lab_project_id,space_id,project_id,created_at_ms) " +
      "VALUES(?,?,?,'lab-project-001',?,?,?)",
    ).run(labBinding, owner, client, space, project, now);
    db.prepare(
      "INSERT INTO ordax_workspace_resource_bindings(resource_id,lab_binding_id,grant_id,actor_id," +
      "workspace_session_id,device_id,issued_at_ms,expires_at_ms) " +
      "VALUES('resource_preserved_001',?,?,?,'session-001',?,?,?)",
    ).run(labBinding, grant, owner, device, now, now + 60000);

    db.exec(fs.readFileSync(path.join(MIGRATIONS, SPACE_MIGRATION), "utf8"));

    assert.equal(db.prepare("SELECT count(*) AS n FROM product_remote_grant_groups").get().n, 1);
    assert.equal(db.prepare("SELECT count(*) AS n FROM product_remote_grant_capabilities").get().n, 1);
    assert.equal(db.prepare("SELECT count(*) AS n FROM product_action_requests").get().n, 1);
    assert.equal(db.prepare("SELECT count(*) AS n FROM product_action_events").get().n, 1);
    assert.equal(db.prepare("SELECT count(*) AS n FROM ordax_workspace_resource_bindings").get().n, 1);
    assert.equal(db.prepare("SELECT grant_id FROM product_action_requests WHERE request_id=?").get(request).grant_id, grant);
    assert.equal(db.prepare("SELECT grant_id FROM ordax_workspace_resource_bindings WHERE resource_id='resource_preserved_001'").get().grant_id, grant);
    assert.equal(db.prepare("SELECT event_id FROM product_action_events WHERE request_id=?").get(request).event_id, 1);

    const spaceGroup = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    db.prepare(
      "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,device_id,client_kind,client_id," +
      "scope_kind,profile_key,state,approved_by_user_id,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,?,'product-mcp',?,'space','computer-observe','active',?,?,?)",
    ).run(spaceGroup, owner, space, device, client, owner, now, now);
    const projectGroup = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    db.prepare(
      "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,space_id,project_id,device_id," +
      "client_kind,client_id,scope_kind,profile_key,state,approved_by_user_id,created_at_ms,updated_at_ms) " +
      "VALUES(?,?,?,?,?,'product-mcp',?,'project','project-native-process','active',?,?,?)",
    ).run(projectGroup, owner, space, project, device, client, owner, now, now);

    assert.throws(() => db.prepare(
      "INSERT INTO product_remote_grant_groups(grant_group_id,owner_user_id,device_id,client_kind,client_id," +
      "scope_kind,profile_key,state,approved_by_user_id,created_at_ms,updated_at_ms) " +
      "VALUES('dddddddd-dddd-4ddd-8ddd-dddddddddddd',?,?,'product-mcp',?,'space','computer-observe','active',?,?,?)",
    ).run(owner, device, client, owner, now, now));
    assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
  } finally {
    db.close();
  }
});
