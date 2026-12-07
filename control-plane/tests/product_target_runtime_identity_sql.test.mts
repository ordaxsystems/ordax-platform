import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";

const require = createRequire(new URL("../cloudflare/package.json", import.meta.url));
const { PGlite } = require("@electric-sql/pglite");
const migration = fs.readFileSync(new URL(
  "../supabase/migrations/20261207090000_product_target_runtime_identity_v1.sql",
  import.meta.url,
), "utf8");

test("target list projects the heartbeat runtime identity and nulls it when absent", async () => {
  const db = new PGlite();
  const owner = randomUUID(), client = randomUUID();
  const devAgent = randomUUID(), nullIdentity = randomUUID(), noPresence = randomUUID();
  const group = randomUUID();
  try {
    await db.exec(`
      create schema auth; create schema private; create schema extensions;
      create role anon; create role authenticated; create role service_role;
      create role ordax_edge_executor;
      create table auth.oauth_clients(id uuid primary key, deleted_at timestamptz);
      create table auth.oauth_consents(client_id uuid, user_id uuid, revoked_at timestamptz);
      create table public.ordax_product_devices(
        device_id uuid primary key, owner_user_id uuid, state text,
        display_name text, device_kind text, channel text
      );
      create table public.ordax_remote_capability_grants(
        grant_id uuid primary key, grant_group_id uuid, profile_key text,
        owner_user_id uuid, space_id uuid, project_id uuid, device_id uuid,
        client_kind text, client_id text, capability text, access_mode text,
        state text, approved_by_user_id uuid, valid_until timestamptz,
        scope_kind text, created_at timestamptz, updated_at timestamptz
      );
      create table public.ordax_device_presence(
        device_id uuid, online boolean, last_seen_at timestamptz,
        runtime_kind text, agent_version text,
        capability_manifest_digest text, capability_digest text,
        capability_manifest jsonb
      );
      create or replace function private.ordax_trusted_actor_auth_eligible_v1(uuid)
        returns boolean language sql stable as $$ select true $$;
      create or replace function private.ordax_product_presence_online_v1(boolean,timestamptz,timestamptz)
        returns boolean language sql stable as $$ select coalesce($1,false) $$;
      create or replace function private.ordax_resolve_product_remote_grant_v1(uuid,uuid,uuid,uuid,text,text,text,text)
        returns uuid language sql volatile as $$ select null::uuid $$;
    `);
    const start = migration.indexOf("create or replace function public.ordax_list_product_targets_v1(");
    const end = migration.indexOf("revoke all on function public.ordax_list_product_targets_v1(", start);
    assert.ok(start >= 0 && end > start);
    await db.exec(migration.slice(start, end));
    await db.query("insert into auth.oauth_clients values($1,null)", [client]);
    await db.query("insert into auth.oauth_consents values($1,$2,null)", [client, owner]);
    await db.query(
      "insert into public.ordax_product_devices values($1,$2,'active','Alpha DevAgent','desktop','development'),"
      + "($3,$2,'active','Beta Null','desktop','development'),"
      + "($4,$2,'active','Gamma Nopresence','desktop','development')",
      [devAgent, owner, nullIdentity, noPresence],
    );
    await db.query(
      "insert into public.ordax_device_presence values"
      + "($1,true,now(),'desktop-agent','1.31.0',null,null,null),"
      + "($2,true,now(),null,null,null,null,null)",
      [devAgent, nullIdentity],
    );
    await db.query(
      "insert into public.ordax_remote_capability_grants values"
      + "($1,$2,'mcp-discovery',$3,null,null,$4,'product-mcp',$5,'product.target.read','read','active',$3,null,'device',now(),now())",
      [randomUUID(), group, owner, devAgent, client],
    );
    const { rows } = await db.query(
      "select public.ordax_list_product_targets_v1($1,'product-mcp',$2)", [owner, client],
    );
    const raw = rows[0].ordax_list_product_targets_v1;
    const payload = typeof raw === "string" ? JSON.parse(raw) : raw;
    assert.equal(payload.ok, true);
    assert.equal(payload.targets.length, 3);
    const [alpha, beta, gamma] = payload.targets;
    assert.equal(alpha.device_id, devAgent);
    assert.equal(alpha.runtime_kind, "desktop-agent");
    assert.equal(alpha.agent_version, "1.31.0");
    assert.equal(alpha.online, true);
    assert.equal(alpha.grant_groups.length, 1);
    assert.equal(alpha.grant_groups[0].profile_key, "mcp-discovery");
    assert.equal(beta.device_id, nullIdentity);
    assert.equal(beta.runtime_kind, null);
    assert.equal(beta.agent_version, null);
    assert.equal(gamma.device_id, noPresence);
    assert.equal(gamma.runtime_kind, null);
    assert.equal(gamma.agent_version, null);
  } finally {
    await db.close();
  }
});
