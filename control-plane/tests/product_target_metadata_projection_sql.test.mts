import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";

const require = createRequire(new URL("../cloudflare/package.json", import.meta.url));
const { PGlite } = require("@electric-sql/pglite");
const migration = fs.readFileSync(new URL(
  "../supabase/migrations/20261208110000_product_target_metadata_projection_v1.sql",
  import.meta.url,
), "utf8");

test("ordax_targets projects Desktop session and instance metadata from one presence row", async () => {
  const db = new PGlite();
  const owner = randomUUID(), client = randomUUID();
  const withMetadata = randomUUID(), unknownMetadata = randomUUID(), withoutPresence = randomUUID();
  const group = randomUUID(), instance = randomUUID();
  const catalogDigest = "d".repeat(64);
  const subjectFingerprint = "c".repeat(64);
  const attestedAt = new Date().toISOString();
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
        capability_manifest jsonb, instance_id uuid, catalog_digest text,
        desktop_session_account_authenticated boolean,
        desktop_session_pin_unlocked boolean,
        desktop_session_subject_fingerprint text,
        desktop_session_attested_at timestamptz
      );
      create or replace function private.ordax_trusted_actor_auth_eligible_v1(uuid)
        returns boolean language sql stable as 'select true';
      create or replace function private.ordax_product_presence_online_v1(boolean,timestamptz,timestamptz)
        returns boolean language sql stable as 'select true';
      create or replace function private.ordax_resolve_product_remote_grant_v1(uuid,uuid,uuid,uuid,text,text,text,text)
        returns uuid language sql volatile as 'select null::uuid';
      create function public.ordax_list_product_targets_v1(uuid,text,text)
        returns jsonb language sql security definer set search_path = ''
        as 'select null::jsonb';
    `);

    const functionStart = migration.indexOf(
      "create or replace function public.ordax_list_product_targets_v1(",
    );
    const functionEnd = migration.indexOf("$function$;", functionStart);
    assert.ok(functionStart >= 0 && functionEnd > functionStart);
    await db.exec(migration.slice(functionStart, functionEnd + "$function$;".length));
    await db.query("insert into auth.oauth_clients values($1,null)", [client]);
    await db.query("insert into auth.oauth_consents values($1,$2,null)", [client, owner]);
    await db.query(
      "insert into public.ordax_product_devices values"
      + "($1,$2,'active','Alpha Combined','desktop','development'),"
      + "($3,$2,'active','Beta Unknown','desktop','development'),"
      + "($4,$2,'active','Gamma NoPresence','desktop','development')",
      [withMetadata, owner, unknownMetadata, withoutPresence],
    );
    await db.query(
      "insert into public.ordax_device_presence("
      + "device_id,online,last_seen_at,runtime_kind,agent_version,"
      + "capability_manifest_digest,capability_digest,capability_manifest,instance_id,catalog_digest,"
      + "desktop_session_account_authenticated,desktop_session_pin_unlocked,"
      + "desktop_session_subject_fingerprint,desktop_session_attested_at"
      + ") values("
      + "$1,true,now(),'desktop-agent','1.31.0',null,null,null,$2,$3,true,false,$4,$5::timestamptz"
      + "),("
      + "$6,true,now(),'desktop-agent','1.31.0',null,null,null,null,null,null,null,null,null"
      + ")",
      [withMetadata, instance, catalogDigest, subjectFingerprint, attestedAt, unknownMetadata],
    );
    await db.query(
      "insert into public.ordax_remote_capability_grants values"
      + "($1,$2,'mcp-discovery',$3,null,null,$4,'product-mcp',$5,'product.target.read','read','active',$3,null,'device',now(),now())",
      [randomUUID(), group, owner, withMetadata, client],
    );

    const { rows } = await db.query(
      "select public.ordax_list_product_targets_v1($1,'product-mcp',$2)", [owner, client],
    );
    const raw = rows[0].ordax_list_product_targets_v1;
    const payload = typeof raw === "string" ? JSON.parse(raw) : raw;
    assert.equal(payload.ok, true);
    assert.equal(payload.targets.length, 3);
    const byId = new Map(payload.targets.map((target: any) => [target.device_id, target]));

    const valid = byId.get(withMetadata) as any;
    assert.equal(valid.runtime_kind, "desktop-agent");
    assert.equal(valid.agent_version, "1.31.0");
    assert.equal(valid.instance_id, instance);
    assert.equal(valid.catalog_digest, catalogDigest);
    assert.deepEqual({
      account_authenticated: valid.desktop_session.account_authenticated,
      pin_unlocked: valid.desktop_session.pin_unlocked,
      subject_fingerprint: valid.desktop_session.subject_fingerprint,
    }, {
      account_authenticated: true,
      pin_unlocked: false,
      subject_fingerprint: subjectFingerprint,
    });
    assert.equal(
      new Date(valid.desktop_session.attested_at).toISOString(),
      new Date(attestedAt).toISOString(),
      "PostgreSQL may render timestamptz with an equivalent +00:00 suffix",
    );

    const unknown = byId.get(unknownMetadata) as any;
    assert.equal(unknown.instance_id, null);
    assert.equal(unknown.catalog_digest, null);
    assert.equal(unknown.desktop_session, null);

    const absent = byId.get(withoutPresence) as any;
    assert.equal(absent.instance_id, null);
    assert.equal(absent.catalog_digest, null);
    assert.equal(absent.desktop_session, null);

    // The target JSON exposes only the allowlisted fingerprint, never user data.
    const serialized = JSON.stringify(valid.desktop_session);
    assert.equal(serialized.includes("@"), false);
    assert.equal(serialized.includes("email"), false);
  } finally {
    await db.close();
  }
});
