import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { createRequire } from "node:module";
import { randomUUID } from "node:crypto";

const require = createRequire(new URL("../cloudflare/package.json", import.meta.url));
const { PGlite } = require("@electric-sql/pglite");
const d2Migration = fs.readFileSync(new URL(
  "../supabase/migrations/20261207230000_product_desktop_session_attestation_v1.sql",
  import.meta.url,
), "utf8");
const unionMigration = fs.readFileSync(new URL(
  "../supabase/migrations/20261208103000_product_heartbeat_session_instance_union_v1.sql",
  import.meta.url,
), "utf8");

const FINGERPRINT = "c".repeat(64);
const DIGEST = "a".repeat(64);
const CATALOG = "b".repeat(64);
const TOKEN = "d".repeat(64);

async function setup(db: any) {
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
      observed_at timestamptz,
      runtime_kind text, agent_version text,
      capability_manifest_digest text, capability_digest text,
      -- Canonical type is text[] (20261122090000_product_runtime_capability_manifest_v1):
      -- the v2 manifest update assigns the text[] action list directly.
      capability_manifest text[]
    );
    create or replace function private.ordax_trusted_actor_auth_eligible_v1(uuid)
      returns boolean language sql stable as $$ select true $$;
    create or replace function private.ordax_product_presence_online_v1(boolean,timestamptz,timestamptz)
      returns boolean language sql stable as $$ select coalesce($1,false) $$;
    create or replace function private.ordax_resolve_product_remote_grant_v1(uuid,uuid,uuid,uuid,text,text,text,text)
      returns uuid language sql volatile as $$ select null::uuid $$;
    create or replace function public.ordax_authenticate_product_device_v1(uuid,text)
      returns boolean language sql stable as $$ select true $$;
    create or replace function public.ordax_record_product_capacity_v1(uuid,integer)
      returns boolean language sql stable as $$ select true $$;
  `);
  await db.exec(d2Migration);
  await db.exec(unionMigration);
}

async function presenceRow(db: any, deviceId: string) {
  const { rows } = await db.query(
    "select desktop_session_account_authenticated as account_authenticated,"
    + " desktop_session_pin_unlocked as pin_unlocked,"
    + " desktop_session_subject_fingerprint as subject_fingerprint,"
    + " desktop_session_attested_at as attested_at,"
    + " instance_id, catalog_digest"
    + " from public.ordax_device_presence where device_id = $1", [deviceId]);
  return rows[0];
}

test("union presence stores attestation and instance identity together", async () => {
  const db = new PGlite();
  const device = randomUUID();
  const instance = randomUUID();
  try {
    await setup(db);
    const recorded = await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,false,true,false,$2,now(),$3,$4)",
      [device, FINGERPRINT, instance, CATALOG],
    );
    assert.equal(recorded.rows[0].ordax_record_product_presence_v1, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, true);
    assert.equal(row.pin_unlocked, false);
    assert.equal(row.subject_fingerprint, FINGERPRINT);
    assert.ok(row.attested_at !== null);
    assert.equal(row.instance_id, instance);
    assert.equal(row.catalog_digest, CATALOG);
  } finally {
    await db.close();
  }
});

test("union heartbeat stores both sets and reports recorded", async () => {
  const db = new PGlite();
  const device = randomUUID();
  const instance = randomUUID();
  try {
    await setup(db);
    const result = await db.query(
      "select public.ordax_record_product_heartbeat_v1($1,true,'desktop-agent','1.31.0',$2,false,4,true,false,$3,now(),$4,$5)",
      [device, DIGEST, FINGERPRINT, instance, CATALOG],
    );
    const payload = result.rows[0].ordax_record_product_heartbeat_v1;
    const parsed = typeof payload === "string" ? JSON.parse(payload) : payload;
    assert.equal(parsed.ok, true);
    assert.equal(parsed.recorded, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, true);
    assert.equal(row.subject_fingerprint, FINGERPRINT);
    assert.equal(row.instance_id, instance);
    assert.equal(row.catalog_digest, CATALOG);
  } finally {
    await db.close();
  }
});

test("union authenticated heartbeat v1 delegates with both sets", async () => {
  const db = new PGlite();
  const device = randomUUID();
  const instance = randomUUID();
  try {
    await setup(db);
    const result = await db.query(
      "select public.ordax_authenticated_product_heartbeat_v1($1,$2,true,'desktop-agent','1.31.0',$3,false,4,true,false,$4,now(),$5,$6)",
      [device, TOKEN, DIGEST, FINGERPRINT, instance, CATALOG],
    );
    const payload = result.rows[0].ordax_authenticated_product_heartbeat_v1;
    const parsed = typeof payload === "string" ? JSON.parse(payload) : payload;
    assert.equal(parsed.ok, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, true);
    assert.equal(row.instance_id, instance);
    assert.equal(row.catalog_digest, CATALOG);
  } finally {
    await db.close();
  }
});

test("union authenticated heartbeat v2 validates the manifest and stores both", async () => {
  const db = new PGlite();
  const device = randomUUID();
  const instance = randomUUID();
  try {
    await setup(db);
    const result = await db.query(
      "select public.ordax_authenticated_product_heartbeat_v2($1,$2,true,'desktop-agent','1.31.0',$3,false,4,$4,true,false,$5,now(),$6,$7)",
      [device, TOKEN, DIGEST, ["computer.screenshot"], FINGERPRINT, instance, CATALOG],
    );
    const payload = result.rows[0].ordax_authenticated_product_heartbeat_v2;
    const parsed = typeof payload === "string" ? JSON.parse(payload) : payload;
    assert.equal(parsed.ok, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, true);
    assert.equal(row.instance_id, instance);
    const { rows } = await db.query(
      "select capability_manifest from public.ordax_device_presence where device_id = $1",
      [device],
    );
    assert.deepEqual(rows[0].capability_manifest, ["computer.screenshot"]);
  } finally {
    await db.close();
  }
});

test("a stale attestation is nulled in the union call but the instance is still stored", async () => {
  const db = new PGlite();
  const device = randomUUID();
  const instance = randomUUID();
  try {
    await setup(db);
    const recorded = await db.query(
      "select public.ordax_record_product_presence_v1($1,true,'desktop-agent','1.31.0',null,false,true,false,$2,now() - interval '2 hours',$3,$4)",
      [device, FINGERPRINT, instance, CATALOG],
    );
    assert.equal(recorded.rows[0].ordax_record_product_presence_v1, true);
    const row = await presenceRow(db, device);
    assert.equal(row.account_authenticated, null);
    assert.equal(row.pin_unlocked, null);
    assert.equal(row.subject_fingerprint, null);
    assert.equal(row.attested_at, null);
    assert.equal(row.instance_id, instance);
    assert.equal(row.catalog_digest, CATALOG);
  } finally {
    await db.close();
  }
});
