import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";

const require=createRequire(new URL("../cloudflare/package.json",import.meta.url));
const {PGlite}=require("@electric-sql/pglite");
const folder=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"../supabase/migrations");
const migration=fs.readFileSync(path.join(folder,
  "20261208130300_forge_mcp_catalog_cap_128_v1.sql"),"utf8");
const original=fs.readFileSync(path.join(folder,
  "20261114061000_forge_mcp_instance_gateway_v1.sql"),"utf8");
const OWNER="11111111-1111-4111-8111-111111111111";
const INSTANCE="5441123d-00f8-4707-b67d-6720f0e2ebf7";
const DIRECT65="66666666-6666-4666-8666-666666666666";
const DIRECT129="77777777-7777-4777-8777-777777777777";
const DIGEST="a".repeat(64);

function catalog(n:number){
  return Array.from({length:n},(_,i)=>({name:"forge_tool_"+String(i).padStart(3,"0")}));
}
function sliceFn(sql:string,marker:string,nextMarker?:string){
  const start=sql.indexOf(marker);
  assert.ok(start>=0,marker);
  const end=nextMarker?sql.indexOf(nextMarker,start):sql.length;
  assert.ok(end>start);
  return sql.slice(start,end);
}

test("Forge register/presence accept a 65..128-tool catalog after the cap migration",async t=>{
  const db=new PGlite();
  t.after(()=>db.close());
  await db.exec([
    "create schema auth; create schema private;",
    "create role anon;create role authenticated;create role service_role;",
    "create role ordax_edge_runtime;create role ordax_edge_executor;",
    "create table auth.users(id uuid primary key);",
    // Table as created by the original migration, including the 64 CHECK.
    "create table private.ordax_forge_instances(instance_id uuid primary key,owner_user_id uuid not null,display_name text not null,app_version text not null,catalog jsonb not null,catalog_digest text not null,reported_online boolean not null default false,last_seen_at timestamptz,created_at timestamptz not null default now(),updated_at timestamptz not null default now(),revoked_at timestamptz,constraint ordax_forge_instance_catalog_chk check (jsonb_typeof(catalog)='array' and jsonb_array_length(catalog) between 1 and 64),constraint ordax_forge_instance_digest_chk check (catalog_digest ~ '^[0-9a-f]{64}$'));",
    "create function private.ordax_trusted_actor_auth_eligible_v1(p_owner uuid) returns boolean language sql stable as $$ select p_owner='"+OWNER+"'::uuid; $$;",
  ].join("\n"));
  await db.query("insert into auth.users(id) values ($1::uuid)",[OWNER]);
  // Original (64-cap) functions, sliced from the original migration.
  const regMarker="create or replace function public.ordax_register_forge_instance_v1(";
  const preMarker="create or replace function public.ordax_update_forge_presence_v1(";
  const resMarker="create or replace function public.ordax_resolve_forge_mcp_instance_v1(";
  await db.exec(sliceFn(original,regMarker,preMarker));
  await db.exec(sliceFn(original,preMarker,resMarker));
  const register=async(n:number,instance=INSTANCE)=>{
    const result=await db.query("select public.ordax_register_forge_instance_v1($1::uuid,$2::uuid,$3::text,$4::text,$5::jsonb,$6::text) as result",
      [OWNER,instance,"Forge Achegue-se","0.2.0-alpha.51",JSON.stringify(catalog(n)),DIGEST]);
    return (result.rows[0] as any).result;
  };
  const presence=async(n:number,instance=INSTANCE)=>{
    const result=await db.query("select public.ordax_update_forge_presence_v1($1::uuid,$2::uuid,$3::boolean,$4::text,$5::jsonb,$6::text) as result",
      [OWNER,instance,true,"0.2.0-alpha.51",JSON.stringify(catalog(n)),DIGEST]);
    return (result.rows[0] as any).result;
  };

  // Pre-migration: the 64 cap rejects the 65-tool catalog the Host sends.
  assert.equal((await register(64)).ok,true);
  assert.equal((await register(65)).error,"forge_instance_registration_invalid");
  assert.equal((await presence(65)).error,"forge_presence_invalid");

  // Apply the migration under test (whole file: constraint + both functions).
  await db.exec(migration);

  // Post-migration: 65 and 128 tools register and report presence.
  assert.equal((await register(65)).ok,true);
  assert.equal((await register(128)).ok,true);
  assert.equal((await register(129)).error,"forge_instance_registration_invalid");
  assert.equal((await register(0)).error,"forge_instance_registration_invalid");
  assert.equal((await presence(65)).ok,true);
  assert.equal((await presence(128)).ok,true);
  assert.equal((await presence(129)).error,"forge_presence_invalid");

  // The table CHECK itself was raised, not dropped: a direct 65-tool insert
  // succeeds, a direct 129-tool insert still violates the constraint.
  await db.query("insert into private.ordax_forge_instances(instance_id,owner_user_id,display_name,app_version,catalog,catalog_digest,reported_online) values ($1::uuid,$2::uuid,'Direct','v1',$3::jsonb,$4::text,false)",
    [DIRECT65,OWNER,JSON.stringify(catalog(65)),DIGEST]);
  await assert.rejects(()=>db.query("insert into private.ordax_forge_instances(instance_id,owner_user_id,display_name,app_version,catalog,catalog_digest,reported_online) values ($1::uuid,$2::uuid,'Direct','v1',$3::jsonb,$4::text,false)",
    [DIRECT129,OWNER,JSON.stringify(catalog(129)),DIGEST]));
});
