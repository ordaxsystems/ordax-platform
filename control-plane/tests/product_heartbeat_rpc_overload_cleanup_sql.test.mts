import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import {createRequire} from "node:module";

const require=createRequire(new URL("../cloudflare/package.json",import.meta.url));
const {PGlite}=require("@electric-sql/pglite");
const migration=fs.readFileSync(new URL(
  "../supabase/migrations/20261208114046_product_heartbeat_rpc_overload_cleanup_v1.sql",
  import.meta.url,
),"utf8");

const CANONICAL_SQL=`
create function public.ordax_record_product_presence_v1(
  p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
  p_capability_digest text,p_force boolean default false,
  p_instance_id uuid default null,p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
) returns boolean language sql security definer set search_path = '' as $$ select true $$;

create function public.ordax_record_product_heartbeat_v1(
  p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
  p_capability_digest text,p_force boolean,p_max_concurrent_jobs integer,
  p_instance_id uuid default null,p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
) returns jsonb language sql security definer set search_path = '' as $$ select '{"ok":true,"recorded":true}'::jsonb $$;

create function public.ordax_authenticated_product_heartbeat_v1(
  p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
  p_agent_version text,p_capability_digest text,p_force boolean,
  p_max_concurrent_jobs integer,p_instance_id uuid default null,
  p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
) returns jsonb language sql security definer set search_path = '' as $$ select '{"ok":true,"recorded":true}'::jsonb $$;

create function public.ordax_authenticated_product_heartbeat_v2(
  p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
  p_agent_version text,p_capability_digest text,p_force boolean,
  p_max_concurrent_jobs integer,p_actions text[],
  p_instance_id uuid default null,p_catalog_digest text default null,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null
) returns jsonb language sql security definer set search_path = '' as $$ select '{"ok":true,"recorded":true}'::jsonb $$;
`;

const REINTRODUCED_UNION_OVERLOADS_SQL=`
create function public.ordax_record_product_presence_v1(
  p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
  p_capability_digest text,p_force boolean default false,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null,
  p_instance_id uuid default null,p_catalog_digest text default null
) returns boolean language sql security definer set search_path = '' as $$ select false $$;

create function public.ordax_record_product_heartbeat_v1(
  p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
  p_capability_digest text,p_force boolean,p_max_concurrent_jobs integer,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null,
  p_instance_id uuid default null,p_catalog_digest text default null
) returns jsonb language sql security definer set search_path = '' as $$ select '{}'::jsonb $$;

create function public.ordax_authenticated_product_heartbeat_v1(
  p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
  p_agent_version text,p_capability_digest text,p_force boolean,
  p_max_concurrent_jobs integer,
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null,
  p_instance_id uuid default null,p_catalog_digest text default null
) returns jsonb language sql security definer set search_path = '' as $$ select '{}'::jsonb $$;

create function public.ordax_authenticated_product_heartbeat_v2(
  p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
  p_agent_version text,p_capability_digest text,p_force boolean,
  p_max_concurrent_jobs integer,p_actions text[],
  p_desktop_session_account_authenticated boolean default null,
  p_desktop_session_pin_unlocked boolean default null,
  p_desktop_session_subject_fingerprint text default null,
  p_desktop_session_attested_at timestamptz default null,
  p_instance_id uuid default null,p_catalog_digest text default null
) returns jsonb language sql security definer set search_path = '' as $$ select '{}'::jsonb $$;
`;

const PRIVILEGE_SQL=`
revoke all on function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)
  from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)
  to service_role;
revoke all on function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)
  from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)
  to ordax_edge_executor;
revoke all on function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)
  from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)
  to ordax_edge_executor;
revoke all on function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)
  from public,anon,authenticated,service_role,ordax_edge_runtime,ordax_edge_executor;
grant execute on function public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)
  to ordax_edge_executor;
`;

const CANONICAL_SIGNATURES = [
  "public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)",
  "public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)",
  "public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)",
  "public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)",
];

const UNION_SIGNATURES = [
  "public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,boolean,boolean,text,timestamptz,uuid,text)",
  "public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz,uuid,text)",
  "public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz,uuid,text)",
  "public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz,uuid,text)",
];

async function setupDatabase() {
  const db=new PGlite();
  await db.exec(`
    create role anon;
    create role authenticated;
    create role service_role;
    create role ordax_edge_runtime;
    create role ordax_edge_executor;
    create table public.ordax_device_presence(device_id uuid primary key,payload text not null);
    insert into public.ordax_device_presence values
      ('11111111-1111-4111-8111-111111111111','presence-row-must-survive');
  `);
  await db.exec(CANONICAL_SQL);
  await db.exec(REINTRODUCED_UNION_OVERLOADS_SQL);
  await db.exec(PRIVILEGE_SQL);
  return db;
}

test("cleanup removes only the four reintroduced union overloads and keeps canonical security and data",async()=>{
  const db=await setupDatabase();
  try{
    const before=await db.query(`
      select count(*)::integer as total
      from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
      where n.nspname='public' and p.proname in (
        'ordax_record_product_presence_v1','ordax_record_product_heartbeat_v1',
        'ordax_authenticated_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v2'
      )
    `);
    assert.equal(before.rows[0].total,8);

    await db.exec(migration);

    const after=await db.query(`
      select p.proname,count(*)::integer as overloads,
             max(p.pronargdefaults)::integer as defaults,
             bool_and(p.prosecdef) as security_definer,
             bool_and('search_path=""'=any(p.proconfig)) as empty_search_path
      from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
      where n.nspname='public' and p.proname in (
        'ordax_record_product_presence_v1','ordax_record_product_heartbeat_v1',
        'ordax_authenticated_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v2'
      )
      group by p.proname order by p.proname
    `);
    assert.equal(after.rows.length,4);
    for(const row of after.rows){
      assert.equal(row.overloads,1);
      assert.equal(row.security_definer,true);
      assert.equal(row.empty_search_path,true);
    }
    assert.deepEqual(Object.fromEntries(after.rows.map((row:any)=>[row.proname,row.defaults])),{
      ordax_authenticated_product_heartbeat_v1:6,
      ordax_authenticated_product_heartbeat_v2:6,
      ordax_record_product_heartbeat_v1:6,
      ordax_record_product_presence_v1:7,
    });

    for(const signature of CANONICAL_SIGNATURES){
      const found=await db.query("select pg_catalog.to_regprocedure($1)::text as signature",[signature]);
      assert.equal(found.rows[0].signature,signature);
    }
    for(const signature of UNION_SIGNATURES){
      const found=await db.query("select pg_catalog.to_regprocedure($1)::text as signature",[signature]);
      assert.equal(found.rows[0].signature,null);
    }

    const grants=await db.query(`
      select
        has_function_privilege('service_role',${"'" + "public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as presence_service,
        has_function_privilege('ordax_edge_executor',${"'" + "public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as record_edge,
        has_function_privilege('ordax_edge_executor',${"'" + "public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as auth1_edge,
        has_function_privilege('ordax_edge_executor',${"'" + "public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as auth2_edge,
        has_function_privilege('anon',${"'" + "public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as anon_exec,
        has_function_privilege('authenticated',${"'" + "public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as authenticated_exec,
        has_function_privilege('service_role',${"'" + "public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)" + "'"},'EXECUTE') as service_record_exec
    `);
    assert.deepEqual(grants.rows[0],{
      presence_service:true,record_edge:true,auth1_edge:true,auth2_edge:true,
      anon_exec:false,authenticated_exec:false,service_record_exec:false,
    });

    const sentinel=await db.query("select payload from public.ordax_device_presence where device_id='11111111-1111-4111-8111-111111111111'");
    assert.deepEqual(sentinel.rows,[{payload:"presence-row-must-survive"}]);
  }finally{
    await db.close();
  }
});

test("cleanup preflight fails closed when the production signature inventory is unexpected",async()=>{
  const db=new PGlite();
  try{
    await assert.rejects(()=>db.exec(migration),/heartbeat-rpc-overload-cleanup-preflight-count-unexpected/);
    const alive=await db.query("select 1 as alive");
    assert.equal(alive.rows[0].alive,1);
  }finally{
    await db.close();
  }
});
