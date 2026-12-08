import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import {createRequire} from "node:module";

const require=createRequire(new URL("../cloudflare/package.json",import.meta.url));
const {PGlite}=require("@electric-sql/pglite");
const migration=fs.readFileSync(new URL(
  "../supabase/migrations/20261208100000_product_heartbeat_rpc_canonical_v1.sql",import.meta.url,
),"utf8");

const TOKEN="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CAPABILITY_DIGEST="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SESSION_FINGERPRINT="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

const OLD_SIGNATURES_SQL=`
  create function public.ordax_record_product_presence_v1(
    p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
    p_capability_digest text,p_force boolean default false,
    p_desktop_session_account_authenticated boolean default null,
    p_desktop_session_pin_unlocked boolean default null,
    p_desktop_session_subject_fingerprint text default null,
    p_desktop_session_attested_at timestamptz default null
  ) returns boolean language sql as $$ select false $$;
  create function public.ordax_record_product_presence_v1(
    p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
    p_capability_digest text,p_force boolean default false,
    p_instance_id uuid default null,p_catalog_digest text default null
  ) returns boolean language sql as $$ select false $$;

  create function public.ordax_record_product_heartbeat_v1(
    p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
    p_capability_digest text,p_force boolean,p_max_concurrent_jobs integer,
    p_desktop_session_account_authenticated boolean default null,
    p_desktop_session_pin_unlocked boolean default null,
    p_desktop_session_subject_fingerprint text default null,
    p_desktop_session_attested_at timestamptz default null
  ) returns jsonb language sql as $$ select '{}'::jsonb $$;
  create function public.ordax_record_product_heartbeat_v1(
    p_device_id uuid,p_online boolean,p_runtime_kind text,p_agent_version text,
    p_capability_digest text,p_force boolean,p_max_concurrent_jobs integer,
    p_instance_id uuid default null,p_catalog_digest text default null
  ) returns jsonb language sql as $$ select '{}'::jsonb $$;

  create function public.ordax_authenticated_product_heartbeat_v1(
    p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
    p_agent_version text,p_capability_digest text,p_force boolean,
    p_max_concurrent_jobs integer,
    p_desktop_session_account_authenticated boolean default null,
    p_desktop_session_pin_unlocked boolean default null,
    p_desktop_session_subject_fingerprint text default null,
    p_desktop_session_attested_at timestamptz default null
  ) returns jsonb language sql as $$ select '{}'::jsonb $$;
  create function public.ordax_authenticated_product_heartbeat_v1(
    p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
    p_agent_version text,p_capability_digest text,p_force boolean,
    p_max_concurrent_jobs integer,p_instance_id uuid default null,
    p_catalog_digest text default null
  ) returns jsonb language sql as $$ select '{}'::jsonb $$;

  create function public.ordax_authenticated_product_heartbeat_v2(
    p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
    p_agent_version text,p_capability_digest text,p_force boolean,
    p_max_concurrent_jobs integer,p_actions text[],
    p_desktop_session_account_authenticated boolean default null,
    p_desktop_session_pin_unlocked boolean default null,
    p_desktop_session_subject_fingerprint text default null,
    p_desktop_session_attested_at timestamptz default null
  ) returns jsonb language sql as $$ select '{}'::jsonb $$;
  create function public.ordax_authenticated_product_heartbeat_v2(
    p_device_id uuid,p_token_sha256 text,p_online boolean,p_runtime_kind text,
    p_agent_version text,p_capability_digest text,p_force boolean,
    p_max_concurrent_jobs integer,p_actions text[],
    p_instance_id uuid default null,p_catalog_digest text default null
  ) returns jsonb language sql as $$ select '{}'::jsonb $$;
`;

test("one canonical superset signature replaces every ambiguous heartbeat overload and retains old callers",async()=>{
  const db=new PGlite();
  try{
    await db.exec(`
      create role anon;
      create role authenticated;
      create role service_role;
      create role ordax_edge_runtime;
      create role ordax_edge_executor;
      create table public.ordax_device_presence(
        device_id uuid primary key,
        online boolean not null,
        runtime_kind text,
        agent_version text,
        capability_digest text,
        instance_id uuid,
        catalog_digest text,
        desktop_session_account_authenticated boolean,
        desktop_session_pin_unlocked boolean,
        desktop_session_subject_fingerprint text,
        desktop_session_attested_at timestamptz,
        last_seen_at timestamptz,
        observed_at timestamptz,
        capability_manifest text[],
        capability_manifest_digest text
      );
      create function public.ordax_authenticate_product_device_v1(
        p_device_id uuid,p_token_sha256 text
      ) returns boolean language sql stable as $$ select p_token_sha256='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' $$;
      create function public.ordax_record_product_capacity_v1(
        p_device_id uuid,p_max_concurrent_jobs integer
      ) returns boolean language sql as $$ select p_max_concurrent_jobs between 1 and 32 $$;
    `);
    await db.exec(OLD_SIGNATURES_SQL);

    const before=await db.query(`
      select proname,count(*)::integer as overloads
      from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
      where n.nspname='public' and proname in (
        'ordax_record_product_presence_v1','ordax_record_product_heartbeat_v1',
        'ordax_authenticated_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v2'
      )
      group by proname order by proname
    `);
    assert.equal(before.rows.length,4);
    assert.deepEqual(before.rows.map((x:any)=>x.overloads),[2,2,2,2]);

    await db.exec(migration);

    const after=await db.query(`
      select proname,count(*)::integer as overloads,max(pronargdefaults)::integer as defaults
      from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
      where n.nspname='public' and proname in (
        'ordax_record_product_presence_v1','ordax_record_product_heartbeat_v1',
        'ordax_authenticated_product_heartbeat_v1','ordax_authenticated_product_heartbeat_v2'
      )
      group by proname order by proname
    `);
    assert.equal(after.rows.length,4);
    assert.deepEqual(after.rows.map((x:any)=>x.overloads),[1,1,1,1]);
    assert.deepEqual(
      Object.fromEntries(after.rows.map((x:any)=>[x.proname,x.defaults])),
      {
        ordax_authenticated_product_heartbeat_v1:6,
        ordax_authenticated_product_heartbeat_v2:6,
        ordax_record_product_heartbeat_v1:6,
        ordax_record_product_presence_v1:7,
      },
    );

    const check=await db.query(`
      select
        has_function_privilege('service_role',
          'public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE') as presence_service,
        has_function_privilege('ordax_edge_executor',
          'public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE') as record_edge,
        has_function_privilege('ordax_edge_executor',
          'public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)','EXECUTE') as auth1_edge,
        has_function_privilege('ordax_edge_executor',
          'public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE') as auth2_edge,
        has_function_privilege('anon',
          'public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE') as anon_exec,
        has_function_privilege('service_role',
          'public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)','EXECUTE') as service_exec
    `);
    assert.deepEqual(check.rows[0],{
      presence_service:true,record_edge:true,auth1_edge:true,auth2_edge:true,
      anon_exec:false,service_exec:false,
    });

    // Old Runtime arities resolve to the one superset signature via defaults.
    const legacyPresence=await db.query(
      "select public.ordax_record_product_presence_v1($1::uuid,$2::boolean,'desktop-agent','1.31.0',$3::text,$4::boolean) as result",
      ["11111111-1111-4111-8111-111111111111",true,CAPABILITY_DIGEST,true],
    );
    assert.equal((legacyPresence.rows[0] as any).result,true);

    const legacyRecord=await db.query(
      "select public.ordax_record_product_heartbeat_v1($1::uuid,true,'desktop-agent','1.31.0',$2::text,true,8) as result",
      ["22222222-2222-4222-8222-222222222222",CAPABILITY_DIGEST],
    );
    assert.deepEqual((legacyRecord.rows[0] as any).result,{ok:true,recorded:true});

    const legacyAuth=await db.query(
      "select public.ordax_authenticated_product_heartbeat_v1($1::uuid,$2::text,true,'desktop-agent','1.31.0',$3::text,true,8) as result",
      ["33333333-3333-4333-8333-333333333333",TOKEN,CAPABILITY_DIGEST],
    );
    assert.deepEqual((legacyAuth.rows[0] as any).result,{ok:true,recorded:true});

    const legacyAuthV2=await db.query(
      "select public.ordax_authenticated_product_heartbeat_v2($1::uuid,$2::text,true,'desktop-agent','1.31.0',$3::text,true,8,$4::text[]) as result",
      ["44444444-4444-4444-8444-444444444444",TOKEN,CAPABILITY_DIGEST,["agent.status"]],
    );
    assert.deepEqual((legacyAuthV2.rows[0] as any).result,{ok:true,recorded:true});

    // The full superset persists both metadata families in one presence write.
    const device="55555555-5555-4555-8555-555555555555";
    const instance="66666666-6666-4666-8666-666666666666";
    const catalog="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const freshAttestation=(await db.query("select clock_timestamp()::text as now")).rows[0].now;
    const full=await db.query(
      "select public.ordax_authenticated_product_heartbeat_v2("+
      "$1::uuid,$2::text,true,'desktop-agent','1.31.0',$3::text,true,8,$4::text[],"+
      "$5::uuid,$6::text,true,true,$7::text,$8::timestamptz) as result",
      [device,TOKEN,CAPABILITY_DIGEST,["agent.status"],instance,catalog,SESSION_FINGERPRINT,freshAttestation],
    );
    assert.deepEqual((full.rows[0] as any).result,{ok:true,recorded:true});
    const saved=await db.query(
      "select instance_id::text,catalog_digest,desktop_session_account_authenticated,"+
      "desktop_session_pin_unlocked,desktop_session_subject_fingerprint,capability_manifest "+
      "from public.ordax_device_presence where device_id=$1::uuid",[device],
    );
    assert.deepEqual(saved.rows[0],{
      instance_id:instance,catalog_digest:catalog,
      desktop_session_account_authenticated:true,desktop_session_pin_unlocked:true,
      desktop_session_subject_fingerprint:SESSION_FINGERPRINT,
      capability_manifest:["agent.status"],
    });

    // A half instance/catalog binding is rejected before presence or capacity changes.
    const half=await db.query(
      "select public.ordax_authenticated_product_heartbeat_v1("+
      "$1::uuid,$2::text,true,'desktop-agent','1.31.0',$3::text,true,8,$4::uuid,null::text) as result",
      ["77777777-7777-4777-8777-777777777777",TOKEN,CAPABILITY_DIGEST,instance],
    );
    assert.deepEqual((half.rows[0] as any).result,{ok:false,error:"product_capacity_unavailable"});
  } finally {
    await db.close();
  }
});
