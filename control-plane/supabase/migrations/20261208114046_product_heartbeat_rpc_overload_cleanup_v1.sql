begin;

-- Repair only the four overloads added by the already-applied
-- 20261208103000_product_heartbeat_session_instance_union_v1 migration.
-- That migration was applied AFTER the canonical consolidation and recreated
-- the session-before-instance variants, so PostgreSQL again saw ambiguous
-- defaulted overloads (SQLSTATE 42725).
--
-- The canonical instance-before-session signatures remain in place. This
-- transaction drops no rows, columns, credentials, grants or device records.
-- RESTRICT is deliberate: any dependent object aborts the transaction.
-- No CASCADE and no function recreation are required.

do $preflight$
declare
  v_count integer;
begin
  select count(*) into v_count
    from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public'
     and p.proname in (
       'ordax_record_product_presence_v1',
       'ordax_record_product_heartbeat_v1',
       'ordax_authenticated_product_heartbeat_v1',
       'ordax_authenticated_product_heartbeat_v2'
     );

  if v_count <> 8 then
    raise exception 'heartbeat-rpc-overload-cleanup-preflight-count-unexpected'
      using errcode = '55000';
  end if;

  -- Canonical signatures that must survive.
  if pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)') is null
     or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)') is null then
    raise exception 'heartbeat-rpc-canonical-signature-missing'
      using errcode = '55000';
  end if;

  -- Only the four exact session-before-instance signatures may be removed.
  if pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,boolean,boolean,text,timestamptz,uuid,text)') is null
     or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz,uuid,text)') is null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz,uuid,text)') is null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz,uuid,text)') is null then
    raise exception 'heartbeat-rpc-session-instance-overload-preflight-failed'
      using errcode = '55000';
  end if;

  if not coalesce((
    select p.pronargdefaults = 7 and p.prosecdef
       and 'search_path=""' = any(p.proconfig)
      from pg_catalog.pg_proc p
     where p.oid = pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)')
  ), false)
  or not coalesce((
    select p.pronargdefaults = 6 and p.prosecdef
       and 'search_path=""' = any(p.proconfig)
      from pg_catalog.pg_proc p
     where p.oid = pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)')
  ), false)
  or not coalesce((
    select p.pronargdefaults = 6 and p.prosecdef
       and 'search_path=""' = any(p.proconfig)
      from pg_catalog.pg_proc p
     where p.oid = pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)')
  ), false)
  or not coalesce((
    select p.pronargdefaults = 6 and p.prosecdef
       and 'search_path=""' = any(p.proconfig)
      from pg_catalog.pg_proc p
     where p.oid = pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)')
  ), false) then
    raise exception 'heartbeat-rpc-canonical-security-preflight-failed'
      using errcode = '55000';
  end if;
end;
$preflight$;

drop function public.ordax_authenticated_product_heartbeat_v2(
  uuid,text,boolean,text,text,text,boolean,integer,text[],
  boolean,boolean,text,timestamptz,uuid,text
) restrict;

drop function public.ordax_authenticated_product_heartbeat_v1(
  uuid,text,boolean,text,text,text,boolean,integer,
  boolean,boolean,text,timestamptz,uuid,text
) restrict;

drop function public.ordax_record_product_heartbeat_v1(
  uuid,boolean,text,text,text,boolean,integer,
  boolean,boolean,text,timestamptz,uuid,text
) restrict;

drop function public.ordax_record_product_presence_v1(
  uuid,boolean,text,text,text,boolean,
  boolean,boolean,text,timestamptz,uuid,text
) restrict;

do $postflight$
declare
  v_count integer;
begin
  select count(*) into v_count
    from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public'
     and p.proname in (
       'ordax_record_product_presence_v1',
       'ordax_record_product_heartbeat_v1',
       'ordax_authenticated_product_heartbeat_v1',
       'ordax_authenticated_product_heartbeat_v2'
     );

  if v_count <> 4
     or pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,boolean,boolean,text,timestamptz,uuid,text)') is not null
     or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz,uuid,text)') is not null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,boolean,boolean,text,timestamptz,uuid,text)') is not null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],boolean,boolean,text,timestamptz,uuid,text)') is not null
     or pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)') is null
     or pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)') is null
     or pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)') is null
     or not coalesce((
       select p.pronargdefaults = 7 and p.prosecdef
          and 'search_path=""' = any(p.proconfig)
         from pg_catalog.pg_proc p
        where p.oid = pg_catalog.to_regprocedure('public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)')
     ), false)
     or not coalesce((
       select p.pronargdefaults = 6 and p.prosecdef
          and 'search_path=""' = any(p.proconfig)
         from pg_catalog.pg_proc p
        where p.oid = pg_catalog.to_regprocedure('public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)')
     ), false)
     or not coalesce((
       select p.pronargdefaults = 6 and p.prosecdef
          and 'search_path=""' = any(p.proconfig)
         from pg_catalog.pg_proc p
        where p.oid = pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)')
     ), false)
     or not coalesce((
       select p.pronargdefaults = 6 and p.prosecdef
          and 'search_path=""' = any(p.proconfig)
         from pg_catalog.pg_proc p
        where p.oid = pg_catalog.to_regprocedure('public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)')
     ), false)
     or not has_function_privilege('service_role',
       'public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or not has_function_privilege('ordax_edge_executor',
       'public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or not has_function_privilege('ordax_edge_executor',
       'public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or not has_function_privilege('ordax_edge_executor',
       'public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or has_function_privilege('anon',
       'public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or has_function_privilege('authenticated',
       'public.ordax_record_product_presence_v1(uuid,boolean,text,text,text,boolean,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or has_function_privilege('service_role',
       'public.ordax_record_product_heartbeat_v1(uuid,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or has_function_privilege('service_role',
       'public.ordax_authenticated_product_heartbeat_v1(uuid,text,boolean,text,text,text,boolean,integer,uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE')
     or has_function_privilege('service_role',
       'public.ordax_authenticated_product_heartbeat_v2(uuid,text,boolean,text,text,text,boolean,integer,text[],uuid,text,boolean,boolean,text,timestamptz)', 'EXECUTE') then
    raise exception 'heartbeat-rpc-overload-cleanup-postflight-failed'
      using errcode = '55000';
  end if;
end;
$postflight$;

commit;
