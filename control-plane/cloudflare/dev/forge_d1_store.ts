/**
 * DEV-only Forge operational store on Cloudflare D1.
 * The caller MUST pass identity fields returned by authenticateProductRequest
 * after JWT signature/issuer/audience/expiry validation. This module never
 * accepts identity from a tool payload and never creates login credentials.
 */
export type ForgeD1Statement = {
  bind(...values: unknown[]): ForgeD1Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results?: T[]; meta?: { changes?: number } }>;
  run(): Promise<{ meta?: { changes?: number } }>;
};
export type ForgeD1Database = {
  prepare(sql: string): ForgeD1Statement;
  batch<T = Record<string, unknown>>(statements: ForgeD1Statement[]): Promise<Array<{ results?: T[]; meta?: { changes?: number } }>>;
};
export type ForgeD1Env = {
  DB: ForgeD1Database;
  PRODUCT_AUTH_ISSUER: string;
};
export type ForgePrincipal = { issuer: string; ownerUserId: string; clientId: string };
type Json = Record<string, unknown>;
type Row = Record<string, any>;
const NATIVE_CLIENT_ID = "6a94ae80-a59c-4f48-a32c-2e15da34374f";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CLIENT_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;
const now = () => Date.now();
const iso = (n: number | null | undefined) => n == null ? null : new Date(n).toISOString();
const obj = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);
const rows = <T>(r: { results?: T[] } | null | undefined): T[] => Array.isArray(r?.results) ? r.results : [];
const changed = (r: { meta?: { changes?: number } } | null | undefined) => Number(r?.meta?.changes ?? 0);
function stable(v: any): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stable).join(",") + "]";
  return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + stable(v[k])).join(",") + "}";
}
function validPrincipal(p: ForgePrincipal): boolean {
  return UUID.test(p.ownerUserId) && CLIENT_UUID.test(p.clientId)
    && typeof p.issuer === "string" && p.issuer.length >= 8 && p.issuer.length <= 512;
}
async function authorize(db: ForgeD1Database, p: ForgePrincipal, native = false): Promise<boolean> {
  if (!validPrincipal(p) || (native && p.clientId.toLowerCase() !== NATIVE_CLIENT_ID)) return false;
  // owner_user_id is a projection of the already-verified Supabase (iss,sub).
  // It is not a local login or an independently provisioned identity.
  await db.prepare(
    "INSERT INTO product_owners(owner_user_id,issuer,subject_id,state,created_at_ms,updated_at_ms) " +
    "VALUES(?,?,?,'active',?,?) ON CONFLICT(issuer,subject_id) DO NOTHING",
  ).bind(p.ownerUserId, p.issuer, p.ownerUserId, now(), now()).run();
  const owner = await db.prepare(
    "SELECT owner_user_id FROM product_owners WHERE owner_user_id=? AND issuer=? AND subject_id=? AND state='active'",
  ).bind(p.ownerUserId, p.issuer, p.ownerUserId).first();
  if (!owner) return false;
  const client = await db.prepare(
    "SELECT 1 AS ok FROM product_oauth_clients WHERE client_id=? AND deleted_at_ms IS NULL",
  ).bind(p.clientId.toLowerCase()).first();
  if (!client) return false;
  const consent = await db.prepare(
    "SELECT 1 AS ok FROM product_client_consents WHERE owner_user_id=? AND client_kind='product-mcp' AND client_id=? AND consent_state='active' AND revoked_at_ms IS NULL",
  ).bind(p.ownerUserId, p.clientId.toLowerCase()).first();
  return !!consent;
}
function receipt(row: Row): Json {
  return {
    ok: true, request_id: row.request_id, effect_id: row.effect_id, status: row.status,
    result: row.result_json == null ? null : JSON.parse(row.result_json),
    error_code: row.error_code ?? null, created_at: iso(row.created_at_ms),
    started_at: iso(row.started_at_ms), finished_at: iso(row.finished_at_ms),
  };
}
function invalid(error: string): Json { return { ok: false, error }; }

export async function registerForgeInstance(env: ForgeD1Env, p: ForgePrincipal, input: {
  instanceId: string; displayName: string; appVersion: string; catalog: unknown[]; catalogDigest: string;
}): Promise<Json> {
  if (!await authorize(env.DB, p, true)) return invalid("forge_instance_registration_invalid");
  const t = now();
  if (!UUID.test(input.instanceId) || typeof input.displayName !== "string" ||
      input.displayName.length < 1 || input.displayName.length > 160 || input.displayName.trim() !== input.displayName ||
      typeof input.appVersion !== "string" || input.appVersion.length < 1 || input.appVersion.length > 80 ||
      input.appVersion.trim() !== input.appVersion || !Array.isArray(input.catalog) ||
      input.catalog.length < 1 || input.catalog.length > 128 || !HEX64.test(input.catalogDigest))
    return invalid("forge_instance_registration_invalid");
  const existing = await env.DB.prepare(
    "SELECT owner_user_id,revoked_at_ms FROM product_forge_instances WHERE instance_id=?",
  ).bind(input.instanceId).first<Row>();
  if (existing && existing.owner_user_id !== p.ownerUserId) return invalid("forge_instance_owner_mismatch");
  if (existing?.revoked_at_ms != null) return invalid("forge_instance_revoked");
  if (existing) {
    await env.DB.prepare(
      "UPDATE product_forge_instances SET display_name=?,app_version=?,catalog_json=?,catalog_digest=?,reported_online=1,last_seen_at_ms=?,updated_at_ms=? WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL",
    ).bind(input.displayName,input.appVersion,JSON.stringify(input.catalog),input.catalogDigest,t,t,input.instanceId,p.ownerUserId).run();
  } else {
    await env.DB.prepare(
      "INSERT INTO product_forge_instances(instance_id,owner_user_id,display_name,app_version,catalog_json,catalog_digest,reported_online,last_seen_at_ms,created_at_ms,updated_at_ms) VALUES(?,?,?,?,?,?,1,?,?,?)",
    ).bind(input.instanceId,p.ownerUserId,input.displayName,input.appVersion,JSON.stringify(input.catalog),input.catalogDigest,t,t,t).run();
  }
  return { ok:true, instance_id:input.instanceId, registered:true, last_seen_at:iso(t) };
}

export async function updateForgePresence(env: ForgeD1Env,p: ForgePrincipal,input:{
  instanceId:string;online:boolean;appVersion:string;catalog:unknown[];catalogDigest:string;
}):Promise<Json>{
  if(!await authorize(env.DB,p,true))return invalid("forge_presence_invalid");
  if(!UUID.test(input.instanceId)||typeof input.online!=="boolean"||
    typeof input.appVersion!=="string"||input.appVersion.length<1||input.appVersion.length>80||
    input.appVersion.trim()!==input.appVersion||!Array.isArray(input.catalog)||
    input.catalog.length<1||input.catalog.length>128||!HEX64.test(input.catalogDigest))
    return invalid("forge_presence_invalid");
  const t=now();
  const r=await env.DB.prepare(
    "UPDATE product_forge_instances SET reported_online=?,app_version=?,catalog_json=?,catalog_digest=?,last_seen_at_ms=?,updated_at_ms=? WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL",
  ).bind(input.online?1:0,input.appVersion,JSON.stringify(input.catalog),input.catalogDigest,t,t,input.instanceId,p.ownerUserId).run();
  return changed(r)===1?{ok:true,instance_id:input.instanceId,online:input.online,last_seen_at:iso(t)}:invalid("forge_instance_not_found");
}

export async function resolveForgeMcpInstance(env:ForgeD1Env,p:ForgePrincipal):Promise<Json>{
  if(!await authorize(env.DB,p))return invalid("forge_mcp_authorization_required");
  const bound=await env.DB.prepare(
    "SELECT i.* FROM product_forge_mcp_bindings b JOIN product_forge_instances i ON i.instance_id=b.instance_id WHERE b.owner_user_id=? AND b.client_id=? AND b.revoked_at_ms IS NULL AND i.owner_user_id=? AND i.revoked_at_ms IS NULL",
  ).bind(p.ownerUserId,p.clientId.toLowerCase(),p.ownerUserId).first<Row>();
  let instance=bound;
  if(!instance){
    const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM product_forge_instances WHERE owner_user_id=? AND revoked_at_ms IS NULL").bind(p.ownerUserId).first<{n:number}>();
    const n=Number(count?.n??0);
    if(n===0)return invalid("forge_instance_unavailable");
    if(n>1)return {ok:false,error:"forge_instance_selection_required",candidate_count:n};
    instance=await env.DB.prepare("SELECT * FROM product_forge_instances WHERE owner_user_id=? AND revoked_at_ms IS NULL LIMIT 1").bind(p.ownerUserId).first<Row>();
    if(!instance)return invalid("forge_instance_unavailable");
    const t=now();
    await env.DB.prepare(
      "INSERT INTO product_forge_mcp_bindings(owner_user_id,client_id,instance_id,bound_at_ms) VALUES(?,?,?,?) ON CONFLICT(owner_user_id,client_id) DO UPDATE SET instance_id=excluded.instance_id,bound_at_ms=excluded.bound_at_ms,revoked_at_ms=NULL",
    ).bind(p.ownerUserId,p.clientId.toLowerCase(),instance.instance_id,t).run();
  }
  const t=now();
  return {ok:true,instance_id:instance.instance_id,display_name:instance.display_name,app_version:instance.app_version,
    catalog:JSON.parse(instance.catalog_json),catalog_digest:instance.catalog_digest,
    online:!!instance.reported_online&&instance.last_seen_at_ms!=null&&instance.last_seen_at_ms>t-90000,
    last_seen_at:iso(instance.last_seen_at_ms)};
}

export async function listForgeMcpInstances(env:ForgeD1Env,p:ForgePrincipal):Promise<Json>{
  if(!await authorize(env.DB,p))return invalid("forge_mcp_authorization_required");
  const binding=await env.DB.prepare("SELECT instance_id FROM product_forge_mcp_bindings WHERE owner_user_id=? AND client_id=? AND revoked_at_ms IS NULL").bind(p.ownerUserId,p.clientId.toLowerCase()).first<{instance_id:string}>();
  const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM product_forge_instances WHERE owner_user_id=? AND revoked_at_ms IS NULL").bind(p.ownerUserId).first<{n:number}>();
  const t=now();
  const found=await env.DB.prepare(
    "SELECT instance_id,display_name,app_version,last_seen_at_ms,reported_online FROM product_forge_instances WHERE owner_user_id=? AND revoked_at_ms IS NULL ORDER BY CASE WHEN reported_online=1 AND last_seen_at_ms BETWEEN ? AND ? THEN 0 ELSE 1 END,last_seen_at_ms DESC,instance_id LIMIT 32",
  ).bind(p.ownerUserId,t-75000,t+15000).all<Row>();
  return {ok:true,bound_instance_id:binding?.instance_id??null,candidate_count:Number(count?.n??0),
    truncated:Number(count?.n??0)>32,instances:rows(found).map(i=>({instance_id:i.instance_id,display_name:i.display_name,
      app_version:i.app_version,last_seen_at:iso(i.last_seen_at_ms),
      online:!!i.reported_online&&i.last_seen_at_ms!=null&&i.last_seen_at_ms>=t-75000&&i.last_seen_at_ms<=t+15000,
      selected:i.instance_id===binding?.instance_id}))};
}

export async function selectForgeMcpInstance(env:ForgeD1Env,p:ForgePrincipal,input:{
  targetInstanceId:string;expectedInstanceId:string|null;
}):Promise<Json>{
  if(!await authorize(env.DB,p))return invalid("forge_mcp_authorization_required");
  if(!UUID.test(input.targetInstanceId))return invalid("forge_instance_selection_invalid");
  const current=await env.DB.prepare("SELECT instance_id FROM product_forge_mcp_bindings WHERE owner_user_id=? AND client_id=? AND revoked_at_ms IS NULL").bind(p.ownerUserId,p.clientId.toLowerCase()).first<{instance_id:string}>();
  const currentId=current?.instance_id??null;
  if(currentId!==input.expectedInstanceId)return invalid("forge_instance_binding_conflict");
  const t=now();
  const target=await env.DB.prepare(
    "SELECT 1 AS ok FROM product_forge_instances WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL AND reported_online=1 AND last_seen_at_ms BETWEEN ? AND ?",
  ).bind(input.targetInstanceId,p.ownerUserId,t-75000,t+15000).first();
  if(!target)return invalid("forge_instance_target_unavailable");
  if(currentId===input.targetInstanceId)return {ok:true,instance_id:input.targetInstanceId,previous_instance_id:currentId,changed:false};
  const pending=await env.DB.prepare(
    "SELECT 1 AS ok FROM product_forge_action_requests WHERE owner_user_id=? AND client_id=? AND status IN ('queued','leased','running') AND expires_at_ms>? LIMIT 1",
  ).bind(p.ownerUserId,p.clientId.toLowerCase(),t).first();
  if(pending)return invalid("forge_instance_selection_pending_actions");
  const result=await env.DB.prepare(
    "INSERT INTO product_forge_mcp_bindings(owner_user_id,client_id,instance_id,bound_at_ms,revoked_at_ms) VALUES(?,?,?,?,NULL) ON CONFLICT(owner_user_id,client_id) DO UPDATE SET instance_id=excluded.instance_id,bound_at_ms=excluded.bound_at_ms,revoked_at_ms=NULL WHERE product_forge_mcp_bindings.revoked_at_ms IS NOT NULL OR product_forge_mcp_bindings.instance_id=?",
  ).bind(p.ownerUserId,p.clientId.toLowerCase(),input.targetInstanceId,t,currentId).run();
  if(changed(result)!==1)return invalid("forge_instance_binding_conflict");
  return {ok:true,instance_id:input.targetInstanceId,previous_instance_id:currentId,changed:true};
}

export async function pruneForgeMcpInstances(env:ForgeD1Env,p:ForgePrincipal,input:{
  instanceId:string|null;olderThanSeconds:number|null;
}):Promise<Json>{
  if(!await authorize(env.DB,p))return invalid("forge_mcp_authorization_required");
  if((input.instanceId===null)===(input.olderThanSeconds===null)||
    (input.instanceId!==null&&!UUID.test(input.instanceId))||
    (input.olderThanSeconds!==null&&(!Number.isInteger(input.olderThanSeconds)||input.olderThanSeconds<3600||input.olderThanSeconds>31536000)))
    return invalid("forge_instance_prune_invalid");
  const t=now();
  const binding=await env.DB.prepare("SELECT instance_id FROM product_forge_mcp_bindings WHERE owner_user_id=? AND client_id=? AND revoked_at_ms IS NULL").bind(p.ownerUserId,p.clientId.toLowerCase()).first<{instance_id:string}>();
  if(input.instanceId!==null){
    const target=await env.DB.prepare("SELECT instance_id,reported_online,last_seen_at_ms FROM product_forge_instances WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL").bind(input.instanceId,p.ownerUserId).first<Row>();
    if(!target)return invalid("forge_instance_prune_not_found");
    if(target.instance_id===binding?.instance_id)return invalid("forge_instance_prune_bound");
    if(target.reported_online&&target.last_seen_at_ms!=null&&target.last_seen_at_ms>=t-75000&&target.last_seen_at_ms<=t+15000)return invalid("forge_instance_prune_online");
    const pending=await env.DB.prepare("SELECT 1 AS ok FROM product_forge_action_requests WHERE owner_user_id=? AND client_id=? AND instance_id=? AND status IN ('queued','leased','running') AND expires_at_ms>? LIMIT 1").bind(p.ownerUserId,p.clientId.toLowerCase(),input.instanceId,t).first();
    if(pending)return invalid("forge_instance_prune_pending_actions");
    await env.DB.prepare("UPDATE product_forge_instances SET revoked_at_ms=? WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL").bind(t,input.instanceId,p.ownerUserId).run();
    return {ok:true,bound_instance_id:binding?.instance_id??null,pruned:[input.instanceId],skipped:[],pruned_count:1,truncated:false};
  }
  const cutoff=t-(input.olderThanSeconds as number)*1000;
  const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM product_forge_instances WHERE owner_user_id=? AND revoked_at_ms IS NULL AND (last_seen_at_ms IS NULL OR last_seen_at_ms<?)").bind(p.ownerUserId,cutoff).first<{n:number}>();
  const candidates=await env.DB.prepare("SELECT instance_id FROM product_forge_instances WHERE owner_user_id=? AND revoked_at_ms IS NULL AND (last_seen_at_ms IS NULL OR last_seen_at_ms<?) ORDER BY last_seen_at_ms IS NOT NULL,last_seen_at_ms,instance_id LIMIT 32").bind(p.ownerUserId,cutoff).all<{instance_id:string}>();
  const pruned:string[]=[];const skipped:Json[]=[];const statements:ForgeD1Statement[]=[];
  for(const row of rows(candidates)){
    if(row.instance_id===binding?.instance_id){skipped.push({instance_id:row.instance_id,reason:"bound"});continue;}
    const pending=await env.DB.prepare("SELECT 1 AS ok FROM product_forge_action_requests WHERE owner_user_id=? AND client_id=? AND instance_id=? AND status IN ('queued','leased','running') AND expires_at_ms>? LIMIT 1").bind(p.ownerUserId,p.clientId.toLowerCase(),row.instance_id,t).first();
    if(pending){skipped.push({instance_id:row.instance_id,reason:"pending_actions"});continue;}
    statements.push(env.DB.prepare("UPDATE product_forge_instances SET revoked_at_ms=? WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL").bind(t,row.instance_id,p.ownerUserId));
    pruned.push(row.instance_id);
  }
  if(statements.length)await env.DB.batch(statements);
  return {ok:true,bound_instance_id:binding?.instance_id??null,pruned,skipped,pruned_count:pruned.length,truncated:Number(count?.n??0)>32};
}

export async function enqueueForgeAction(env:ForgeD1Env,p:ForgePrincipal,input:{
  instanceId:string;toolName:string;accessMode:"read"|"write";arguments:Json;idempotencyKey:string;expiresAt:string;
}):Promise<Json>{
  if(!await authorize(env.DB,p))return invalid("forge_mcp_authorization_required");
  const t=now(),expiry=Date.parse(input.expiresAt);
  if(!UUID.test(input.instanceId)||typeof input.toolName!=="string"||!/^forge_[a-z0-9_]{1,120}$/.test(input.toolName)||
    !["read","write"].includes(input.accessMode)||!obj(input.arguments)||
    typeof input.idempotencyKey!=="string"||input.idempotencyKey.length<16||input.idempotencyKey.length>180||
    !/^[A-Za-z0-9:_-]+$/.test(input.idempotencyKey)||!Number.isFinite(expiry)||expiry<=t||expiry>t+300000)
    return invalid("forge_action_invalid");
  const binding=await env.DB.prepare("SELECT 1 AS ok FROM product_forge_mcp_bindings b JOIN product_forge_instances i ON i.instance_id=b.instance_id WHERE b.owner_user_id=? AND b.client_id=? AND b.instance_id=? AND b.revoked_at_ms IS NULL AND i.owner_user_id=? AND i.revoked_at_ms IS NULL").bind(p.ownerUserId,p.clientId.toLowerCase(),input.instanceId,p.ownerUserId).first();
  if(!binding)return invalid("forge_instance_binding_required");
  const old=await env.DB.prepare("SELECT * FROM product_forge_action_requests WHERE owner_user_id=? AND client_id=? AND idempotency_key=?").bind(p.ownerUserId,p.clientId.toLowerCase(),input.idempotencyKey).first<Row>();
  if(old){
    if(old.instance_id!==input.instanceId||old.tool_name!==input.toolName||old.access_mode!==input.accessMode||stable(JSON.parse(old.arguments_json))!==stable(input.arguments))return invalid("idempotency_conflict");
    return {ok:true,replayed:true,request_id:old.request_id,effect_id:old.effect_id,status:old.status};
  }
  const requestId=crypto.randomUUID(),effectId=crypto.randomUUID();
  try{
    await env.DB.prepare("INSERT INTO product_forge_action_requests(request_id,effect_id,owner_user_id,client_id,instance_id,tool_name,access_mode,arguments_json,idempotency_key,status,expires_at_ms,created_at_ms) VALUES(?,?,?,?,?,?,?,?,?,'queued',?,?)").bind(requestId,effectId,p.ownerUserId,p.clientId.toLowerCase(),input.instanceId,input.toolName,input.accessMode,JSON.stringify(input.arguments),input.idempotencyKey,expiry,t).run();
  }catch{
    const raced=await env.DB.prepare("SELECT * FROM product_forge_action_requests WHERE owner_user_id=? AND client_id=? AND idempotency_key=?").bind(p.ownerUserId,p.clientId.toLowerCase(),input.idempotencyKey).first<Row>();
    if(!raced||raced.instance_id!==input.instanceId||raced.tool_name!==input.toolName||raced.access_mode!==input.accessMode||stable(JSON.parse(raced.arguments_json))!==stable(input.arguments))return invalid("idempotency_conflict");
    return {ok:true,replayed:true,request_id:raced.request_id,effect_id:raced.effect_id,status:raced.status};
  }
  return {ok:true,replayed:false,request_id:requestId,effect_id:effectId,status:"queued"};
}

export async function claimForgeAction(env:ForgeD1Env,p:ForgePrincipal,input:{
  instanceId:string;agentInstanceId:string;bootId:string;
}):Promise<Json>{
  if(!await authorize(env.DB,p,true))return invalid("forge_instance_unauthorized");
  if(!UUID.test(input.instanceId)||!UUID.test(input.agentInstanceId)||typeof input.bootId!=="string"||input.bootId.length<1||input.bootId.length>160)return invalid("forge_instance_unauthorized");
  const inst=await env.DB.prepare("SELECT 1 AS ok FROM product_forge_instances WHERE instance_id=? AND owner_user_id=? AND revoked_at_ms IS NULL").bind(input.instanceId,p.ownerUserId).first();
  if(!inst)return invalid("forge_instance_unauthorized");
  const t=now(),attempt=crypto.randomUUID(),lease=crypto.randomUUID();
  const result=await env.DB.batch([
    env.DB.prepare("UPDATE product_forge_action_requests SET status='expired',finished_at_ms=?,error_code='action_expired' WHERE instance_id=? AND status='queued' AND expires_at_ms<=?").bind(t,input.instanceId,t),
    env.DB.prepare("UPDATE product_forge_action_requests SET status='queued',attempt_id=NULL,lease_id=NULL,agent_instance_id=NULL,boot_id=NULL,lease_expires_at_ms=NULL WHERE instance_id=? AND status='leased' AND lease_expires_at_ms<=? AND expires_at_ms>?").bind(input.instanceId,t,t),
    env.DB.prepare("UPDATE product_forge_action_requests SET status='failed',finished_at_ms=?,error_code='execution_outcome_unconfirmed' WHERE instance_id=? AND status='running' AND lease_expires_at_ms<=?").bind(t,input.instanceId,t),
    env.DB.prepare("UPDATE product_forge_action_requests SET status='leased',attempt_id=?,lease_id=?,agent_instance_id=?,boot_id=?,lease_expires_at_ms=MIN(expires_at_ms,?) WHERE request_id=(SELECT request_id FROM product_forge_action_requests WHERE instance_id=? AND owner_user_id=? AND status='queued' AND expires_at_ms>? ORDER BY created_at_ms LIMIT 1) AND status='queued' RETURNING *").bind(attempt,lease,input.agentInstanceId,input.bootId,t+30000,input.instanceId,p.ownerUserId,t),
  ]);
  const job=rows(result[3])[0] as Row|undefined;
  if(!job)return {ok:true,job:null};
  return {ok:true,job:{request_id:job.request_id,effect_id:job.effect_id,tool_name:job.tool_name,
    access_mode:job.access_mode,arguments:JSON.parse(job.arguments_json),attempt_id:attempt,lease_id:lease,
    lease_expires_at:iso(job.lease_expires_at_ms)}};
}

export async function startForgeAction(env:ForgeD1Env,p:ForgePrincipal,input:{
  instanceId:string;requestId:string;attemptId:string;leaseId:string;agentInstanceId:string;bootId:string;
}):Promise<boolean>{
  if(!await authorize(env.DB,p,true))return false;
  const t=now();
  const r=await env.DB.prepare("UPDATE product_forge_action_requests SET status='running',started_at_ms=COALESCE(started_at_ms,?) WHERE request_id=? AND instance_id=? AND owner_user_id=? AND status='leased' AND attempt_id=? AND lease_id=? AND agent_instance_id=? AND boot_id=? AND lease_expires_at_ms>? AND expires_at_ms>?")
    .bind(t,input.requestId,input.instanceId,p.ownerUserId,input.attemptId,input.leaseId,input.agentInstanceId,input.bootId,t,t).run();
  return changed(r)===1;
}

export async function renewForgeAction(env:ForgeD1Env,p:ForgePrincipal,input:{
  instanceId:string;requestId:string;attemptId:string;leaseId:string;agentInstanceId:string;bootId:string;
}):Promise<string|null>{
  if(!await authorize(env.DB,p,true))return null;
  const t=now();
  const r=await env.DB.prepare("UPDATE product_forge_action_requests SET lease_expires_at_ms=MIN(expires_at_ms,?) WHERE request_id=? AND instance_id=? AND owner_user_id=? AND status='running' AND attempt_id=? AND lease_id=? AND agent_instance_id=? AND boot_id=? AND expires_at_ms>? RETURNING lease_expires_at_ms")
    .bind(t+30000,input.requestId,input.instanceId,p.ownerUserId,input.attemptId,input.leaseId,input.agentInstanceId,input.bootId,t).first<{lease_expires_at_ms:number}>();
  return iso(r?.lease_expires_at_ms);
}

export async function reportForgeAction(env:ForgeD1Env,p:ForgePrincipal,input:{
  instanceId:string;requestId:string;attemptId:string;leaseId:string;agentInstanceId:string;bootId:string;
  succeeded:boolean;result:unknown;errorCode:string|null;
}):Promise<Json>{
  if(!await authorize(env.DB,p,true))return invalid("forge_action_receipt_rejected");
  const t=now();
  const resultJson=input.result===undefined?null:JSON.stringify(input.result);
  const r=await env.DB.prepare(
    "UPDATE product_forge_action_requests SET status=?,result_json=?,error_code=?,finished_at_ms=?,lease_expires_at_ms=NULL WHERE request_id=? AND instance_id=? AND owner_user_id=? AND status='running' AND attempt_id=? AND lease_id=? AND agent_instance_id=? AND boot_id=?",
  ).bind(input.succeeded?"succeeded":"failed",resultJson,input.succeeded?null:(input.errorCode||"forge_action_failed"),t,input.requestId,input.instanceId,p.ownerUserId,input.attemptId,input.leaseId,input.agentInstanceId,input.bootId).run();
  return changed(r)===1?{ok:true,request_id:input.requestId,status:input.succeeded?"succeeded":"failed"}:invalid("forge_action_receipt_rejected");
}

export async function getForgeAction(env:ForgeD1Env,p:ForgePrincipal,input:{requestId:string}):Promise<Json>{
  if(!await authorize(env.DB,p))return invalid("forge_mcp_authorization_required");
  if(!UUID.test(input.requestId))return invalid("forge_action_not_found");
  const row=await env.DB.prepare("SELECT * FROM product_forge_action_requests WHERE request_id=? AND owner_user_id=? AND client_id=?").bind(input.requestId,p.ownerUserId,p.clientId.toLowerCase()).first<Row>();
  if(!row)return invalid("forge_action_not_found");
  const t=now();
  if(row.status==="queued"&&row.expires_at_ms<=t){
    await env.DB.prepare("UPDATE product_forge_action_requests SET status='expired',finished_at_ms=?,error_code='action_expired' WHERE request_id=? AND status='queued'").bind(t,input.requestId).run();
  }else if(row.status==="leased"&&row.lease_expires_at_ms!=null&&row.lease_expires_at_ms<=t){
    if(row.expires_at_ms<=t)await env.DB.prepare("UPDATE product_forge_action_requests SET status='expired',finished_at_ms=?,error_code='action_expired' WHERE request_id=? AND status='leased'").bind(t,input.requestId).run();
    else await env.DB.prepare("UPDATE product_forge_action_requests SET status='queued',attempt_id=NULL,lease_id=NULL,agent_instance_id=NULL,boot_id=NULL,lease_expires_at_ms=NULL WHERE request_id=? AND status='leased'").bind(input.requestId).run();
  }else if(row.status==="running"&&row.lease_expires_at_ms!=null&&row.lease_expires_at_ms<=t){
    await env.DB.prepare("UPDATE product_forge_action_requests SET status='failed',finished_at_ms=?,error_code='execution_outcome_unconfirmed' WHERE request_id=? AND status='running'").bind(t,input.requestId).run();
  }
  const latest=await env.DB.prepare("SELECT * FROM product_forge_action_requests WHERE request_id=?").bind(input.requestId).first<Row>();
  return latest?receipt(latest):invalid("forge_action_not_found");
}
