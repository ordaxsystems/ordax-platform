import {readBoundedJsonObject} from "./request_json.ts";
import {isCanonicalUuid} from "./product_remote_grant_contract.ts";
import {
  authenticateProductMcpClientRequest,authenticateProductRequest,
  type ProductAuthEnv,type VerifiedProductMcpClient,
} from "./product_auth.ts";
import {verifiedMcpRetryDigest} from "./mcp_http.ts";
import {type ProductPostgresEnv} from "./product_postgres_store.ts";
import {
  registerForgeInstance,updateForgePresence,resolveForgeMcpInstance,
  listForgeMcpInstances,selectForgeMcpInstance,pruneForgeMcpInstances,
  enqueueForgeAction,claimForgeAction,startForgeAction,renewForgeAction,
  reportForgeAction,getForgeAction,type ForgeInstanceResolution,type ForgeActionReceipt,
} from "./forge_mcp_store.ts";
import {
  createForgeSupabaseRpcClient,forgeSupabaseRpcConfigured,type ForgeSupabaseRpcEnv,
} from "./forge_supabase_rpc.ts";

type Env=ProductAuthEnv&ProductPostgresEnv&ForgeSupabaseRpcEnv;
type Json=Record<string,unknown>;
type ForgeTool=Readonly<{
  name:string;description:string;inputSchema:Json;
  annotations?:Readonly<Record<string,unknown>>;
}>;

export const ORDAX_MCP_HOSTNAME="mcp.ordax.com.br";
export const FORGE_INSTANCE_REGISTER_PATH="/v1/forge/instance/register";
export const FORGE_INSTANCE_PRESENCE_PATH="/v1/forge/instance/presence";
export const FORGE_INSTANCE_CLAIM_PATH="/v1/forge/instance/claim";
export const FORGE_INSTANCE_START_PATH="/v1/forge/instance/start";
export const FORGE_INSTANCE_RENEW_PATH="/v1/forge/instance/renew";
export const FORGE_INSTANCE_REPORT_PATH="/v1/forge/instance/report";
const FORGE_RESOURCE_METADATA_PATH="/.well-known/oauth-protected-resource";
const MAX_BODY=512*1024;
const MAX_RESULT=384*1024;
const ACTION_TTL_MS=2*60*1000;
// The native Forge posts presence every 30 s. After two missed heartbeats
// plus network jitter, the stored SQL "online" bit is not live proof.
const INSTANCE_PRESENCE_TTL_MS=75_000;
const INSTANCE_CLOCK_SKEW_MS=15_000;
const DEFAULT_WAIT_MS=8000;
// F1/V1 (Forge unico): short polling steps so a request that arrives while
// the Host or the caller is waiting is seen in <=2s (claim) / <=0.8s (status)
// instead of up to 10s/2s. Authority is unchanged: every step is a fresh
// SQL-backed claim/read; nothing is cached.
const WAIT_POLL_BASE_MS=100;
const EMPTY_CLAIM_DELAYS_MS=[250,500,1000,2000] as const;
const TERMINAL=new Set(["succeeded","failed","cancelled","expired"]);
const TOOL_NAME=/^forge_[a-z0-9_]{2,112}$/;
const HEX64=/^[0-9a-f]{64}$/;
// Shared with the Forge product (FORGE_REMOTE_MCP_MAX_TOOLS in
// forge-remote-gateway-client.mjs): the remote catalog budget rose from 64
// to 96 when host_health and work_watch joined the Owner catalog (MCP P0),
// and 96 to 128 when the loopback catalog hit exactly 96 (PRs #108/#109
// add 4 more operations). Both sides must move together, or the gateway
// rejects the published catalog.
export const FORGE_REMOTE_CATALOG_MAX_TOOLS=128;

const CONNECTION_TOOL:ForgeTool=Object.freeze({
  name:"forge_connection_status",
  description:"Inspect the persistent binding between this OAuth client and the user's Forge instance. This does not create a project, run work or grant filesystem authority.",
  inputSchema:{type:"object",properties:{},required:[],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
});
const ACTION_STATUS_TOOL:ForgeTool=Object.freeze({
  name:"forge_action_status",
  description:"Read the status/result of an existing Forge App action request_id without re-enqueuing the operation.",
  inputSchema:{type:"object",properties:{request_id:{type:"string",format:"uuid"}},required:["request_id"],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
});
// Client-selected routing never silently follows another local Forge
// instance. Listing is read-only; a switch needs an explicit CAS target.
const INSTANCES_TOOL:ForgeTool=Object.freeze({
  name:"forge_instances_list",
  description:"List Forge instances registered to this authenticated account and which one this authenticated client is bound to. Does not switch, execute work, or grant access.",
  inputSchema:{type:"object",properties:{},required:[],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
});
const SELECT_INSTANCE_TOOL:ForgeTool=Object.freeze({
  name:"forge_instance_select",
  description:"Explicitly bind only this authenticated client to one owned, online Forge instance. Supply instance_id from forge_instances_list and expected_instance_id from the current binding (omit expected_instance_id only if unbound). Fails closed on races, active requests or other accounts; does not transfer tasks or grants.",
  inputSchema:{type:"object",properties:{
    instance_id:{type:"string",format:"uuid"},
    expected_instance_id:{type:"string",format:"uuid"},
  },required:["instance_id"],additionalProperties:false},
  annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false},
});
// Stable introspection/dispatch contract for OAuth clients whose MCP tool
// discovery is cached before an edition goes online. No second execution path:
// dispatch resolves and validates the exact live App-owned tool below.
const PRUNE_INSTANCES_TOOL:ForgeTool=Object.freeze({
  name:"forge_instances_prune",
  description:"Remove stale Forge instances registered to this authenticated account. Prune one instance by instance_id, or every instance last seen longer than older_than_seconds ago. Never removes the bound instance, a live instance, or one with pending actions for this client; removal is a soft revoke and pruned instances disappear from forge_instances_list. Only the authenticated account's own instances are ever pruned.",
  inputSchema:{type:"object",properties:{
    instance_id:{type:"string",format:"uuid"},
    older_than_seconds:{type:"integer",minimum:3600,maximum:31536000},
  },required:[],additionalProperties:false},
  annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:false},
});

const CATALOG_TOOL:ForgeTool=Object.freeze({
  name:"forge_catalog_tools",
  description:"List the canonical tools and input schemas currently published by the selected online Forge App. No task is created and no permissions are granted. Use forge_tool_dispatch for an operation that the client has not loaded as a direct tool.",
  inputSchema:{type:"object",properties:{},required:[],additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
});
const DISPATCH_TOOL:ForgeTool=Object.freeze({
  name:"forge_tool_dispatch",
  description:"Execute exactly one Forge App-owned operation from forge_catalog_tools, with its original arguments. The same OAuth, live instance, Git/Task grants and command ledger apply. Writes additionally require a verified session retry marker; this gateway cannot invent one.",
  inputSchema:{type:"object",properties:{
    tool_name:{type:"string",pattern:"^forge_[a-z0-9_]{2,112}$"},
    arguments:{type:"object"},
  },required:["tool_name","arguments"],additionalProperties:false},
  annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false},
});
const META_NAMES=new Set([CONNECTION_TOOL.name,ACTION_STATUS_TOOL.name,
  INSTANCES_TOOL.name,SELECT_INSTANCE_TOOL.name,PRUNE_INSTANCES_TOOL.name,CATALOG_TOOL.name,DISPATCH_TOOL.name]);

function json(body:unknown,status=200,headers:Record<string,string>={}):Response{
  return Response.json(body,{status,headers:{
    "cache-control":"no-store","x-content-type-options":"nosniff",...headers,
  }});
}
function rpcResult(id:unknown,result:unknown):Response{
  return json({jsonrpc:"2.0",id,result});
}
function rpcError(id:unknown,code:number,message:string,status=200):Response{
  return json({jsonrpc:"2.0",id,error:{code,message}},status);
}
function toolResult(value:unknown,isError=false):Json{
  return {
    ...(isError?{isError:true}:{}),
    content:[{type:"text",text:JSON.stringify(value)}],
    structuredContent:value,
  };
}
function isRecord(value:unknown):value is Json{
  return value!==null&&typeof value==="object"&&!Array.isArray(value);
}
function exactKeys(value:Json,keys:readonly string[]):boolean{
  const actual=Object.keys(value).sort();
  return actual.length===keys.length&&actual.every((key,i)=>key===([...keys].sort())[i]);
}
function boundedString(value:unknown,min:number,max:number):value is string{
  return typeof value==="string"&&value.length>=min&&value.length<=max
    &&!/[\x00\x7f]/u.test(value);
}
function validCatalogTool(value:unknown):value is ForgeTool{
  if(!isRecord(value)||!TOOL_NAME.test(String(value.name??""))
    ||!boundedString(value.description,1,4000)||!isRecord(value.inputSchema))return false;
  const schema=value.inputSchema;
  if(schema.type!=="object"||!isRecord(schema.properties)
    ||!Array.isArray(schema.required)
    ||schema.required.some(x=>typeof x!=="string")
    ||schema.additionalProperties!==false)return false;
  if(value.annotations!==undefined&&!isRecord(value.annotations))return false;
  return true;
}
export function validForgeCatalog(value:unknown):value is ForgeTool[]{
  if(!Array.isArray(value)||value.length<1||value.length>FORGE_REMOTE_CATALOG_MAX_TOOLS)return false;
  const names=new Set<string>();
  for(const tool of value){
    if(!validCatalogTool(tool)||names.has(tool.name)||META_NAMES.has(tool.name))return false;
    names.add(tool.name);
  }
  return !names.has("forge_work_send")&&!names.has("forge_forjador_send");
}
function canonical(value:unknown):unknown{
  if(Array.isArray(value))return value.map(canonical);
  if(isRecord(value)){
    const out:Json={};
    for(const key of Object.keys(value).sort())out[key]=canonical(value[key]);
    return out;
  }
  return value;
}
async function sha256(value:unknown):Promise<string>{
  const bytes=new TextEncoder().encode(JSON.stringify(canonical(value)));
  const digest=await crypto.subtle.digest("SHA-256",bytes);
  return Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,"0")).join("");
}
async function validatedCatalog(catalog:unknown,digest:unknown):Promise<ForgeTool[]|null>{
  if(!validForgeCatalog(catalog)||typeof digest!=="string"||!HEX64.test(digest))return null;
  return await sha256(catalog)===digest?catalog:null;
}
function authChallenge():string{
  return `Bearer resource_metadata="https://${ORDAX_MCP_HOSTNAME}${FORGE_RESOURCE_METADATA_PATH}"`;
}
function nativeOwner(identity:Awaited<ReturnType<typeof authenticateProductRequest>>):
  {ok:true;ownerUserId:string}|{ok:false;error:string;status:number}{
  if(!identity.ok)return identity;
  if(identity.role!=="authenticated"||!isCanonicalUuid(identity.subjectId))
    return {ok:false,error:"forge_native_identity_invalid",status:403};
  // Native routes require an OAuth session. The exact Forge desktop client is
  // authorized by PostgreSQL, which is the single SSOT for this boundary.
  if(identity.clientId===null||!isCanonicalUuid(identity.clientId))
    return {ok:false,error:"forge_native_oauth_client_required",status:403};
  return {ok:true,ownerUserId:identity.subjectId};
}
function instancePresenceFresh(resolution:ForgeInstanceResolution,nowMs:number):boolean{
  if(resolution.ok!==true||resolution.online!==true||
     typeof resolution.last_seen_at!=="string")return false;
  const observedAt=Date.parse(resolution.last_seen_at);
  if(!Number.isFinite(observedAt)||!Number.isFinite(nowMs))return false;
  const age=nowMs-observedAt;
  return age>=-INSTANCE_CLOCK_SKEW_MS&&age<=INSTANCE_PRESENCE_TTL_MS;
}
function toolFromCatalog(resolution:ForgeInstanceResolution,name:string):ForgeTool|null{
  if(!resolution.ok||!validForgeCatalog(resolution.catalog))return null;
  return resolution.catalog.find(tool=>tool.name===name)??null;
}
function accessMode(tool:ForgeTool):"read"|"write"{
  return tool.annotations?.readOnlyHint===true?"read":"write";
}
function shallowSchemaAllows(schema:Json,value:unknown):boolean{
  if(!isRecord(value)||schema.type!=="object"||!isRecord(schema.properties))return false;
  const props=schema.properties;
  const required=Array.isArray(schema.required)?schema.required:[];
  if(required.some(k=>typeof k!=="string"||!Object.hasOwn(value,k)))return false;
  if(schema.additionalProperties===false&&Object.keys(value).some(k=>!Object.hasOwn(props,k)))return false;
  for(const [key,raw] of Object.entries(value)){
    const rule=props[key];
    if(!isRecord(rule))continue;
    if(rule.type==="string"){
      if(typeof raw!=="string")return false;
      if(typeof rule.minLength==="number"&&raw.length<rule.minLength)return false;
      if(typeof rule.maxLength==="number"&&raw.length>rule.maxLength)return false;
      if(typeof rule.pattern==="string"){
        try{if(!new RegExp(rule.pattern).test(raw))return false;}catch{return false;}
      }
      if(Array.isArray(rule.enum)&&!rule.enum.includes(raw))return false;
    }else if(rule.type==="integer"){
      if(!Number.isSafeInteger(raw))return false;
      if(typeof rule.minimum==="number"&&Number(raw)<rule.minimum)return false;
      if(typeof rule.maximum==="number"&&Number(raw)>rule.maximum)return false;
    }else if(rule.type==="boolean"){
      if(typeof raw!=="boolean")return false;
    }else if(rule.type==="array"){
      if(!Array.isArray(raw))return false;
      if(typeof rule.minItems==="number"&&raw.length<rule.minItems)return false;
      if(typeof rule.maxItems==="number"&&raw.length>rule.maxItems)return false;
    }else if(rule.type==="object"){
      if(!isRecord(raw))return false;
    }
  }
  return true;
}
function terminalStatus(receipt:ForgeActionReceipt):boolean{
  return receipt.ok===true&&typeof receipt.status==="string"&&TERMINAL.has(receipt.status);
}
function completedToolResult(receipt:ForgeActionReceipt):Json{
  if(receipt.status==="succeeded"){
    // The terminal receipt is the only place the gateway request_id lives.
    // A fast Forge read (e.g. forge_work_plan) completes inside the wait
    // window, so the caller never sees the pending envelope that carries
    // request_id — and forge_action_status then answers
    // forge_action_not_found for every id the caller can guess, even though
    // the receipt row exists. Surface the receipt ids on the success result
    // (inside structuredContent, the same place the pending path puts them)
    // so any completed Forge call can be reconciled with
    // forge_action_status. The Host payload itself is untouched:
    // content[0].text keeps the Host's exact bytes.
    const receiptIds=receipt.request_id?{request_id:receipt.request_id,
      ...(receipt.effect_id?{effect_id:receipt.effect_id}:{})}:{};
    if(isRecord(receipt.result)&&Array.isArray(receipt.result.content)){
      const structured=isRecord(receipt.result.structuredContent)
        ?{...receipt.result.structuredContent,...receiptIds}
        :{...receiptIds};
      return {...receipt.result,...receiptIds,structuredContent:structured};
    }
    if(isRecord(receipt.result))
      return toolResult({...receipt.result,...receiptIds});
    return toolResult(receipt.result??{ok:true,...receiptIds});
  }
  return toolResult({
    ok:false,request_id:receipt.request_id,status:receipt.status,
    error:receipt.error_code??"forge_action_failed",
  },true);
}

// F1/R1: where each second of a gateway call went. Correlation only; it is
// placed in the MCP result _meta and never alters the Host payload.
function withGatewayTiming(result:Json,timing:Json):Json{
  const meta=isRecord(result._meta)?result._meta:{};
  return {...result,_meta:{...meta,"ordax/gateway_timing":timing}};
}

type Dependencies=Readonly<{
  authenticateMcp?:typeof authenticateProductMcpClientRequest;
  authenticateOwner?:typeof authenticateProductRequest;
  register?:typeof registerForgeInstance;
  presence?:typeof updateForgePresence;
  resolve?:typeof resolveForgeMcpInstance;
  listInstances?:typeof listForgeMcpInstances;
  selectInstance?:typeof selectForgeMcpInstance;
  pruneInstances?:typeof pruneForgeMcpInstances;
  enqueue?:typeof enqueueForgeAction;
  claim?:typeof claimForgeAction;
  start?:typeof startForgeAction;
  renew?:typeof renewForgeAction;
  report?:typeof reportForgeAction;
  getAction?:typeof getForgeAction;
  fetchImpl?:typeof fetch;
  now?:()=>number;
  randomUUID?:()=>string;
  sleep?:(ms:number)=>Promise<void>;
}>;

export function createForgeAppAdapter(env:Env,deps:Dependencies={}){
  const authenticateMcp=deps.authenticateMcp??authenticateProductMcpClientRequest;
  const authenticateOwner=deps.authenticateOwner??authenticateProductRequest;
  const register=deps.register??registerForgeInstance;
  const presence=deps.presence??updateForgePresence;
  const resolve=deps.resolve??resolveForgeMcpInstance;
  const listInstances=deps.listInstances??listForgeMcpInstances;
  const selectInstance=deps.selectInstance??selectForgeMcpInstance;
  const pruneInstances=deps.pruneInstances??pruneForgeMcpInstances;
  const enqueue=deps.enqueue??enqueueForgeAction;
  const claim=deps.claim??claimForgeAction;
  const start=deps.start??startForgeAction;
  const renew=deps.renew??renewForgeAction;
  const report=deps.report??reportForgeAction;
  const getAction=deps.getAction??getForgeAction;
  const fetchImpl=deps.fetchImpl??fetch;
  const now=deps.now??Date.now;
  const randomUUID=deps.randomUUID??(()=>crypto.randomUUID());
  const sleep=deps.sleep??(ms=>new Promise(r=>setTimeout(r,ms)));

  async function owner(request:Request){
    return nativeOwner(await authenticateOwner(request,env));
  }
  function storeFor(request:Request){
    if(forgeSupabaseRpcConfigured(env))
      return createForgeSupabaseRpcClient(
        env,request.headers.get("authorization")??"",fetchImpl,
      );
    return {
      register:(input:Parameters<typeof register>[1])=>register(env,input),
      presence:(input:Parameters<typeof presence>[1])=>presence(env,input),
      resolve:(input:Parameters<typeof resolve>[1])=>resolve(env,input),
      listInstances:(input:Parameters<typeof listInstances>[1])=>listInstances(env,input),
      selectInstance:(input:Parameters<typeof selectInstance>[1])=>selectInstance(env,input),
      pruneInstances:(input:Parameters<typeof pruneInstances>[1])=>pruneInstances(env,input),
      enqueue:(input:Parameters<typeof enqueue>[1])=>enqueue(env,input),
      claim:(input:Parameters<typeof claim>[1])=>claim(env,input),
      start:(input:Parameters<typeof start>[1])=>start(env,input),
      renew:(input:Parameters<typeof renew>[1])=>renew(env,input),
      report:(input:Parameters<typeof report>[1])=>report(env,input),
      getAction:(input:Parameters<typeof getAction>[1])=>getAction(env,input),
    };
  }
  async function resolveFor(identity:VerifiedProductMcpClient,store:ReturnType<typeof storeFor>){
    return store.resolve({ownerUserId:identity.ownerUserId,clientId:identity.clientId});
  }
  async function waitFor(
    identity:VerifiedProductMcpClient,requestId:string,store:ReturnType<typeof storeFor>,
    waitMs=DEFAULT_WAIT_MS,stats:{reads:number}={reads:0},
  ){
    stats.reads++;
    let receipt=await store.getAction({ownerUserId:identity.ownerUserId,
      clientId:identity.clientId,requestId});
    const deadline=now()+waitMs;
    let emptyChecks=0;
    // Action status is persisted under request_id, so no rapid DB polling is
    // needed while waiting for the native executor. Preserve the initial
    // immediate lookup and always make a final read at the deadline.
    // 100/200/400/800ms steps: an 8s pending wait uses <=14 Supabase RPCs.
    while(receipt.ok&&!terminalStatus(receipt)&&now()<deadline){
      const remaining=deadline-now();
      const delay=Math.min(remaining,WAIT_POLL_BASE_MS*2**Math.min(emptyChecks,3));
      await sleep(Math.max(1,delay));
      stats.reads++;
      receipt=await store.getAction({ownerUserId:identity.ownerUserId,
        clientId:identity.clientId,requestId});
      emptyChecks++;
    }
    return receipt;
  }

  return async function handleForgeApp(request:Request):Promise<Response>{
    const url=new URL(request.url);
    const nativePaths=new Set([
      FORGE_INSTANCE_REGISTER_PATH,FORGE_INSTANCE_PRESENCE_PATH,FORGE_INSTANCE_CLAIM_PATH,
      FORGE_INSTANCE_START_PATH,FORGE_INSTANCE_RENEW_PATH,FORGE_INSTANCE_REPORT_PATH,
    ]);
    if(nativePaths.has(url.pathname)){
      if(request.method!=="POST")return json({ok:false,error:"method_not_allowed"},405,{allow:"POST"});
      const identity=await owner(request.clone());
      if(!identity.ok)return json({ok:false,error:identity.error},identity.status);
      const store=storeFor(request);
      const body=await readBoundedJsonObject(request,MAX_BODY);
      if(!body)return json({ok:false,error:"forge_instance_request_invalid"},400);

      if(url.pathname===FORGE_INSTANCE_REGISTER_PATH){
        if(!exactKeys(body,["instance_id","display_name","app_version","catalog","catalog_digest"])
          ||!isCanonicalUuid(body.instance_id)||!boundedString(body.display_name,1,160)
          ||!boundedString(body.app_version,1,80)){
          return json({ok:false,error:"forge_instance_registration_invalid"},400);
        }
        const catalog=await validatedCatalog(body.catalog,body.catalog_digest);
        if(!catalog)return json({ok:false,error:"forge_catalog_invalid"},400);
        const result=await store.register({ownerUserId:identity.ownerUserId,
          instanceId:String(body.instance_id).toLowerCase(),displayName:body.display_name,
          appVersion:body.app_version,catalog,catalogDigest:String(body.catalog_digest)});
        return json(result,result.ok===true?200:400);
      }

      if(url.pathname===FORGE_INSTANCE_PRESENCE_PATH){
        if(!exactKeys(body,["instance_id","online","app_version","catalog","catalog_digest"])
          ||!isCanonicalUuid(body.instance_id)||typeof body.online!=="boolean"
          ||!boundedString(body.app_version,1,80)){
          return json({ok:false,error:"forge_presence_invalid"},400);
        }
        const catalog=await validatedCatalog(body.catalog,body.catalog_digest);
        if(!catalog)return json({ok:false,error:"forge_catalog_invalid"},400);
        const result=await store.presence({ownerUserId:identity.ownerUserId,
          instanceId:String(body.instance_id).toLowerCase(),online:body.online,
          appVersion:body.app_version,catalog,catalogDigest:String(body.catalog_digest)});
        return json(result,result.ok===true?200:404);
      }

      if(url.pathname===FORGE_INSTANCE_CLAIM_PATH){
        if(!exactKeys(body,["instance_id","agent_instance_id","boot_id","wait_ms"])
          ||!isCanonicalUuid(body.instance_id)||!isCanonicalUuid(body.agent_instance_id)
          ||!boundedString(body.boot_id,1,160)
          ||!Number.isInteger(body.wait_ms)||Number(body.wait_ms)<0||Number(body.wait_ms)>20000){
          return json({ok:false,error:"forge_claim_invalid"},400);
        }
        const deadline=now()+Number(body.wait_ms);
        const claimInput={ownerUserId:identity.ownerUserId,
          instanceId:String(body.instance_id).toLowerCase(),
          agentInstanceId:String(body.agent_instance_id).toLowerCase(),bootId:body.boot_id};
        // Keep the initial claim immediate. After an empty result, bounded
        // 250ms/500ms/1s/2s waits (F1/V1) stop a request that arrives
        // mid-wait from idling up to 10s; the 2s cap bounds an idle 20s wait
        // to 13 claims (~0.65/s per Host). The next request claims immediately.
        // No claim, OAuth, grant, lease or queue authority is cached.
        const emptyClaimDelaysMs=EMPTY_CLAIM_DELAYS_MS;
        let result=await store.claim(claimInput);
        let emptyRetries=0;
        while(result.ok===true&&result.job===null&&now()<deadline){
          const remainingMs=deadline-now();
          const delayMs=Math.min(remainingMs,
            emptyClaimDelaysMs[Math.min(emptyRetries,emptyClaimDelaysMs.length-1)]);
          await sleep(Math.max(1,delayMs));
          // Never issue a redundant claim at the request deadline. The next
          // native claim remains immediate, so no work is lost.
          if(now()>=deadline)break;
          result=await store.claim(claimInput);
          emptyRetries++;
        }
        return json(result,result.ok===true?200:403);
      }

      const common=["instance_id","request_id","attempt_id","lease_id","agent_instance_id","boot_id"];
      if(url.pathname===FORGE_INSTANCE_START_PATH||url.pathname===FORGE_INSTANCE_RENEW_PATH){
        if(!exactKeys(body,common)
          ||common.slice(0,5).some(key=>!isCanonicalUuid(body[key]))
          ||!boundedString(body.boot_id,1,160)){
          return json({ok:false,error:"forge_action_receipt_invalid"},400);
        }
        const input={ownerUserId:identity.ownerUserId,
          instanceId:String(body.instance_id).toLowerCase(),requestId:String(body.request_id).toLowerCase(),
          attemptId:String(body.attempt_id).toLowerCase(),leaseId:String(body.lease_id).toLowerCase(),
          agentInstanceId:String(body.agent_instance_id).toLowerCase(),bootId:body.boot_id};
        if(url.pathname===FORGE_INSTANCE_START_PATH){
          const started=await store.start(input);
          return json({ok:started},started?200:409);
        }
        const leaseExpiresAt=await store.renew(input);
        return json({ok:leaseExpiresAt!==null,lease_expires_at:leaseExpiresAt},leaseExpiresAt?200:409);
      }

      if(url.pathname===FORGE_INSTANCE_REPORT_PATH){
        const keys=[...common,"succeeded","result","error_code"];
        if(!exactKeys(body,keys)||common.slice(0,5).some(key=>!isCanonicalUuid(body[key]))
          ||!boundedString(body.boot_id,1,160)||typeof body.succeeded!=="boolean"
          ||!(body.error_code===null||boundedString(body.error_code,1,120))){
          return json({ok:false,error:"forge_action_receipt_invalid"},400);
        }
        if(Buffer.byteLength(JSON.stringify(body.result??null))>MAX_RESULT)
          return json({ok:false,error:"forge_action_result_too_large"},413);
        const result=await store.report({ownerUserId:identity.ownerUserId,
          instanceId:String(body.instance_id).toLowerCase(),requestId:String(body.request_id).toLowerCase(),
          attemptId:String(body.attempt_id).toLowerCase(),leaseId:String(body.lease_id).toLowerCase(),
          agentInstanceId:String(body.agent_instance_id).toLowerCase(),bootId:body.boot_id,
          succeeded:body.succeeded,result:body.result,errorCode:body.error_code as string|null});
        return json(result,result.ok===true?200:409);
      }
    }

    if(url.pathname!=="/mcp")return json({ok:false,error:"not_found"},404);

    const identity=await authenticateMcp(request.clone(),env);
    if(!identity.ok){
      return json({ok:false,error:identity.error},identity.status,{
        "WWW-Authenticate":authChallenge(),
      });
    }
    const store=storeFor(request);
    if(request.method==="GET")return json({ok:false,error:"method_not_allowed"},405,{allow:"POST"});
    if(request.method!=="POST")return json({ok:false,error:"method_not_allowed"},405,{allow:"POST"});

    const message=await readBoundedJsonObject(request,MAX_BODY);
    if(!message||message.jsonrpc!=="2.0"||typeof message.method!=="string")
      return rpcError(null,-32600,"Invalid request",400);
    const id=Object.hasOwn(message,"id")?message.id:null;
    if(message.method==="notifications/initialized")
      return new Response(null,{status:202,headers:{"cache-control":"no-store"}});
    if(message.method==="ping")return rpcResult(id,{});
    if(message.method==="initialize"){
      return rpcResult(id,{
        protocolVersion:"2025-06-18",
        capabilities:{tools:{listChanged:false}},
        serverInfo:{name:"ordax-forge-app-tools",title:"OrdaX Forge App tools",version:"1"},
        instructions:"These Forge App tools are routed internally by Forge MCP. OrdaX action receipts are authoritative for transport; Forge App Core owns project, Task, Git grants and evidence. When the client has cached only static tools, call forge_catalog_tools to inspect live App-owned input schemas, then forge_tool_dispatch with the exact tool_name and arguments. Writes still need authentic session retry metadata and a valid Task claim.",
      });
    }

    if(message.method==="tools/list"){
      const resolution=await resolveFor(identity,store);
      const tools=[CONNECTION_TOOL,ACTION_STATUS_TOOL,INSTANCES_TOOL,SELECT_INSTANCE_TOOL,
        PRUNE_INSTANCES_TOOL,CATALOG_TOOL,DISPATCH_TOOL,
        ...(resolution.ok&&instancePresenceFresh(resolution,now())&&
           validForgeCatalog(resolution.catalog)?resolution.catalog:[])];
      return rpcResult(id,{tools});
    }
    if(message.method!=="tools/call")return rpcError(id,-32601,"Method not found");
    if(!isRecord(message.params)||typeof message.params.name!=="string")
      return rpcError(id,-32602,"Invalid tool call");
    const name=message.params.name;
    const args=message.params.arguments??{};
    if(!isRecord(args))return rpcError(id,-32602,"Invalid tool arguments");

    if(name===ACTION_STATUS_TOOL.name){
      if(Object.keys(args).length!==1||!isCanonicalUuid(args.request_id))
        return rpcError(id,-32602,"Invalid request_id");
      const receipt=await store.getAction({ownerUserId:identity.ownerUserId,
        clientId:identity.clientId,requestId:String(args.request_id).toLowerCase()});
      return rpcResult(id,toolResult(receipt,receipt.ok!==true));
    }

    if(name===INSTANCES_TOOL.name){
      if(Object.keys(args).length!==0)return rpcError(id,-32602,"Invalid Forge instance list arguments");
      const candidates=await store.listInstances({
        ownerUserId:identity.ownerUserId,clientId:identity.clientId,
      });
      return rpcResult(id,toolResult(candidates,candidates.ok!==true));
    }
    if(name===SELECT_INSTANCE_TOOL.name){
      const keys=Object.keys(args).sort();
      if(!isCanonicalUuid(args.instance_id)||
         (keys.join("|")!=="instance_id"&&
          keys.join("|")!=="expected_instance_id|instance_id")||
         (Object.hasOwn(args,"expected_instance_id")&&
          !isCanonicalUuid(args.expected_instance_id)))
        return rpcError(id,-32602,"Invalid Forge instance selection arguments");
      const selected=await store.selectInstance({
        ownerUserId:identity.ownerUserId,clientId:identity.clientId,
        targetInstanceId:String(args.instance_id).toLowerCase(),
        expectedInstanceId:Object.hasOwn(args,"expected_instance_id")
          ?String(args.expected_instance_id).toLowerCase():null,
      });
      return rpcResult(id,toolResult(selected,selected.ok!==true));
    }
    if(name===PRUNE_INSTANCES_TOOL.name){
      const keys=Object.keys(args).sort();
      const hasInstance=Object.hasOwn(args,"instance_id");
      const hasOlder=Object.hasOwn(args,"older_than_seconds");
      if((keys.join("|")!=="instance_id"&&keys.join("|")!=="older_than_seconds")
         ||(hasInstance&&!isCanonicalUuid(args.instance_id))
         ||(hasOlder&&(!Number.isInteger(args.older_than_seconds)
            ||Number(args.older_than_seconds)<3600||Number(args.older_than_seconds)>31536000)))
        return rpcError(id,-32602,"Invalid Forge instance prune arguments");
      const pruned=await store.pruneInstances({
        ownerUserId:identity.ownerUserId,clientId:identity.clientId,
        instanceId:hasInstance?String(args.instance_id).toLowerCase():null,
        olderThanSeconds:hasOlder?Number(args.older_than_seconds):null,
      });
      return rpcResult(id,toolResult(pruned,pruned.ok!==true));
    }
    // Status lookup is independently OAuth/grant scoped by the SQL authority.
    // Only catalog, connection, and tool dispatch need instance resolution.
    const resolution=await resolveFor(identity,store);
    if(name===CONNECTION_TOOL.name){
      return rpcResult(id,toolResult({
        ok:resolution.ok,
        ...(resolution.ok?{
          instance_id:resolution.instance_id,display_name:resolution.display_name,
          app_version:resolution.app_version,
          online:instancePresenceFresh(resolution,now()),
          presence_status:resolution.online!==true?"offline":
            instancePresenceFresh(resolution,now())?"live":"heartbeat_stale",
          last_seen_at:resolution.last_seen_at,catalog_digest:resolution.catalog_digest,
        }:{error:resolution.error,candidate_count:resolution.candidate_count??0}),
      },!resolution.ok));
    }
    if(!resolution.ok||!isCanonicalUuid(resolution.instance_id)){
      return rpcResult(id,toolResult({ok:false,error:resolution.error??"forge_instance_unavailable"},true));
    }
    // A stale persisted online bit must not queue actions for an absent
    // executor. Existing request receipts remain readable by request_id.
    if(!instancePresenceFresh(resolution,now()))
      return rpcResult(id,toolResult({ok:false,error:"forge_instance_offline"},true));
    if(name===CATALOG_TOOL.name){
      if(Object.keys(args).length!==0)return rpcError(id,-32602,"Invalid Forge catalog arguments");
      if(!validForgeCatalog(resolution.catalog))
        return rpcResult(id,toolResult({ok:false,error:"forge_catalog_unavailable"},true));
      return rpcResult(id,toolResult({ok:true,instance_id:resolution.instance_id,
        catalog_digest:resolution.catalog_digest,tools:resolution.catalog}));
    }
    // Keep the original envelope for verifiedMcpRetryDigest. It hashes the
    // authenticated session marker + original tool name and exact arguments,
    // including dispatch parameters, for collision-safe retry reconciliation.
    const dispatched=name===DISPATCH_TOOL.name;
    if(dispatched&&(!exactKeys(args,["tool_name","arguments"])||
      typeof args.tool_name!=="string"||!TOOL_NAME.test(args.tool_name)||
      META_NAMES.has(args.tool_name)||!isRecord(args.arguments)))
      return rpcError(id,-32602,"Invalid Forge dispatch arguments");
    const resolvedName=dispatched?String(args.tool_name):name;
    const resolvedArgs=dispatched?args.arguments:args;
    const tool=toolFromCatalog(resolution,resolvedName);
    if(!tool)return rpcError(id,-32602,"Unknown Forge tool");
    if(!shallowSchemaAllows(tool.inputSchema,resolvedArgs))
      return rpcError(id,-32602,"Invalid Forge tool arguments");

    const mode=accessMode(tool);
    // Standard MCP session id from the request header is the retry
    // correlation for every non-ChatGPT client (Muse, Forge Native, ...).
    // It is correlation only: OAuth + grants remain the authorization
    // source. The legacy openai/session marker in _meta is still accepted
    // by verifiedMcpRetryDigest until its 2027-03-31 cut date.
    const digest=await verifiedMcpRetryDigest(
      {session:{client_id:identity.clientId}},id as string|number,message.params,
      request.headers.get("Mcp-Session-Id"),
    );
    if(mode==="write"&&digest===null)
      return rpcResult(id,toolResult({ok:false,error:"forge_app_retry_correlation_required"},true));
    const opId=mode==="write"?digest!:randomUUID().toLowerCase();
    if(mode==="read"&&!isCanonicalUuid(opId))
      return rpcResult(id,toolResult({ok:false,error:"forge_app_action_unavailable"},true));

    const queued=await store.enqueue({
      ownerUserId:identity.ownerUserId,clientId:identity.clientId,
      instanceId:resolution.instance_id.toLowerCase(),toolName:resolvedName,accessMode:mode,
      arguments:resolvedArgs,idempotencyKey:`forge:${mode}:${opId}`,
      expiresAt:new Date(now()+ACTION_TTL_MS).toISOString(),
    });
    if(!queued.ok||!isCanonicalUuid(queued.request_id))
      return rpcResult(id,toolResult({ok:false,error:queued.error??"forge_action_unavailable"},true));

    const waitStartedAt=now();
    const waitStats={reads:0};
    const receipt=await waitFor(identity,queued.request_id,store,DEFAULT_WAIT_MS,waitStats);
    const timing={wait_ms:Math.max(0,now()-waitStartedAt),status_reads:waitStats.reads};
    // The action was enqueued and the receipt row exists: a transient
    // status-read failure must not hide the request_id the caller needs to
    // reconcile with forge_action_status. Direct calls and dispatches share
    // this path, so the queued ids survive on the error in both cases.
    if(!receipt.ok)return rpcResult(id,toolResult({
      ok:false,error:receipt.error??"forge_action_unavailable",
      request_id:queued.request_id,
      ...(queued.effect_id?{effect_id:queued.effect_id}:{}),
    },true));
    if(terminalStatus(receipt))
      return rpcResult(id,withGatewayTiming(completedToolResult(receipt),timing));
    return rpcResult(id,withGatewayTiming(toolResult({
      ok:true,pending:true,request_id:queued.request_id,effect_id:queued.effect_id,
      status:receipt.status??queued.status??"queued",
      message:"Forge accepted the action. Use forge_action_status with this request_id; do not resubmit an uncertain write.",
    }),timing));
  };
}
