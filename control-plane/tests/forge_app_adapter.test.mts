import assert from "node:assert/strict";
import test from "node:test";
import {createHash} from "node:crypto";
import {
  createForgeAppAdapter,ORDAX_MCP_HOSTNAME,FORGE_INSTANCE_REGISTER_PATH,
  FORGE_INSTANCE_CLAIM_PATH,FORGE_INSTANCE_REPORT_PATH,validForgeCatalog,
  FORGE_REMOTE_CATALOG_MAX_TOOLS,
} from "../cloudflare/src/forge_app_adapter.ts";

const OWNER="11111111-1111-4111-8111-111111111111";
const CLIENT="22222222-2222-4222-8222-222222222222";
const INSTANCE="33333333-3333-4333-8333-333333333333";
const REQUEST="44444444-4444-4444-8444-444444444444";
const EFFECT="55555555-5555-4555-8555-555555555555";
const CATALOG=[{
  name:"forge_projects_list",
  description:"List accessible Forge projects.",
  inputSchema:{type:"object",additionalProperties:false,properties:{},required:[]},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
}];

const FORGE_NATIVE_CLIENT="6a94ae80-a59c-4f48-a32c-2e15da34374f";
const env:any={
  PRODUCT_AUTH_ISSUER:"https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1",
  PRODUCT_AUTH_AUDIENCE:"authenticated",
  PRODUCT_AUTH_JWKS_URL:"https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1/.well-known/jwks.json",
  FORGE_NATIVE_OAUTH_CLIENT_ID:FORGE_NATIVE_CLIENT,
};

function request(body:unknown,path="/mcp",extraHeaders:Record<string,string>={}){
  return new Request("https://"+ORDAX_MCP_HOSTNAME+path,{
    method:"POST",headers:{authorization:"Bearer test","content-type":"application/json",...extraHeaders},
    body:JSON.stringify(body),
  });
}
function mcpIdentity(){
  return Promise.resolve({ok:true as const,ownerUserId:OWNER,clientKind:"product-mcp" as const,
    clientId:CLIENT,expiresAt:4102444800});
}
function ownerIdentity(clientId:string|null=null){
  return Promise.resolve({ok:true as const,subjectId:OWNER,
    issuer:env.PRODUCT_AUTH_ISSUER,audience:"authenticated",expiresAt:4102444800,
    clientId,role:"authenticated"});
}
function resolution(lastSeenAt:string=new Date().toISOString()){
  return {ok:true,instance_id:INSTANCE,display_name:"Forge local",app_version:"0.2.0",
    catalog:CATALOG,catalog_digest:"a".repeat(64),online:true,last_seen_at:lastSeenAt};
}

test("Forge catalog validator accepts the App-owned MCP projection and rejects direct GPT send",()=>{
  assert.equal(validForgeCatalog(CATALOG),true);
  assert.equal(validForgeCatalog([...CATALOG,{...CATALOG[0],name:"forge_work_send"}]),false);
  assert.equal(validForgeCatalog([{...CATALOG[0],name:"forge_instance_select"}]),false);
  assert.equal(validForgeCatalog([{...CATALOG[0],name:"forge_instances_list"}]),false);
  assert.equal(validForgeCatalog([{...CATALOG[0],name:"forge_instances_prune"}]),false);
  assert.equal(validForgeCatalog([{...CATALOG[0],name:"forge_catalog_tools"}]),false);
  assert.equal(validForgeCatalog([{...CATALOG[0],name:"forge_tool_dispatch"}]),false);
  assert.equal(FORGE_REMOTE_CATALOG_MAX_TOOLS,128);
  const atBudget=Array.from({length:FORGE_REMOTE_CATALOG_MAX_TOOLS},(_,i)=>(
    {...CATALOG[0],name:`forge_tool_${String(i).padStart(2,"0")}`}));
  assert.equal(validForgeCatalog(atBudget),true);
  assert.equal(validForgeCatalog([...atBudget,{...CATALOG[0],name:"forge_tool_overflow"}]),false);
});



test("Forge App adapter exposes no independent health, readiness or OAuth metadata endpoint",async()=>{
  const gateway=createForgeAppAdapter(env,{authenticateMcp:mcpIdentity as any});
  for(const path of ["/health","/ready","/.well-known/oauth-protected-resource"]){
    const response=await gateway(new Request("https://mcp.ordax.com.br"+path,{method:"GET"}));
    assert.equal(response.status,404,path);
  }
});

test("Forge App initialize matches the ChatGPT-compatible OrdaX MCP protocol",async()=>{
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
  });
  const response=await gateway(request({jsonrpc:"2.0",id:1,method:"initialize",params:{}}));
  assert.equal(response.status,200);
  const body:any=await response.json();
  assert.equal(body.result.protocolVersion,"2025-06-18");
  assert.deepEqual(body.result.capabilities,{tools:{listChanged:false}});
});

test("Forge App tools/list projects the instance catalog without duplicating it in Platform",async()=>{
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>resolution(),
  });
  const response=await gateway(request({
    jsonrpc:"2.0",id:1,method:"tools/list",params:{},
  }));
  assert.equal(response.status,200);
  const body:any=await response.json();
  const names=body.result.tools.map((x:any)=>x.name);
  assert.deepEqual(names,["forge_connection_status","forge_action_status","forge_instances_list","forge_instance_select","forge_instances_prune","forge_catalog_tools","forge_tool_dispatch","forge_projects_list"]);
});

test("Forge status and tool execution require recent physical executor heartbeat",async()=>{
  const clock=Date.parse("2026-11-22T20:00:00.000Z");
  const cases=[
    {name:"fresh",age:0,stored:true,online:true,reason:"live"},
    {name:"within TTL",age:75_000,stored:true,online:true,reason:"live"},
    {name:"stale after TTL",age:75_001,stored:true,online:false,reason:"heartbeat_stale"},
    {name:"stale long ago",age:10*60_000,stored:true,online:false,reason:"heartbeat_stale"},
    {name:"explicit offline",age:0,stored:false,online:false,reason:"offline"},
    {name:"minor future clock drift",age:-15_000,stored:true,online:true,reason:"live"},
    {name:"excessive future timestamp",age:-15_001,stored:true,online:false,reason:"heartbeat_stale"},
  ];
  for(const scenario of cases){
    let enqueued=0;
    const presence={...resolution(),
      online:scenario.stored,last_seen_at:new Date(clock-scenario.age).toISOString()};
    const gateway=createForgeAppAdapter(env,{
      authenticateMcp:mcpIdentity as any,
      resolve:async()=>presence,now:()=>clock,
      randomUUID:()=> "66666666-6666-4666-8666-666666666666",
      enqueue:async()=>{enqueued++;return {
        ok:true,request_id:REQUEST,effect_id:EFFECT,status:"queued",
      };},
      getAction:async()=>({ok:true,request_id:REQUEST,
        status:"succeeded",result:{projects:[]}}),
    });
    const status=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/call",
      params:{name:"forge_connection_status",arguments:{}}}));
    const info:any=(await status.json()).result.structuredContent;
    assert.equal(info.online,scenario.online,scenario.name);
    assert.equal(info.presence_status,scenario.reason,scenario.name);
    assert.equal(info.last_seen_at,presence.last_seen_at,scenario.name);

    const list=await gateway(request({jsonrpc:"2.0",id:2,method:"tools/list",params:{}}));
    const names=(await list.json() as any).result.tools.map((tool:any)=>tool.name);
    assert.equal(names.includes("forge_projects_list"),scenario.online,scenario.name);
    if(!scenario.online){
      const call=await gateway(request({jsonrpc:"2.0",id:3,method:"tools/call",
        params:{name:"forge_projects_list",arguments:{}}}));
      const result:any=(await call.json()).result;
      assert.equal(result.isError,true,scenario.name);
      assert.equal(result.structuredContent.error,"forge_instance_offline",scenario.name);
      assert.equal(enqueued,0,"offline Forge cannot enqueue new work");
    }
  }
  const invalidGateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,now:()=>clock,
    resolve:async()=>({...resolution(),last_seen_at:"invalid"}),
  });
  const invalid=await invalidGateway(request({jsonrpc:"2.0",id:4,method:"tools/call",
    params:{name:"forge_connection_status",arguments:{}}}));
  assert.equal((await invalid.json() as any).result.structuredContent.online,false);
});

test("Forge App read call uses a fresh Platform receipt and returns the Forge result",async()=>{
  const enqueued:any[]=[];
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>resolution(),
    randomUUID:()=> "66666666-6666-4666-8666-666666666666",
    enqueue:async(_env,input:any)=>{
      enqueued.push(input);
      return {ok:true,replayed:false,request_id:REQUEST,effect_id:EFFECT,status:"queued"};
    },
    getAction:async()=>({ok:true,request_id:REQUEST,effect_id:EFFECT,status:"succeeded",
      result:{projects:[]},error_code:null}),
  });
  const response=await gateway(request({
    jsonrpc:"2.0",id:7,method:"tools/call",
    params:{name:"forge_projects_list",arguments:{}},
  }));
  const body:any=await response.json();
  assert.equal(body.result.isError,undefined);
  assert.deepEqual(body.result.structuredContent,{projects:[],request_id:REQUEST,effect_id:EFFECT});
  assert.equal(enqueued.length,1);
  assert.equal(enqueued[0].instanceId,INSTANCE);
  assert.equal(enqueued[0].accessMode,"read");
  assert.equal(enqueued[0].idempotencyKey,"forge:read:66666666-6666-4666-8666-666666666666");
});

test("Forge App terminal Host result keeps the gateway request_id for forge_action_status",async()=>{
  // Regression: a fast Forge read (e.g. forge_work_plan) completes inside
  // the wait window, so the caller never sees the pending envelope that
  // carries request_id. The Host result used to be returned verbatim, with
  // no request_id anywhere, and forge_action_status then answered
  // forge_action_not_found for every id the caller could guess — even
  // though the receipt row exists. The receipt ids must survive on the
  // success result while the Host payload bytes stay untouched.
  const hostPayload={plan:{projectId:"project_test",workCount:1}};
  const hostText=JSON.stringify(hostPayload);
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>resolution(),
    randomUUID:()=> "66666666-6666-4666-8666-666666666666",
    enqueue:async()=>({ok:true,replayed:false,request_id:REQUEST,effect_id:EFFECT,status:"queued"}),
    getAction:async()=>({ok:true,request_id:REQUEST,effect_id:EFFECT,status:"succeeded",
      result:{content:[{type:"text",text:hostText}],structuredContent:hostPayload},error_code:null}),
  });
  const response=await gateway(request({
    jsonrpc:"2.0",id:8,method:"tools/call",
    params:{name:"forge_projects_list",arguments:{}},
  }));
  const body:any=await response.json();
  assert.equal(body.result.isError,undefined);
  assert.deepEqual(body.result.structuredContent,{...hostPayload,request_id:REQUEST,effect_id:EFFECT});
  assert.equal(body.result.request_id,REQUEST);
  assert.equal(body.result.content[0].text,hostText);
});


test("Forge action status executes one authority-scoped read without redundant instance resolution",async()=>{
  let resolutions=0,reads=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>{resolutions++;throw Error("status must not resolve instance");},
    getAction:async(_env,input:any)=>{
      reads++;
      assert.deepEqual(input,{ownerUserId:OWNER,clientId:CLIENT,requestId:REQUEST});
      return {ok:true,request_id:REQUEST,status:"succeeded",result:{ok:true}};
    },
  });
  const response=await gateway(request({jsonrpc:"2.0",id:41,method:"tools/call",
    params:{name:"forge_action_status",arguments:{request_id:REQUEST}}}));
  assert.equal(response.status,200);
  const body:any=await response.json();
  assert.equal(body.result.isError,undefined);
  assert.deepEqual(body.result.structuredContent,
    {ok:true,request_id:REQUEST,status:"succeeded",result:{ok:true}});
  assert.equal(resolutions,0);
  assert.equal(reads,1);
});

test("Forge status keeps SQL authorization denial and invalid IDs fail without a DB lookup",async()=>{
  let resolutions=0,reads=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>{resolutions++;return resolution();},
    getAction:async()=>{
      reads++;
      return {ok:false,error:"forge_mcp_authorization_required"};
    },
  });
  const invalid=await gateway(request({jsonrpc:"2.0",id:42,method:"tools/call",
    params:{name:"forge_action_status",arguments:{request_id:"invalid"}}}));
  assert.equal((await invalid.json() as any).error.code,-32602);
  assert.equal(resolutions,0);
  assert.equal(reads,0);

  const denied=await gateway(request({jsonrpc:"2.0",id:43,method:"tools/call",
    params:{name:"forge_action_status",arguments:{request_id:REQUEST}}}));
  const deniedBody:any=await denied.json();
  assert.equal(deniedBody.result.isError,true);
  assert.deepEqual(deniedBody.result.structuredContent,
    {ok:false,error:"forge_mcp_authorization_required"});
  assert.equal(resolutions,0);
  assert.equal(reads,1);

  const unknown=await gateway(request({jsonrpc:"2.0",id:44,method:"unknown"}));
  assert.equal((await unknown.json() as any).error.code,-32601);
  assert.equal(resolutions,0);
  assert.equal(reads,1);
});

test("Forge configured HTTPS status uses only mcp_get, preserving Supabase OAuth authority",async()=>{
  const operations:string[]=[];
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateMcp:mcpIdentity as any,
    fetchImpl:(async(_url:any,init:any)=>{
      const input=JSON.parse(String(init.body));
      operations.push(input.p_operation);
      assert.deepEqual(input.p_payload,{request_id:REQUEST});
      assert.equal(init.headers.authorization,"Bearer test");
      return Response.json({ok:false,error:"forge_mcp_authorization_required"});
    }) as any,
  });
  const response=await gateway(request({jsonrpc:"2.0",id:45,method:"tools/call",
    params:{name:"forge_action_status",arguments:{request_id:REQUEST}}}));
  assert.equal(response.status,200);
  const body:any=await response.json();
  assert.equal(body.result.isError,true);
  assert.deepEqual(body.result.structuredContent,
    {ok:false,error:"forge_mcp_authorization_required"});
  assert.deepEqual(operations,["mcp_get"]);
});

test("Forge App pending action wait uses bounded Supabase reads with final deadline receipt",async()=>{
  let clock=0,calls=0,enqueues=0;
  const sleeps:number[]=[];
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>resolution(new Date(0).toISOString()),
    randomUUID:()=> "66666666-6666-4666-8666-666666666666",
    now:()=>clock,
    sleep:async(ms:number)=>{sleeps.push(ms);clock+=ms;},
    enqueue:async()=>{enqueues++;return {ok:true,replayed:false,
      request_id:REQUEST,effect_id:EFFECT,status:"queued"};},
    getAction:async()=>{calls++;return {ok:true,request_id:REQUEST,
      effect_id:EFFECT,status:"queued",result:null};},
  });
  const response=await gateway(request({jsonrpc:"2.0",id:70,method:"tools/call",
    params:{name:"forge_projects_list",arguments:{}}}));
  assert.equal(response.status,200);
  const body:any=await response.json();
  assert.equal(body.result.structuredContent.pending,true);
  assert.equal(body.result.structuredContent.request_id,REQUEST);
  assert.equal(enqueues,1,"waiting cannot enqueue a second operation");
  assert.deepEqual(sleeps,[100,200,400,800,800,800,800,800,800,800,800,800,100]);
  assert.equal(clock,8000);
  assert.equal(calls,14,"pending wait must use one initial and thirteen bounded reads");
  assert.deepEqual(body.result._meta["ordax/gateway_timing"],{wait_ms:8000,status_reads:14});
});

test("Forge App wait returns terminal receipt promptly and reads at the deadline",async()=>{
  for(const finalAt of [700,8000]){
    let clock=0,calls=0;
    const sleeps:number[]=[];
    const gateway=createForgeAppAdapter(env,{
      authenticateMcp:mcpIdentity as any,
      resolve:async()=>resolution(new Date(0).toISOString()),
      randomUUID:()=> "66666666-6666-4666-8666-666666666666",
      now:()=>clock,
      sleep:async(ms:number)=>{sleeps.push(ms);clock+=ms;},
      enqueue:async()=>({ok:true,replayed:false,
        request_id:REQUEST,effect_id:EFFECT,status:"queued"}),
      getAction:async()=>{calls++;return clock>=finalAt
        ? {ok:true,request_id:REQUEST,effect_id:EFFECT,status:"succeeded",
            result:{projects:[]},error_code:null}
        : {ok:true,request_id:REQUEST,effect_id:EFFECT,status:"running"};},
    });
    const response=await gateway(request({jsonrpc:"2.0",id:71,method:"tools/call",
      params:{name:"forge_projects_list",arguments:{}}}));
    const body:any=await response.json();
    assert.deepEqual(body.result.structuredContent,{projects:[],request_id:REQUEST,effect_id:EFFECT});
    assert.equal(clock,finalAt);
    assert.equal(calls,finalAt===700?4:14);
    assert.deepEqual(body.result._meta["ordax/gateway_timing"],
      {wait_ms:finalAt,status_reads:finalAt===700?4:14});
    assert.equal(sleeps.reduce((a,b)=>a+b,0),finalAt);
  }
});

test("Forge App aborts status polling on DB errors without false pending",async()=>{
  let reads=0,sleeps=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>resolution(new Date(0).toISOString()),
    randomUUID:()=> "66666666-6666-4666-8666-666666666666",
    now:()=>0,
    sleep:async()=>{sleeps++;},
    enqueue:async()=>({ok:true,replayed:false,
      request_id:REQUEST,effect_id:EFFECT,status:"queued"}),
    getAction:async()=>{reads++;return {ok:false,error:"forge_action_status_unavailable"};},
  });
  const response=await gateway(request({jsonrpc:"2.0",id:72,method:"tools/call",
    params:{name:"forge_projects_list",arguments:{}}}));
  const body:any=await response.json();
  assert.equal(body.result.isError,true);
  assert.deepEqual(body.result.structuredContent,{ok:false,error:"forge_action_status_unavailable",
    request_id:REQUEST,effect_id:EFFECT});
  assert.equal(reads,1);
  assert.equal(sleeps,0);
});

test("Forge dispatch keeps the gateway request_id when status polling fails",async()=>{
  // Regression (round 3, F2): direct calls and dispatches share the
  // waitFor path. A transient status-read failure after a successful
  // enqueue used to return {ok:false,error} with no request_id, so the
  // caller could not reconcile with forge_action_status even though the
  // receipt row exists. The queued ids must survive on the error.
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,resolve:async()=>resolution(),
    randomUUID:()=> "66666666-6666-4666-8666-666666666666",
    enqueue:async()=>({ok:true,replayed:false,
      request_id:REQUEST,effect_id:EFFECT,status:"queued"}),
    getAction:async()=>({ok:false,error:"forge_action_status_unavailable"}),
  });
  const response=await gateway(request({jsonrpc:"2.0",id:503,method:"tools/call",
    params:{name:"forge_tool_dispatch",
      arguments:{tool_name:"forge_projects_list",arguments:{}}}}));
  const body:any=await response.json();
  assert.equal(body.result.isError,true);
  assert.deepEqual(body.result.structuredContent,{ok:false,
    error:"forge_action_status_unavailable",request_id:REQUEST,effect_id:EFFECT});
});

test("Forge App stays installable when no Forge instance is registered",async()=>{
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>({ok:false,error:"forge_instance_unavailable"}),
  });
  const response=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/list",params:{}}));
  const body:any=await response.json();
  assert.deepEqual(body.result.tools.map((x:any)=>x.name),
    ["forge_connection_status","forge_action_status","forge_instances_list","forge_instance_select","forge_instances_prune","forge_catalog_tools","forge_tool_dispatch"]);
});

test("Forge native registration accepts only a catalog whose digest matches exact canonical bytes",async()=>{
  const canonical=(value:any):any=>Array.isArray(value)?value.map(canonical):
    value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
  const digest=createHash("sha256").update(JSON.stringify(canonical(CATALOG))).digest("hex");
  let registered:any=null;
  const gateway=createForgeAppAdapter(env,{
    authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
    register:async(_env,input:any)=>{registered=input;return {ok:true,instance_id:INSTANCE};},
  });
  const response=await gateway(request({
    instance_id:INSTANCE,display_name:"Forge local",app_version:"0.2.0",
    catalog:CATALOG,catalog_digest:digest,
  },FORGE_INSTANCE_REGISTER_PATH));
  assert.equal(response.status,200);
  assert.equal(registered.ownerUserId,OWNER);
  assert.equal(registered.catalogDigest,digest);
});

test("Forge native report rejects oversized UTF-8 results before writing a receipt",async()=>{
  let reports=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
    report:async()=>{reports++;return {ok:true};},
  });
  const response=await gateway(request({
    instance_id:INSTANCE,request_id:REQUEST,
    attempt_id:"77777777-7777-4777-8777-777777777777",
    lease_id:"88888888-8888-4888-8888-888888888888",
    agent_instance_id:"99999999-9999-4999-8999-999999999999",
    boot_id:"forge-test",succeeded:true,
    result:{content:[{type:"text",text:"é".repeat(200_000)}]},error_code:null,
  },FORGE_INSTANCE_REPORT_PATH));
  assert.equal(response.status,413);
  assert.deepEqual(await response.json(),{ok:false,error:"forge_action_result_too_large"});
  assert.equal(reports,0);
});

test("Forge native routes require OAuth before any store write",async()=>{
  const canonical=(value:any):any=>Array.isArray(value)?value.map(canonical):
    value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
  const digest=createHash("sha256").update(JSON.stringify(canonical(CATALOG))).digest("hex");
  let writes=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateOwner:(()=>ownerIdentity()) as any,
    register:async()=>{writes++;return {ok:true,instance_id:INSTANCE};},
  });
  const response=await gateway(request({
    instance_id:INSTANCE,display_name:"Forge local",app_version:"0.2.0",
    catalog:CATALOG,catalog_digest:digest,
  },FORGE_INSTANCE_REGISTER_PATH));
  assert.equal(response.status,403);
  assert.deepEqual(await response.json(),{ok:false,error:"forge_native_oauth_client_required"});
  assert.equal(writes,0);
});

test("Forge native client SSOT is enforced by the authenticated PostgreSQL RPC",async()=>{
  const canonical=(value:any):any=>Array.isArray(value)?value.map(canonical):
    value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
  const digest=createHash("sha256").update(JSON.stringify(canonical(CATALOG))).digest("hex");
  let legacyWrites=0,remoteCalls=0;
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateOwner:(()=>ownerIdentity(CLIENT)) as any,
    register:async()=>{legacyWrites++;return {ok:true,instance_id:INSTANCE};},
    fetchImpl:(async(_url:any,init:any)=>{
      remoteCalls++;
      const sent=JSON.parse(String(init.body));
      assert.equal(sent.p_operation,"native_register");
      assert.equal(init.headers.authorization,"Bearer test");
      return Response.json({ok:false,error:"forge_native_oauth_client_required"});
    }) as any,
  });
  const response=await gateway(request({
    instance_id:INSTANCE,display_name:"Forge local",app_version:"0.2.0",
    catalog:CATALOG,catalog_digest:digest,
  },FORGE_INSTANCE_REGISTER_PATH));
  assert.equal(response.status,400);
  assert.deepEqual(await response.json(),{ok:false,error:"forge_native_oauth_client_required"});
  assert.equal(remoteCalls,1);
  assert.equal(legacyWrites,0);
});

test("Forge App tools/list uses Supabase HTTPS RPC instead of Hyperdrive when configured",async()=>{
  let legacyResolves=0,remoteCalls=0;
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>{legacyResolves++;return resolution();},
    fetchImpl:(async(_url:any,init:any)=>{
      remoteCalls++;
      const sent=JSON.parse(String(init.body));
      assert.equal(sent.p_operation,"mcp_resolve");
      assert.deepEqual(sent.p_payload,{});
      assert.equal(init.headers.authorization,"Bearer test");
      assert.equal(init.headers.apikey,"sb_publishable_test");
      assert.equal(init.redirect,"manual");
      return Response.json(resolution());
    }) as any,
  });
  const response=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/list",params:{}}));
  assert.equal(response.status,200);
  const body:any=await response.json();
  assert.deepEqual(body.result.tools.map((x:any)=>x.name),
    ["forge_connection_status","forge_action_status","forge_instances_list","forge_instance_select","forge_instances_prune","forge_catalog_tools","forge_tool_dispatch","forge_projects_list"]);
  assert.equal(remoteCalls,1);
  assert.equal(legacyResolves,0);
});

test("Forge Supabase transport exposes bounded fetch failure instead of opaque Worker 500",async()=>{
  const canonical=(value:any):any=>Array.isArray(value)?value.map(canonical):
    value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
  const digest=createHash("sha256").update(JSON.stringify(canonical(CATALOG))).digest("hex");
  let legacyWrites=0;
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
    register:async()=>{legacyWrites++;return {ok:true,instance_id:INSTANCE};},
    fetchImpl:(async()=>{throw Error("network");}) as any,
  });
  const response=await gateway(request({
    instance_id:INSTANCE,display_name:"Forge local",app_version:"0.2.0",
    catalog:CATALOG,catalog_digest:digest,
  },FORGE_INSTANCE_REGISTER_PATH));
  assert.equal(response.status,400);
  assert.deepEqual(await response.json(),{ok:false,error:"forge_supabase_rpc_fetch_unavailable"});
  assert.equal(legacyWrites,0);
});

test("Forge Supabase transport blocks redirects without forwarding the bearer",async()=>{
  const canonical=(value:any):any=>Array.isArray(value)?value.map(canonical):
    value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
  const digest=createHash("sha256").update(JSON.stringify(canonical(CATALOG))).digest("hex");
  let legacyWrites=0;
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
    register:async()=>{legacyWrites++;return {ok:true,instance_id:INSTANCE};},
    fetchImpl:(async(_url:any,init:any)=>{
      assert.equal(init.redirect,"manual");
      return new Response(null,{status:302,headers:{location:"https://example.invalid/"}});
    }) as any,
  });
  const response=await gateway(request({
    instance_id:INSTANCE,display_name:"Forge local",app_version:"0.2.0",
    catalog:CATALOG,catalog_digest:digest,
  },FORGE_INSTANCE_REGISTER_PATH));
  assert.equal(response.status,400);
  assert.deepEqual(await response.json(),{ok:false,error:"forge_supabase_rpc_redirect_forbidden"});
  assert.equal(legacyWrites,0);
});

test("Forge App unauthenticated requests advertise the shared Supabase OAuth resource",async()=>{
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:async()=>({ok:false as const,error:"product_auth_required",status:401}),
  });
  const response=await gateway(request({jsonrpc:"2.0",id:1,method:"initialize",params:{}}));
  assert.equal(response.status,401);
  assert.match(response.headers.get("www-authenticate")??"",/oauth-protected-resource/);
});


test("Forge native claim caps Supabase RPC polling to thirteen checks per 20-second wait",async()=>{
  let clock=0;
  const sleeps:number[]=[];
  const operations:string[]=[];
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
    now:()=>clock,
    sleep:async(ms:number)=>{sleeps.push(ms);clock+=ms;},
    fetchImpl:(async(_url:any,init:any)=>{
      operations.push(JSON.parse(String(init.body)).p_operation);
      return Response.json({ok:true,job:null});
    }) as any,
  });
  const response=await gateway(request({
    instance_id:INSTANCE,
    agent_instance_id:"99999999-9999-4999-8999-999999999999",
    boot_id:"forge-test",
    wait_ms:20000,
  },FORGE_INSTANCE_CLAIM_PATH));
  assert.equal(response.status,200);
  assert.deepEqual(await response.json(),{ok:true,job:null});
  assert.deepEqual(operations,Array(13).fill("native_claim"));
  assert.deepEqual(sleeps,[250,500,1000,2000,2000,2000,2000,2000,2000,2000,2000,2000,250]);
  assert.equal(clock,20000);
});

test("Forge native claim stays immediate for work and never retries on failure",async()=>{
  for(const expected of [0,3,-1]){
    let clock=0,claims=0;
    const job={request_id:REQUEST};
    const gateway=createForgeAppAdapter(env,{
      authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
      now:()=>clock,
      sleep:async(ms:number)=>{clock+=ms;},
      claim:async()=>{
        claims++;
        if(expected===-1)return {ok:false,error:"forge_native_claim_denied"};
        return {ok:true,job:expected>0&&claims===expected?job:null};
      },
    });
    const response=await gateway(request({
      instance_id:INSTANCE,
      agent_instance_id:"99999999-9999-4999-8999-999999999999",
      boot_id:"forge-test",wait_ms:expected===0?0:20000,
    },FORGE_INSTANCE_CLAIM_PATH));
    assert.equal(response.status,expected===-1?403:200);
    assert.equal(claims,expected>0?expected:1);
    if(expected===3){
      assert.deepEqual((await response.json() as any).job,job);
      assert.equal(clock,750);
    }
    if(expected===0)assert.equal(clock,0);
    if(expected===-1)assert.equal(clock,0);
  }
});

test("Forge 15s idle claim performs at most ten SQL checks and never invents jobs",async()=>{
  let clock=0;
  const sleeps:number[]=[];
  let claims=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateOwner:(()=>ownerIdentity(FORGE_NATIVE_CLIENT)) as any,
    now:()=>clock,
    sleep:async(ms:number)=>{sleeps.push(ms);clock+=ms;},
    claim:async()=>{claims++;return {ok:true,job:null};},
  });
  const response=await gateway(request({
    instance_id:INSTANCE,
    agent_instance_id:"99999999-9999-4999-8999-999999999999",
    boot_id:"forge-test",wait_ms:15000,
  },FORGE_INSTANCE_CLAIM_PATH));
  assert.equal(response.status,200);
  assert.deepEqual(await response.json(),{ok:true,job:null});
  assert.equal(claims,10,"2s cap bounds a 15s idle wait to ten SQL-backed claims");
  assert.deepEqual(sleeps,[250,500,1000,2000,2000,2000,2000,2000,2000,1250]);
  assert.equal(clock,15000);
});


test("Forge instance choice is explicit even when the selected old instance is offline",async()=>{
  const TARGET="77777777-7777-4777-8777-777777777777";
  const observed:any[]=[];
  let binding=INSTANCE,queueCalls=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>({...resolution("2026-11-21T00:00:00Z"),
      instance_id:binding,online:false}),
    listInstances:async(_env,input:any)=>{
      observed.push(["list",input]);
      return {ok:true,bound_instance_id:binding,candidate_count:2,
        instances:[
          {instance_id:INSTANCE,display_name:"OrdaX Forge",online:false,selected:binding===INSTANCE},
          {instance_id:TARGET,display_name:"Forge Achegue-se",online:true,selected:binding===TARGET},
        ]};
    },
    selectInstance:async(_env,input:any)=>{
      observed.push(["select",input]);
      if(input.expectedInstanceId!==binding)
        return {ok:false,error:"forge_instance_binding_conflict"};
      if(input.targetInstanceId!==TARGET)
        return {ok:false,error:"forge_instance_target_unavailable"};
      binding=TARGET;
      return {ok:true,instance_id:TARGET,previous_instance_id:INSTANCE,changed:true};
    },
    enqueue:async()=>{queueCalls++;throw Error("routing selection must not enqueue a task");},
  });
  const list=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/list"}));
  const names=(await list.json() as any).result.tools.map((x:any)=>x.name);
  assert.deepEqual(names,["forge_connection_status","forge_action_status",
    "forge_instances_list","forge_instance_select","forge_instances_prune","forge_catalog_tools",
    "forge_tool_dispatch"],"stable meta tools are exposed offline");
  assert.equal(binding,INSTANCE);
  const candidates=await gateway(request({jsonrpc:"2.0",id:2,method:"tools/call",
    params:{name:"forge_instances_list",arguments:{}}}));
  const listed:any=(await candidates.json()).result.structuredContent;
  assert.equal(listed.bound_instance_id,INSTANCE);
  assert.equal(listed.instances[1].display_name,"Forge Achegue-se");
  assert.equal(binding,INSTANCE,"read-only listing must not change binding");
  const noCAS=await gateway(request({jsonrpc:"2.0",id:3,method:"tools/call",
    params:{name:"forge_instance_select",arguments:{instance_id:TARGET}}}));
  const rejected:any=(await noCAS.json()).result;
  assert.equal(rejected.isError,true);
  assert.equal(rejected.structuredContent.error,"forge_instance_binding_conflict");
  assert.equal(binding,INSTANCE);
  const selected=await gateway(request({jsonrpc:"2.0",id:4,method:"tools/call",
    params:{name:"forge_instance_select",
      arguments:{instance_id:TARGET,expected_instance_id:INSTANCE}}}));
  const receipt:any=(await selected.json()).result;
  assert.equal(receipt.isError,undefined);
  assert.equal(receipt.structuredContent.instance_id,TARGET);
  assert.equal(binding,TARGET);
  assert.equal(queueCalls,0);
  assert.deepEqual(observed.map(x=>x[1].ownerUserId),[OWNER,OWNER,OWNER]);
  assert.deepEqual(observed.map(x=>x[1].clientId),[CLIENT,CLIENT,CLIENT]);
  assert.equal(observed[2][1].expectedInstanceId,INSTANCE);
});

test("Forge instance selection rejects invalid inputs before any DB mutation",async()=>{
  let calls=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    selectInstance:async()=>{calls++;return {ok:true};},
    listInstances:async()=>{calls++;return {ok:true,instances:[]};},
  });
  for(const [tool,args] of [
    ["forge_instance_select",{}],
    ["forge_instance_select",{instance_id:"not-a-uuid"}],
    ["forge_instance_select",{instance_id:INSTANCE,expected_instance_id:"stale"}],
    ["forge_instance_select",{instance_id:INSTANCE,expected_instance_id:null}],
    ["forge_instance_select",{instance_id:INSTANCE,client_id:CLIENT}],
    ["forge_instances_list",{client_id:CLIENT}],
  ]){
    const response=await gateway(request({jsonrpc:"2.0",id:12,method:"tools/call",
      params:{name:tool,arguments:args}}));
    const result:any=await response.json();
    assert.equal(result.error?.code,-32602,tool+" "+JSON.stringify(args));
  }
  assert.equal(calls,0);
});


test("HTTPS Forge instance selection passes only verified OAuth and exact CAS arguments",async()=>{
  const operations:string[]=[];
  const destination="77777777-7777-4777-8777-777777777777";
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateMcp:mcpIdentity as any,
    fetchImpl:(async(url:any,init:any)=>{
      assert.match(String(url),/\/rest\/v1\/rpc\/ordax_forge_http_rpc_v1$/);
      assert.equal(init.headers.authorization,"Bearer test");
      const body=JSON.parse(String(init.body));
      operations.push(body.p_operation);
      if(body.p_operation==="mcp_instances_list"){
        assert.deepEqual(body.p_payload,{});
        return Response.json({ok:true,bound_instance_id:INSTANCE,candidate_count:2,
          instances:[{instance_id:INSTANCE,online:false},
            {instance_id:destination,online:true}]});
      }
      assert.equal(body.p_operation,"mcp_instance_select");
      assert.deepEqual(body.p_payload,
        {target_instance_id:destination,expected_instance_id:INSTANCE});
      return Response.json({ok:true,instance_id:destination,
        previous_instance_id:INSTANCE,changed:true});
    }) as any,
  });
  const listed=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/call",
    params:{name:"forge_instances_list",arguments:{}}}));
  const candidates:any=(await listed.json()).result.structuredContent;
  assert.equal(candidates.candidate_count,2);
  const switched=await gateway(request({jsonrpc:"2.0",id:2,method:"tools/call",
    params:{name:"forge_instance_select",
      arguments:{instance_id:destination,expected_instance_id:INSTANCE}}}));
  assert.equal((await switched.json() as any).result.structuredContent.instance_id,destination);
  assert.deepEqual(operations,["mcp_instances_list","mcp_instance_select"]);
});


test("Forge stable catalog exposes the exact live App tool schemas without new effects",async()=>{
  let resolutions=0,enqueues=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,resolve:async()=>{resolutions++;return resolution();},
    enqueue:async()=>{enqueues++;throw Error("catalog never enqueues");},
  });
  const good=await gateway(request({jsonrpc:"2.0",id:500,method:"tools/call",
    params:{name:"forge_catalog_tools",arguments:{}}}));
  const listed:any=(await good.json()).result.structuredContent;
  assert.equal(listed.ok,true);
  assert.equal(listed.instance_id,INSTANCE);
  assert.equal(listed.catalog_digest,"a".repeat(64));
  assert.deepEqual(listed.tools,CATALOG);
  assert.equal(enqueues,0);
  assert.equal(resolutions,1);
  const bad=await gateway(request({jsonrpc:"2.0",id:501,method:"tools/call",
    params:{name:"forge_catalog_tools",arguments:{unexpected:true}}}));
  assert.equal((await bad.json() as any).error.code,-32602);
  assert.equal(enqueues,0);
});

test("Forge stable dispatch routes read tools through the existing instance ledger",async()=>{
  const enqueued:any[]=[];
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,resolve:async()=>resolution(),
    randomUUID:()=> "66666666-6666-4666-8666-666666666666",
    enqueue:async(_env,record:any)=>{
      enqueued.push(record);
      return {ok:true,request_id:REQUEST,effect_id:EFFECT,status:"queued"};
    },
    getAction:async()=>({ok:true,request_id:REQUEST,effect_id:EFFECT,
      status:"succeeded",result:{projects:[{name:"Achegue-se"}]},error_code:null}),
  });
  const result=await gateway(request({jsonrpc:"2.0",id:502,method:"tools/call",
    params:{name:"forge_tool_dispatch",
      arguments:{tool_name:"forge_projects_list",arguments:{}}}}));
  const value:any=(await result.json()).result;
  assert.equal(value.isError,undefined);
  assert.deepEqual(value.structuredContent,{projects:[{name:"Achegue-se"}],request_id:REQUEST,effect_id:EFFECT});
  assert.equal(enqueued.length,1);
  assert.equal(enqueued[0].instanceId,INSTANCE);
  assert.equal(enqueued[0].toolName,"forge_projects_list");
  assert.equal(enqueued[0].accessMode,"read");
  assert.deepEqual(enqueued[0].arguments,{});
  assert.equal(enqueued[0].idempotencyKey,
    "forge:read:66666666-6666-4666-8666-666666666666");
});

test("Forge stable dispatch rejects spoofed, cross-surface or unlisted operations before any effect",async()=>{
  let enqueued=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,resolve:async()=>resolution(),
    enqueue:async()=>{enqueued++;throw Error("no action expected");},
  });
  for(const input of [
    {tool_name:"forge_connection_status",arguments:{}},
    {tool_name:"forge_tool_dispatch",arguments:{}},
    {tool_name:"forge_undisclosed_operation",arguments:{}},
    {tool_name:"forge_work_send",arguments:{}},
    {tool_name:"forge_projects_list",arguments:{extraneous:true}},
    {tool_name:"forge_projects_list",arguments:"not an object"},
    {tool_name:"forge_projects_list"},
    {tool_name:"forge_projects_list",arguments:{},unsafe:true},
  ]){
    const response=await gateway(request({jsonrpc:"2.0",id:503,method:"tools/call",
      params:{name:"forge_tool_dispatch",arguments:input}}));
    const body:any=await response.json();
    assert.equal(body.error?.code,-32602,JSON.stringify(input));
  }
  assert.equal(enqueued,0);
  const stale=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>({...resolution("2026-11-21T00:00:00Z"),online:false}),
    enqueue:async()=>{enqueued++;throw Error("stale instance denied");},
  });
  const offline=await stale(request({jsonrpc:"2.0",id:504,method:"tools/call",
    params:{name:"forge_tool_dispatch",
      arguments:{tool_name:"forge_projects_list",arguments:{}}}}));
  assert.equal((await offline.json() as any).result.structuredContent.error,"forge_instance_offline");
  assert.equal(enqueued,0);
});

test("Forge stable dispatch retains authentic GPT retry correlation for WRITE and rejects absent proof",async()=>{
  const WRITE_TOOL={
    name:"forge_work_create",description:"Create one scoped Task only with a verified session.",
    inputSchema:{type:"object",properties:{projectId:{type:"string"}},
      required:["projectId"],additionalProperties:false},
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false},
  };
  let enqueued=0;
  const rows:any[]=[];
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>({...resolution(),catalog:[...CATALOG,WRITE_TOOL]}),
    enqueue:async(_env,record:any)=>{
      enqueued++;rows.push(record);
      return {ok:true,request_id:REQUEST,effect_id:EFFECT,status:"queued"};
    },
    getAction:async()=>({ok:true,request_id:REQUEST,effect_id:EFFECT,
      status:"succeeded",result:{status:"succeeded",result:{taskId:"task_1"}}}),
  });
  const wrapperArgs={tool_name:"forge_work_create",arguments:{projectId:"acheguese"}};
  const missing=await gateway(request({jsonrpc:"2.0",id:505,method:"tools/call",
    params:{name:"forge_tool_dispatch",arguments:wrapperArgs}}));
  assert.equal((await missing.json() as any).result.structuredContent.error,
    "forge_app_retry_correlation_required");
  assert.equal(enqueued,0);
  const correlated={jsonrpc:"2.0",id:505,method:"tools/call",
    params:{name:"forge_tool_dispatch",arguments:wrapperArgs,
      _meta:{"openai/session":"chatgpt-attested-session-123"}}};
  const result=await gateway(request(correlated));
  assert.equal((await result.json() as any).result.structuredContent.status,"succeeded");
  assert.equal(enqueued,1);
  assert.equal(rows[0].toolName,"forge_work_create");
  assert.equal(rows[0].accessMode,"write");
  assert.deepEqual(rows[0].arguments,{projectId:"acheguese"});
  assert.match(rows[0].idempotencyKey,/^forge:write:[0-9a-f]{64}$/);
  const repeat=await gateway(request(correlated));
  assert.equal((await repeat.json() as any).result.structuredContent.status,"succeeded");
  assert.equal(rows[1].idempotencyKey,rows[0].idempotencyKey,
    "same authenticated GPT retry must use identical gateway idempotency key");
  assert.equal(enqueued,2,"the SQL ledger remains final replay arbiter");
});

test("Forge stable dispatch accepts a standard MCP session id as retry correlation for WRITE",async()=>{
  const WRITE_TOOL={
    name:"forge_work_create",description:"Create one scoped Task only with a verified session.",
    inputSchema:{type:"object",properties:{projectId:{type:"string"}},
      required:["projectId"],additionalProperties:false},
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false},
  };
  let enqueued=0;
  const rows:any[]=[];
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>({...resolution(),catalog:[...CATALOG,WRITE_TOOL]}),
    enqueue:async(_env,record:any)=>{
      enqueued++;rows.push(record);
      return {ok:true,request_id:REQUEST,effect_id:EFFECT,status:"queued"};
    },
    getAction:async()=>({ok:true,request_id:REQUEST,effect_id:EFFECT,
      status:"succeeded",result:{status:"succeeded",result:{taskId:"task_1"}}}),
  });
  const wrapperArgs={tool_name:"forge_work_create",arguments:{projectId:"acheguese"}};
  const sessionHeaders={"Mcp-Session-Id":"11111111-2222-4333-8444-555555555555"};
  // No _meta marker and no session header: still rejected, nothing enqueued.
  const missing=await gateway(request({jsonrpc:"2.0",id:507,method:"tools/call",
    params:{name:"forge_tool_dispatch",arguments:wrapperArgs}}));
  assert.equal((await missing.json() as any).result.structuredContent.error,
    "forge_app_retry_correlation_required");
  assert.equal(enqueued,0);
  // Standard MCP session id header, no _meta at all: the write goes through.
  const correlated={jsonrpc:"2.0",id:507,method:"tools/call",
    params:{name:"forge_tool_dispatch",arguments:wrapperArgs}};
  const result=await gateway(request(correlated,"/mcp",sessionHeaders));
  assert.equal((await result.json() as any).result.structuredContent.status,"succeeded");
  assert.equal(enqueued,1);
  assert.equal(rows[0].toolName,"forge_work_create");
  assert.equal(rows[0].accessMode,"write");
  assert.match(rows[0].idempotencyKey,/^forge:write:[0-9a-f]{64}$/);
  const repeat=await gateway(request(correlated,"/mcp",sessionHeaders));
  assert.equal((await repeat.json() as any).result.structuredContent.status,"succeeded");
  assert.equal(rows[1].idempotencyKey,rows[0].idempotencyKey,
    "same MCP session retry must use identical gateway idempotency key");
  assert.equal(enqueued,2,"the SQL ledger remains final replay arbiter");
  // A different MCP session id is a different correlation: new digest.
  const other=await gateway(request(correlated,"/mcp",
    {"Mcp-Session-Id":"99999999-8888-4777-8666-555555555555"}));
  assert.equal((await other.json() as any).result.structuredContent.status,"succeeded");
  assert.notEqual(rows[2].idempotencyKey,rows[0].idempotencyKey,
    "different MCP session must not share a retry digest");
  assert.equal(enqueued,3);
  // Direct (non-dispatch) write call with the session header also passes.
  const direct=await gateway(request({jsonrpc:"2.0",id:508,method:"tools/call",
    params:{name:"forge_work_create",arguments:{projectId:"acheguese"}}},
    "/mcp",sessionHeaders));
  assert.equal((await direct.json() as any).result.structuredContent.status,"succeeded");
  assert.equal(enqueued,4);
});
