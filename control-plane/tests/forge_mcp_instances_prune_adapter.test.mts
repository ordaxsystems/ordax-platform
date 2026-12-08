import assert from "node:assert/strict";
import test from "node:test";
import {
  createForgeAppAdapter,ORDAX_MCP_HOSTNAME,
} from "../cloudflare/src/forge_app_adapter.ts";

const OWNER="11111111-1111-4111-8111-111111111111";
const CLIENT="22222222-2222-4222-8222-222222222222";
const INSTANCE="33333333-3333-4333-8333-333333333333";

const FORGE_NATIVE_CLIENT="6a94ae80-a59c-4f48-a32c-2e15da34374f";
const env:any={
  PRODUCT_AUTH_ISSUER:"https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1",
  PRODUCT_AUTH_AUDIENCE:"authenticated",
  PRODUCT_AUTH_JWKS_URL:"https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1/.well-known/jwks.json",
  FORGE_NATIVE_OAUTH_CLIENT_ID:FORGE_NATIVE_CLIENT,
};

function request(body:unknown,path="/mcp",extraHeaders:Record<string,string>={}){
  return new Request("https://"+ORDAX_MCP_HOSTNAME+path,{
    method:"POST",headers:{authorization:"Bearer xyz","content-type":"application/json",...extraHeaders},
    body:JSON.stringify(body),
  });
}
function mcpIdentity(){
  return Promise.resolve({ok:true as const,ownerUserId:OWNER,clientKind:"product-mcp" as const,
    clientId:CLIENT,expiresAt:4102444800});
}

test("Forge instance prune removes stale instances without instance resolution",async()=>{
  const TARGET="77777777-7777-4777-8777-777777777777";
  const observed:any[]=[];
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>{throw Error("prune must not resolve an instance");},
    pruneInstances:async(_env,input:any)=>{
      observed.push(input);
      return {ok:true,bound_instance_id:INSTANCE,pruned:[TARGET],skipped:[],
        pruned_count:1,truncated:false};
    },
    enqueue:async()=>{throw Error("prune must not enqueue a task");},
  });
  const single=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/call",
    params:{name:"forge_instances_prune",arguments:{instance_id:TARGET}}}));
  const one:any=(await single.json()).result;
  assert.equal(one.isError,undefined);
  assert.deepEqual(one.structuredContent.pruned,[TARGET]);
  assert.equal(one.structuredContent.pruned_count,1);
  const bulk=await gateway(request({jsonrpc:"2.0",id:2,method:"tools/call",
    params:{name:"forge_instances_prune",arguments:{older_than_seconds:7200}}}));
  assert.equal((await bulk.json() as any).result.isError,undefined);
  assert.deepEqual(observed,[
    {ownerUserId:OWNER,clientId:CLIENT,instanceId:TARGET,olderThanSeconds:null},
    {ownerUserId:OWNER,clientId:CLIENT,instanceId:null,olderThanSeconds:7200},
  ]);
  const denied=await gateway(request({jsonrpc:"2.0",id:3,method:"tools/call",
    params:{name:"forge_instances_prune",arguments:{instance_id:INSTANCE}}}));
  const blocked:any=(await denied.json()).result;
  assert.equal(blocked.isError,undefined);
});

test("Forge instance prune surfaces a SQL guard refusal without resolving",async()=>{
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    resolve:async()=>{throw Error("prune must not resolve an instance");},
    pruneInstances:async()=>({ok:false,error:"forge_instance_prune_bound"}),
  });
  const response=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/call",
    params:{name:"forge_instances_prune",arguments:{instance_id:INSTANCE}}}));
  const result:any=(await response.json()).result;
  assert.equal(result.isError,true);
  assert.equal(result.structuredContent.error,"forge_instance_prune_bound");
});

test("Forge instance prune rejects invalid inputs before any DB mutation",async()=>{
  let calls=0;
  const gateway=createForgeAppAdapter(env,{
    authenticateMcp:mcpIdentity as any,
    pruneInstances:async()=>{calls++;return {ok:true};},
  });
  for(const args of [
    {},
    {instance_id:"not-a-uuid"},
    {instance_id:INSTANCE,older_than_seconds:7200},
    {older_than_seconds:3599},
    {older_than_seconds:31536001},
    {older_than_seconds:7200.5},
    {older_than_seconds:"7200"},
    {instance_id:INSTANCE,client_id:CLIENT},
    {older_than_seconds:7200,extra:1},
  ]){
    const response=await gateway(request({jsonrpc:"2.0",id:12,method:"tools/call",
      params:{name:"forge_instances_prune",arguments:args}}));
    const result:any=await response.json();
    assert.equal(result.error?.code,-32602,JSON.stringify(args));
  }
  assert.equal(calls,0);
});

test("HTTPS Forge instance prune passes only verified OAuth and exact prune arguments",async()=>{
  const operations:string[]=[];
  const destination="77777777-7777-4777-8777-777777777777";
  const gateway=createForgeAppAdapter({...env,
    FORGE_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},{
    authenticateMcp:mcpIdentity as any,
    fetchImpl:(async(url:any,init:any)=>{
      assert.match(String(url),/\/rest\/v1\/rpc\/ordax_forge_http_rpc_v1$/);
      assert.equal(init.headers.authorization,"Bearer xyz");
      const body=JSON.parse(String(init.body));
      operations.push(body.p_operation);
      assert.equal(body.p_operation,"mcp_instances_prune");
      if(operations.length===1){
        assert.deepEqual(body.p_payload,{instance_id:destination});
        return Response.json({ok:true,bound_instance_id:INSTANCE,
          pruned:[destination],skipped:[],pruned_count:1,truncated:false});
      }
      assert.deepEqual(body.p_payload,{older_than_seconds:7200});
      return Response.json({ok:true,bound_instance_id:INSTANCE,
        pruned:[],skipped:[],pruned_count:0,truncated:false});
    }) as any,
  });
  const single=await gateway(request({jsonrpc:"2.0",id:1,method:"tools/call",
    params:{name:"forge_instances_prune",arguments:{instance_id:destination}}}));
  assert.deepEqual((await single.json() as any).result.structuredContent.pruned,[destination]);
  const bulk=await gateway(request({jsonrpc:"2.0",id:2,method:"tools/call",
    params:{name:"forge_instances_prune",arguments:{older_than_seconds:7200}}}));
  assert.equal((await bulk.json() as any).result.structuredContent.pruned_count,0);
  assert.deepEqual(operations,["mcp_instances_prune","mcp_instances_prune"]);
});
