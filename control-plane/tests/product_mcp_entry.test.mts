import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { createCanonicalProductMcpGateway, resolveOrBootstrapAttestedSession, PRODUCT_MCP_DIRECT_TOOLS } from "../cloudflare/src/product_mcp_entry.ts";
import { MAX_MCP_REQUEST_BYTES } from "../cloudflare/src/mcp_http.ts";

const ENV = Object.freeze({
  PRODUCT_AUTH_ISSUER: "https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1",
  PRODUCT_AUTH_AUDIENCE: "authenticated",
  PRODUCT_AUTH_JWKS_URL: "https://jhfphsjptrpmtnzkpwud.supabase.co/auth/v1/.well-known/jwks.json",
  POSTGRES: { connectionString: "postgresql://localhost:6543/example" },
});
const FORGE_ENV = Object.freeze({ ...ENV, FORGE_SUPABASE_PUBLISHABLE_KEY: "sb_publishable_test" });
const MCP_URL = "https://canary.example/mcp";
const request = (name: string, args: Record<string, unknown> = {}, authorized = false) => new Request(MCP_URL, {
  method: "POST", headers: { "content-type": "application/json", ...(authorized ? { authorization: "Bearer test-product-mcp-token" } : {}) },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
});
function fakeHandlers() {
  const calls = { session: 0, targets: 0, getAction: 0 };
  const handlers = {
    session: async () => { calls.session++; return Response.json({ ok: true, session: { subject_id: "server-subject" } }); },
    targets: async () => { calls.targets++; return Response.json({ ok: true, targets: [] }); },
    getAction: async () => { calls.getAction++; return Response.json({ ok: false, error: "not_found" }, { status: 404 }); },
  };
  return { handlers, calls };
}

test("direct MCP recovers a missing receipt through explicit OAuth device selection without dispatch", async () => {
  const owner = "11111111-1111-4111-8111-111111111111";
  const client = "22222222-2222-4222-8222-222222222222";
  const device = "33333333-3333-4333-8333-333333333333";
  const otherDevice = "55555555-5555-4555-8555-555555555555";
  const receipt = "44444444-4444-4444-8444-444444444444";
  const {handlers} = fakeHandlers();
  let reads=0,targetReads=0,resolves=0;
  const gateway=createCanonicalProductMcpGateway(ENV,{
    ...handlers,
    targets:async()=>{targetReads++;return Response.json({ok:true,targets:[{device_id:device}]});},
    getAction:async(_request,requestId)=>{
      assert.equal(requestId,receipt);
      return Response.json({ok:true,action:{request_id:receipt,
        action:"computer.text_write",status:"failed",error_code:"execution_outcome_unconfirmed"}});
    },
  },fetch,PRODUCT_MCP_DIRECT_TOOLS,{
    authenticate:async()=>({ok:true,ownerUserId:owner,clientId:client,
      expiresAt:Math.floor(Date.now()/1000)+3600} as any),
    resolve:async()=>{resolves++;return {ok:false,error:"central_session_marker_required"};},
    open:async()=>assert.fail("Action history must not open a central conversation binding"),
    listRecentActions:async(_env,input)=>{
      reads++;
      assert.deepEqual(input,{ownerUserId:owner,clientId:client,deviceId:device,pendingOnly:false,limit:10});
      return {ok:true,actions:[{request_id:receipt,device_id:device,project_id:null,
        name:"computer.text_write",status:"failed",error_code:"execution_outcome_unconfirmed",
        created_at:"2026-11-20T06:01:00Z",result:"private output",payload:"private input"}]};
    },
  });
  const invoke=async(name:string,args?:Record<string,unknown>)=>
    (await (await gateway(request(name,args,true))).json() as any).result.structuredContent;
  assert.equal((await invoke("ordax_action_list",{device_id:"bad"})).error,"product_action_history_invalid");
  assert.equal((await invoke("ordax_action_list",{device_id:owner})).error,"product_action_history_device_unavailable");
  assert.equal((await invoke("ordax_action_list",{device_id:device,limit:21})).error,"product_action_history_invalid");
  assert.equal(reads,0);
  const history=await invoke("ordax_action_list",{device_id:device});
  assert.equal(history.ok,true,JSON.stringify(history));
  assert.deepEqual(history.actions,[{request_id:receipt,project_id:null,
    name:"computer.text_write",status:"failed",error_code:"execution_outcome_unconfirmed",
    created_at:"2026-11-20T06:01:00.000Z",execution_outcome:"unconfirmed",retry_safe:false}]);
  const status=await invoke("ordax_action_status",{request_id:history.actions[0].request_id});
  assert.equal(status.action.execution_outcome,"unconfirmed");
  assert.equal(status.action.retry_safe,false);
  assert.equal((await invoke("ordax_action_list",{device_id:otherDevice})).error,"product_action_history_device_unavailable");
  assert.equal(reads,1);
  assert.equal(resolves,0);
  assert.ok(targetReads>=3);
});
test("published entry cannot accidentally import legacy D1 Worker or configure D1 binding", async () => {
  const source = await readFile(new URL("../cloudflare/src/product_mcp_entry.ts", import.meta.url), "utf8");
  const config = await readFile(new URL("../cloudflare/wrangler.product-mcp-canary.toml", import.meta.url), "utf8");
  assert.doesNotMatch(source, /env\.DB\b|from ["']\.\/index(?:\.ts)?["']/);
  assert.doesNotMatch(config, /\[\[d1_databases\]\]|\bbinding\s*=\s*["']DB["']/);
  assert.match(config, /name = "ordax-mcp-validation-candidate"/);
  assert.match(config, /workers_dev\s*=\s*false/);
  assert.doesNotMatch(config, /ordax-control-plane-v3-canary/);
  assert.match(config, /main = "src\/product_mcp_entry.ts"/);
  assert.match(config, /binding = "POSTGRES"/);
  assert.match(config, /id = "4b601ec5815f43259bd8040053825d2a"/);
});

test("MCP pre-routing caps streamed tool bodies before attestation or dispatch", async () => {
  assert.equal(MAX_MCP_REQUEST_BYTES, 1024 * 1024);
  const { handlers, calls } = fakeHandlers();
  let attestationReads = 0;
  const gateway = createCanonicalProductMcpGateway(ENV, handlers, fetch,
    new Set(["computer_access_status"]), {
      resolve: async () => {
        attestationReads++;
        throw new Error("oversized body must never enter attestation");
      },
    });

  // A 4 MiB source: unbounded Request.json() would exhaust all 64 chunks.
  let pulls = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls++;
      if (pulls > 64) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(64 * 1024).fill(0x20));
    },
  });
  const oversized = new Request(MCP_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: stream,
    duplex: "half",
  } as RequestInit & { duplex: "half" });
  const response = await gateway(oversized);
  const json = await response.json() as any;
  assert.equal(json.error.code, -32700);
  assert.ok(pulls < 40, `pre-routing overconsumed stream: ${pulls}`);
  assert.equal(attestationReads, 0);
  assert.equal(calls.session, 1);
  assert.equal(calls.targets, 0);
  assert.equal(calls.getAction, 0);
});

test("invalid RPC envelopes cannot trigger pre-routing attested session recovery", async () => {
  const { handlers, calls } = fakeHandlers();
  let resolutions = 0;
  let opens = 0;
  const gateway = createCanonicalProductMcpGateway(ENV, handlers, fetch,
    new Set(["computer_access_status"]), {
      resolve: async () => {
        resolutions++;
        throw new Error("invalid RPC must not resolve an attested device");
      },
      open: async () => {
        opens++;
        throw new Error("invalid RPC must not open an Owner challenge");
      },
    });
  const params = { name: "computer_access_status",
    arguments: { device_id: "22222222-2222-4222-8222-222222222222" } };
  const cases: Array<{ envelope: Record<string, unknown>; code: number }> = [
    { envelope: { jsonrpc: "2.0", method: "tools/call", params }, code: -32600 },
    { envelope: { jsonrpc: "2.0", id: null, method: "tools/call", params }, code: -32600 },
    { envelope: { jsonrpc: "2.0", id: false, method: "tools/call", params }, code: -32600 },
    { envelope: { jsonrpc: "2.0", id: [], method: "tools/call", params }, code: -32600 },
    { envelope: { jsonrpc: "2.0", id: 1.5, method: "tools/call", params }, code: -32600 },
    { envelope: { jsonrpc: "2.0", id: 7, method: "tools/call",
      params: { ...params, arguments: null } }, code: -32602 },
    { envelope: { jsonrpc: "2.0", id: 8, method: "tools/call",
      params: { ...params, arguments: [] } }, code: -32602 },
    { envelope: { jsonrpc: "2.0", id: 9, method: "tools/call",
      params: { ...params, arguments: "bad" } }, code: -32602 },
  ];
  for (const { envelope, code } of cases) {
    const response = await gateway(new Request(MCP_URL, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(envelope),
    }));
    const payload = await response.json() as any;
    assert.equal(payload.error.code, code, JSON.stringify(envelope));
  }
  assert.equal(resolutions, 0, "rejected RPC input must not enter session recovery");
  assert.equal(opens, 0, "rejected RPC input must not open an Owner challenge");
  assert.equal(calls.session, cases.length, "OAuth preflight still applies to every request");
  assert.equal(calls.targets, 0);
  assert.equal(calls.getAction, 0);
});

test("OrdaX OS presence uses the canonical MCP PostgreSQL ingress without granting actions", async () => {
  const { isProductTrustedClientPath } = await import("../cloudflare/src/product_mcp_entry.ts");
  const path = "/v3/product/device/presence";
  assert.equal(isProductTrustedClientPath(path), true);
  const run = createCanonicalProductMcpGateway(ENV);
  const origin = "https://ordax-mcp.ordaxsystems.workers.dev";
  const response = await run(new Request(origin + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      online: true, runtime_kind: "ordax-os",
      agent_version: "ordax-os", capability_digest: null,
    }),
  }));
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { ok: false, error: "product_device_unauthorized" });

  // Public MCP discovery is not expanded by the device-only route.
  const { handlers } = fakeHandlers();
  const tools = await createCanonicalProductMcpGateway(ENV, handlers)(
    new Request("https://mcp.ordax.com.br/mcp", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
  );
  const list = await tools.json() as any;
  assert.equal(list.result.tools.some((tool: any) => tool.name.includes("presence")), false);
});

test("health reports canonical attested device control without model relay", async () => {
  const run = createCanonicalProductMcpGateway(ENV);
  const response = await run(new Request("https://canary.example/health"));
  const status = await response.json();
  assert.equal(response.status, 200);
  assert.equal(status.service, "ordax-platform-mcp");
  assert.deepEqual({
    mode: status.mode,
    topology: status.conversation_topology,
    model_relay: status.model_relay,
    supports_attested_remote_reads: status.supports_attested_remote_reads,
    supports_remote_actions: status.supports_remote_actions,
    auth: status.auth_configured,
    postgres: status.postgres_configured,
  }, {
    mode: "attested-device-control",
    topology: "direct_oauth_mcp_client",
    model_relay: false,
    supports_attested_remote_reads: true,
    supports_remote_actions: true,
    auth: true,
    postgres: true,
  });
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("OAuth protected resource metadata references the actual MCP origin and single issuer", async () => {
  const run = createCanonicalProductMcpGateway(ENV);
  const response = await run(new Request("https://canary.example/.well-known/oauth-protected-resource"));
  const json = await response.json();
  assert.equal(response.status, 200);
  assert.equal(json.resource, "https://canary.example/mcp");
  assert.deepEqual(json.authorization_servers, [ENV.PRODUCT_AUTH_ISSUER]);
  assert.deepEqual(json.bearer_methods_supported, ["header"]);
});

test("owner session route is exposed on canonical MCP gateway and fails closed without bearer", async () => {
  const run = createCanonicalProductMcpGateway(ENV);
  const response = await run(new Request("https://canary.example/v3/product/session"));
  const json = await response.json();
  assert.equal(response.status, 401);
  assert.deepEqual(json, { ok: false, error: "product_auth_required" });
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("Windows Owner project-scope read is admitted on trusted Worker ingress without bypassing OAuth", async () => {
  const { isProductTrustedClientPath } = await import("../cloudflare/src/product_mcp_entry.ts");
  const path = "/v3/owner/project-scope";
  assert.equal(isProductTrustedClientPath(path), true);
  assert.equal(isProductTrustedClientPath("/v3/owner/project-scope/another"), false);
  const gateway = createCanonicalProductMcpGateway(ENV);
  const response = await gateway(new Request(
    "https://ordax-mcp.ordaxsystems.workers.dev" + path
    + "?device_id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa&repository_full_name=ordaxsystems%2Fordax-os",
  ));
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { ok: false, error: "product_auth_required" });
  assert.equal(response.headers.get("cache-control"), "no-store");
  const forbidden = await gateway(new Request(
    "https://ordax-mcp.ordaxsystems.workers.dev/v3/owner/project-scope/another",
  ));
  assert.equal(forbidden.status, 404);
});

test("Trusted ingress manifest is the exact route inventory owned by the MCP router", async () => {
  const { isProductTrustedClientPath } = await import("../cloudflare/src/product_mcp_entry.ts");
  const manifest = JSON.parse(await readFile(new URL("../cloudflare/production-foundation.json", import.meta.url),"utf8"));
  const allowed = manifest.mcp_release.trusted_client_ingress;
  const exact = [
    "/v3/product/usage",
    "/v3/product/session",
    "/v3/device/setup",
    "/v3/product/device/presence",
    "/v3/product/device/central-session",
    "/v3/owner/project-scope",
    "/v3/owner/project-onboarding",
    "/v3/owner/project-onboarding/projects",
    "/v3/owner/github/authorization-challenges",
    "/v3/owner/github/authorization-completions",
    "/v3/owner/github/repository-candidates",
    "/v3/owner/github/repository-selections",
    "/v3/owner/central-session-selections",
    "/v3/owner/central-session-targets",
    "/v3/owner/remote-authority",
    "/v3/owner/devices",
    "/v3/owner/remote-grant-groups"
  ];
  assert.deepEqual(allowed.allowed_exact_paths,exact);
  assert.deepEqual(allowed.allowed_path_prefixes,[
    "/v3/device/transport/", "/v3/owner/remote-grant-groups/", "/v3/owner/devices/",
  ]);
  for (const path of exact) assert.equal(isProductTrustedClientPath(path),true,path);
  for (const prefix of allowed.allowed_path_prefixes) {
    assert.equal(isProductTrustedClientPath(prefix + "11111111-1111-4111-8111-111111111111"),true,prefix);
    assert.equal(isProductTrustedClientPath(prefix),false,prefix);
  }
  for (const path of [
    "/mcp","/health","/ready","/v3/product/device/setup",
    "/v3/owner/studio","/v3/owner/devices/all","/v3/owner/unknown",
  ]) assert.equal(isProductTrustedClientPath(path),false,path);
});

test("Owner MCP device inventory is exact on the trusted Runtime ingress and still requires OAuth", async () => {
  const { isProductTrustedClientPath } = await import("../cloudflare/src/product_mcp_entry.ts");
  assert.equal(isProductTrustedClientPath("/v3/owner/devices"), true);
  for (const path of [
    "/v3/owner/devices/", "/v3/owner/devices/another",
    "/v3/owner/studio", "/mcp", "/v3/owner/devices/delete",
  ]) assert.equal(isProductTrustedClientPath(path), false, path);
  const gateway = createCanonicalProductMcpGateway(ENV);
  const url = "https://ordax-mcp.ordaxsystems.workers.dev/v3/owner/devices";
  const response = await gateway(new Request(url));
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { ok: false, error: "product_auth_required" });
  assert.equal(response.headers.get("cache-control"), "no-store");
  const forbidden = await gateway(new Request(url + "/another"));
  assert.equal(forbidden.status, 404);
});

test("MCP discovery advertises core, computer control and promoted safe computer reads", async () => {
  const { handlers, calls } = fakeHandlers();
  const run = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await run(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }));
  const json = await response.json();
  assert.equal(response.status, 200);
  assert.deepEqual(json.result.tools.map((t: any) => t.name), [
    "ordax_session", "ordax_profile", "ordax_targets", "ordax_action_status", "ordax_action_list",
    "app_intelligence_catalog", "app_intelligence_detail",
    "repository_catalog", "handoff_get", "handoff_create",
    "project_inventory", "project_text_read", "project_text_write", "project_text_patch",
    "projects_list", "project_create", "project_import", "project_search", "project_read_batch", "project_health",
    "project_briefing", "continuity_state", "continuity_update",
    "project_preview_status",
    "workspace_file_stat", "workspace_directory_list", "workspace_text_read",
    "workspace_text_write", "workspace_text_patch",
    "workspace_directory_create", "workspace_path_remove", "workspace_path_move",
    "git_status", "git_diff", "git_command",
    "computer_terminal_exec", "terminal_exec",
    "computer_process_status", "computer_process_list", "computer_process_logs",
    "computer_process_start", "computer_process_write_stdin", "computer_process_stop",
    "process_status", "process_list", "process_logs",
    "process_start", "process_write_stdin", "process_stop",
    "browser_status", "browser_list", "browser_tabs", "browser_snapshot", "browser_screenshot",
    "browser_start", "browser_tab_open", "browser_navigate", "browser_click", "browser_type", "browser_stop",
    "computer_windows", "computer_active_window", "computer_screenshot", "computer_screen_info",
    "computer_clipboard_read", "computer_focus_window", "computer_click", "computer_mouse_move",
    "computer_drag", "computer_clipboard_write", "computer_launch_app",
    "computer_scroll", "computer_type", "computer_hotkey",
    "computer_access_status", "usb_list", "usb_inspect", "ordax_intelligence_respond", "ordax_surface_status", "ordax_surface_open", "forge_status", "forge_host_restart", "computer_file_stat", "computer_directory_list", "computer_text_read",
    "computer_text_read_batch", "computer_system_metrics",
    "computer_search", "computer_processes", "computer_terminate_process",
    "computer_transfer_begin", "computer_transfer_chunk", "computer_transfer_status",
    "computer_transfer_commit", "computer_transfer_abort",
    "computer_text_write", "computer_text_patch",
    "computer_directory_create", "computer_path_move", "computer_path_remove",
    "artifacts_list", "artifact_preview", "artifact_local_service_preview",
    "blender_status", "blender_scene_snapshot", "blender_object_inspect",
    "blender_modeling_schema", "blender_start", "blender_transform",
    "blender_create_primitive", "blender_rig_create", "blender_apply_material", "blender_save",
  ]);
  const byName = new Map(json.result.tools.map((tool: any) => [tool.name, tool]));
  for (const name of ["repository_catalog", "handoff_get", "handoff_create",
    "project_briefing", "continuity_state", "continuity_update"]) {
    assert.equal((byName.get(name) as any).inputSchema.required.includes("device_id"), true, name);
  }
  for (const name of ["handoff_get", "handoff_create", "project_briefing",
    "continuity_state", "continuity_update"]) {
    assert.equal((byName.get(name) as any).inputSchema.required.includes("repository_full_name"), true, name);
    assert.equal((byName.get(name) as any).inputSchema.required.includes("project"), false, name);
  }
  assert.equal((byName.get("continuity_update") as any).annotations.readOnlyHint, false);
  assert.equal((byName.get("handoff_create") as any).annotations.readOnlyHint, false);
  assert.deepEqual((byName.get("ordax_intelligence_respond") as any).inputSchema.required,["device_id","prompt"]);
  assert.equal((byName.get("ordax_intelligence_respond") as any).annotations.readOnlyHint,false);
  assert.equal((byName.get("ordax_intelligence_respond") as any).annotations.idempotentHint,false);
  assert.equal((byName.get("ordax_intelligence_respond") as any).annotations.destructiveHint,false);
  assert.equal((byName.get("ordax_surface_status") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("ordax_surface_open") as any).annotations.readOnlyHint, false);
  assert.equal((byName.get("ordax_surface_open") as any).annotations.destructiveHint, false);
  assert.deepEqual((byName.get("ordax_surface_open") as any).inputSchema.required, ["device_id", "appId"]);
  assert.equal((byName.get("computer_windows") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("computer_screenshot") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("computer_screenshot") as any).inputSchema.properties.include_preview.type, "boolean");
  assert.deepEqual((byName.get("computer_screenshot") as any).inputSchema.properties.mode.enum, ["desktop", "active_window", "window"]);
  assert.equal((byName.get("computer_screenshot") as any).inputSchema.properties.handle.pattern, "^0x[0-9A-Fa-f]+$");
  assert.equal((byName.get("computer_screenshot") as any).inputSchema.properties.expected_pid.minimum, 1);
  assert.deepEqual((byName.get("computer_screenshot") as any).inputSchema.required, ["device_id"]);
  assert.equal((byName.get("browser_screenshot") as any).inputSchema.properties.include_preview.type, "boolean");
  assert.equal((byName.get("browser_screenshot") as any).inputSchema.required.includes("project"), true);
  assert.equal((byName.get("computer_clipboard_read") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("computer_text_read") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("computer_text_read_batch") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("computer_system_metrics") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("computer_click") as any).annotations.readOnlyHint, false);
  assert.equal((byName.get("computer_text_write") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_text_patch") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_click") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_focus_window") as any).annotations.destructiveHint, false);
  assert.equal((byName.get("computer_directory_create") as any).annotations.destructiveHint, false);
  assert.equal((byName.get("computer_path_move") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_path_remove") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_clipboard_write") as any).annotations.destructiveHint, false);
  assert.equal((byName.get("computer_terminate_process") as any).annotations.destructiveHint, true);
  for (const name of ["computer_terminal_exec", "terminal_exec"]) {
    const terminal = byName.get(name) as any;
    assert.equal(terminal.inputSchema.properties.timeout_seconds.default, 60);
    assert.match(terminal.description, /60-second default/);
    assert.match(terminal.description, /process_start/);
  }
  for (const name of ["computer_process_start", "process_start"]) {
    assert.match((byName.get(name) as any).description, /supervised (?:device )?process/);
  }
  assert.equal((byName.get("computer_terminal_exec") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_process_start") as any).annotations.destructiveHint, true);
  assert.equal((byName.get("computer_process_status") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("browser_tabs") as any).annotations.readOnlyHint, true);
  assert.equal((byName.get("browser_tab_open") as any).annotations.readOnlyHint, false);
  assert.equal((byName.get("browser_snapshot") as any).inputSchema.properties.tab_id.type, "string");
  assert.equal(calls.session, 1);
  assert.equal(calls.targets, 0);
});

test("MCP terminology keeps account subject, Space, device and Project independently scoped", async () => {
  const { handlers } = fakeHandlers();
  const run = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await run(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }));
  assert.equal(response.status, 200);
  const { result } = await response.json() as any;
  const tools = new Map<string, any>(result.tools.map((tool: any) => [tool.name, tool]));
  const account = tools.get("ordax_profile");
  assert.ok(account);
  assert.match(account.description, /account subject id/i);
  assert.match(account.description, /not an OS Profile, Profile Pack, Space/i);
  assert.equal(account.outputSchema.properties.id.type, "string");
  assert.match(account.outputSchema.properties.id.description, /account subject ID/i);
  // Basic identity/discovery and device observation do not require a Space or Project.
  for (const name of ["ordax_session", "ordax_profile", "ordax_targets", "ordax_action_status", "computer_processes"]) {
    const tool = tools.get(name);
    assert.ok(tool, name);
    assert.equal(tool.inputSchema.required.includes("space_id"), false, name);
    assert.equal(tool.inputSchema.required.includes("project"), false, name);
  }
  assert.match(tools.get("computer_processes").description, /process/i);
  // Native processes and terminal are project-scoped, distinct from computer observation.
  for (const name of ["process_list", "terminal_exec"]) {
    const tool = tools.get(name);
    assert.ok(tool, name);
    assert.ok(tool.inputSchema.required.includes("project"), name);
    assert.equal(tool.inputSchema.required.includes("space_id"), false, name);
    assert.match(tool.inputSchema.properties.project.description, /GitHub owner\/repository/i);
  }
  assert.match(tools.get("terminal_exec").inputSchema.properties.space_id.description, /Omission never bypasses/i);
  const profileResponse = await run(request("ordax_profile"));
  const profileCall = await profileResponse.json() as any;
  assert.equal(profileCall.result.structuredContent.id, "server-subject");
});

test("browser tab tools are listed with project-scoped inputs, not device-scoped shortcuts", async () => {
  const { handlers, calls } = fakeHandlers();
  const run = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await run(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }));
  assert.equal(response.status, 200);
  const payload = await response.json() as any;
  const tools = new Map<string, any>(payload.result.tools.map((tool: any) => [tool.name, tool]));
  for (const action of ["browser_start", "browser_tab_open", "browser_tabs", "browser_snapshot"]) {
    const spec = tools.get(action);
    assert.ok(spec, action);
    assert.ok(spec.inputSchema.required.includes("project"), action);
    assert.ok(spec.inputSchema.required.includes("device_id"), action);
    assert.ok(String(spec.inputSchema.properties.project.description).includes("GitHub owner/repository"));
  }
  assert.equal(tools.get("browser_tab_open").inputSchema.required.includes("session_id"), true);
  assert.equal(tools.get("browser_start").inputSchema.required.includes("resume_session_id"), false);
  assert.ok(String(tools.get("browser_start").inputSchema.properties.resume_session_id.pattern).includes("[0-9a-f]"));
  assert.match(tools.get("browser_start").description, /project-owned/i);
  assert.ok(tools.get("browser_snapshot").inputSchema.properties.tab_id);
  assert.ok(tools.get("browser_click").inputSchema.properties.tab_id);
  assert.equal(tools.get("browser_tabs").annotations.readOnlyHint, true);
  assert.equal(tools.get("browser_tab_open").annotations.readOnlyHint, false);
  assert.equal(calls.targets, 0);
  assert.equal(calls.getAction, 0);
});

test("unknown tools fail with a catalog refresh hint", async () => {
  const { handlers, calls } = fakeHandlers();
  const run = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await run(request("ordax_no_such_tool", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" }));
  assert.equal(response.status, 200);
  const json = await response.json();
  assert.equal(json.error.code, -32601);
  assert.equal(json.error.data.tool, "ordax_no_such_tool");
  assert.equal(json.error.data.surface, "product-mcp-direct");
  assert.match(json.error.data.hint, /refresh the MCP catalog/);
  assert.equal(calls.targets, 0);
  assert.equal(calls.getAction, 0);
});

test("explicit device Space is denied before Owner selection, without a job or challenge (#118)", async () => {
  const { handlers, calls } = fakeHandlers();
  let resolutions = 0;
  let opens = 0;
  const run = createCanonicalProductMcpGateway(ENV, handlers, fetch,
    new Set(["computer_screen_info"]), {
      resolve: async () => {
        resolutions++;
        return { ok: false, error: "central_session_owner_selection_required" };
      },
      open: async () => {
        opens++;
        throw Error("invalid explicit Space must not open Owner selection");
      },
    });
  const device_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  for (const space_id of ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "invalid-space"]) {
    const response = await run(request("computer_screen_info", { device_id, space_id }));
    assert.equal(response.status, 200, "MCP tool failures use JSON-RPC transport 200");
    const payload = await response.json() as any;
    assert.equal(payload.result.isError, true);
    assert.equal(payload.result.structuredContent.error,
      space_id === "invalid-space" ? "space_id_invalid" : "product_device_action_invalid");
  }
  assert.equal(resolutions, 0, "invalid device scope must not resolve a session");
  assert.equal(opens, 0, "invalid device scope must not create Owner consent challenge");
  assert.equal(calls.targets, 0, "invalid device scope must not query grant catalog");
  assert.equal(calls.getAction, 0, "invalid device scope must not read action receipts");

});

test("OAuth-connected MCP device tools do not require a ChatGPT central session marker",async()=>{
  const owner="11111111-1111-4111-8111-111111111111";
  const client="22222222-2222-4222-8222-222222222222";
  let authenticates=0,resolves=0,opens=0;
  const gateway=createCanonicalProductMcpGateway(ENV,fakeHandlers().handlers,fetch,
    PRODUCT_MCP_DIRECT_TOOLS,{
      authenticate:async(candidate,candidateEnv)=>{
        authenticates++;
        assert.equal(candidateEnv,ENV,"device-scoped OAuth authentication must receive the canonical Platform environment");
        assert.equal(candidate.headers.get("authorization"),"Bearer test-product-mcp-token",
          "device-scoped authentication must reuse the original MCP OAuth bearer");
        return {ok:true,ownerUserId:owner,clientId:client,expiresAt:Math.floor(Date.now()/1000)+3600} as any;
      },
      resolve:async()=>{
        resolves++;
        return {ok:false,error:"central_session_marker_required"};
      },
      open:async()=>{opens++;throw new Error("device actions must not open a conversation binding");},
    });
  const req=new Request(MCP_URL,{
    method:"POST",
    headers:{"content-type":"application/json","authorization":"Bearer test-product-mcp-token"},
    body:JSON.stringify({jsonrpc:"2.0",id:7,method:"tools/call",params:{
      name:"computer_terminal_exec",arguments:{
        device_id:"33333333-3333-4333-8333-333333333333",argv:["cmd.exe","/c","ver"],
      },
    }}),
  });
  const response=await gateway(req);
  const payload=await response.json() as any;
  const result=payload.result?.structuredContent ?? payload.error;
  assert.equal(authenticates>0,true);
  assert.equal(resolves,0);
  assert.equal(opens,0);
  assert.notEqual(result?.error,"central_session_marker_required");
});
test("repository catalog uses OAuth app identity and explicit device without central session",async()=>{
  const owner="11111111-1111-4111-8111-111111111111";
  const client="22222222-2222-4222-8222-222222222222";
  const device="33333333-3333-4333-8333-333333333333";
  let resolves=0,opens=0;
  const gateway=createCanonicalProductMcpGateway(ENV,fakeHandlers().handlers,fetch,
    PRODUCT_MCP_DIRECT_TOOLS,{
      authenticate:async(candidate,candidateEnv)=>{
        assert.equal(candidateEnv,ENV,"repository catalog authentication must receive the canonical Platform environment");
        assert.equal(candidate.headers.get("authorization"),"Bearer test-product-mcp-token");
        return {ok:true,ownerUserId:owner,clientId:client,
          expiresAt:Math.floor(Date.now()/1000)+3600} as any;
      },
      resolve:async()=>{resolves++;return {ok:false,error:"central_session_marker_required"};},
      open:async()=>{opens++;throw new Error("repository catalog must not open a conversation binding");},
    });
  const response=await gateway(request("repository_catalog",{device_id:device},true));
  const payload=await response.json() as any;
  assert.equal(resolves,0);
  assert.equal(opens,0);
  assert.notEqual(payload.result?.structuredContent?.error,"central_session_marker_required");
});
test("projects list uses OAuth app identity and explicit device without central session",async()=>{
  const owner="11111111-1111-4111-8111-111111111111";
  const client="22222222-2222-4222-8222-222222222222";
  const device="33333333-3333-4333-8333-333333333333";
  let resolves=0,opens=0;
  const gateway=createCanonicalProductMcpGateway(ENV,fakeHandlers().handlers,fetch,
    PRODUCT_MCP_DIRECT_TOOLS,{
      authenticate:async(candidate,candidateEnv)=>{
        assert.equal(candidateEnv,ENV,"projects list authentication must receive the canonical Platform environment");
        assert.equal(candidate.headers.get("authorization"),"Bearer <redacted>");
        return {ok:true,ownerUserId:owner,clientId:client,
          expiresAt:Math.floor(Date.now()/1000)+3600} as any;
      },
      resolve:async()=>{resolves++;return {ok:false,error:"central_session_marker_required"};},
      open:async()=>{opens++;throw new Error("projects list must not open a conversation binding");},
    });
  const response=await gateway(request("projects_list",{device_id:device},true));
  const payload=await response.json() as any;
  assert.equal(resolves,0);
  assert.equal(opens,0);
  assert.notEqual(payload.result?.structuredContent?.error,"central_session_marker_required");
});
test("project create routes to the device-scoped admin handler without central session",async()=>{
  const owner="11111111-1111-4111-8111-111111111111";
  const client="22222222-2222-4222-8222-222222222222";
  const device="33333333-3333-4333-8333-333333333333";
  let resolves=0,opens=0;
  const gateway=createCanonicalProductMcpGateway(ENV,fakeHandlers().handlers,fetch,
    PRODUCT_MCP_DIRECT_TOOLS,{
      authenticate:async(candidate,candidateEnv)=>{
        assert.equal(candidateEnv,ENV,"project admin authentication must receive the canonical Platform environment");
        assert.equal(candidate.headers.get("authorization"),"Bearer <redacted>");
        return {ok:true,ownerUserId:owner,clientId:client,
          expiresAt:Math.floor(Date.now()/1000)+3600} as any;
      },
      resolve:async()=>{resolves++;return {ok:false,error:"central_session_marker_required"};},
      open:async()=>{opens++;throw new Error("project admin must not open a conversation binding");},
    });
  const response=await gateway(request("project_create",{device_id:device,slug:"demo"},true));
  const payload=await response.json() as any;
  assert.equal(resolves,0);
  assert.equal(opens,0);
  assert.notEqual(payload.result?.structuredContent?.error,"central_session_marker_required");
});
test("device tools fail closed without an authenticated OAuth client", async () => {
  const { handlers } = fakeHandlers();
  const run = createCanonicalProductMcpGateway(ENV, handlers);
  for (const [tool, args] of [
    ["computer_windows", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" }],
    ["computer_click", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", x: 10, y: 20 }],
    ["computer_text_read", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", path: "C:\\work\\x.txt" }],
    ["computer_text_write", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", path: "/allowed/demo.txt", content: "a", create: true }],
    ["computer_text_patch", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", path: "/allowed/demo.txt", expected_sha256: "a".repeat(64), replacements: [{ old: "a", new: "b" }] }],
    ["computer_clipboard_read", { device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" }],
  ] as const) {
    const response = await run(request(tool, args));
    assert.equal(response.status, 200);
    const json = await response.json();
    assert.equal(json.result.isError, true);
    assert.equal(json.result.structuredContent.error, "product_auth_required");
  }
});

test("reading authorized targets requires the same session but never invents devices", async () => {
  const { handlers, calls } = fakeHandlers();
  const run = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await run(request("ordax_targets"));
  const json = await response.json();
  assert.deepEqual(json.result.structuredContent, { ok: true, targets: [] });
  assert.equal(calls.session, 1);
  assert.equal(calls.targets, 1);
});

test("targets reports safe upstream failure reasons rather than hiding actionable grant errors", async () => {
  for (const [status, upstream, expected] of [
    [403, "product_mcp_oauth_consent_required", "product_mcp_oauth_consent_required"],
    [403, "product_target_discovery_grant_failed", "product_target_discovery_grant_failed"],
    [503, "product_targets_unavailable", "product_targets_unavailable"],
    [502, "product_postgres_invalid_response", "product_postgres_invalid_response"],
    [500, "private:postgres-exception/password", "targets_unavailable"],
  ] as const) {
    const { handlers } = fakeHandlers();
    handlers.targets = async () => Response.json(
      { ok: false, error: upstream, internal_detail: "do-not-expose" }, { status },
    );
    const response = await createCanonicalProductMcpGateway(ENV, handlers)(request("ordax_targets"));
    const json = await response.json() as any;
    assert.equal(response.status, 200);
    assert.equal(json.result.isError, true);
    assert.deepEqual(json.result.structuredContent, { ok: false, error: expected });
    assert.ok(!JSON.stringify(json).includes("do-not-expose"));
  }
});

test("unconfigured and unauthenticated clients fail closed, no legacy routes exposed", async () => {
  const gateway = createCanonicalProductMcpGateway({});
  const response = await gateway(request("ordax_targets"));
  assert.equal(response.status, 503);
  const metadata = await gateway(new Request("https://canary.example/.well-known/oauth-protected-resource"));
  assert.equal(metadata.status, 503);
  for (const [method, path] of [
    ["POST", "/v3/product/actions"], ["GET", "/v3/product/targets"],
    ["GET", "/v3/device/ws"], ["POST", "/v3/jobs"], ["POST", "/v3/devices"],
  ]) {
    const answer = await gateway(new Request("https://canary.example" + path, { method }));
    assert.equal(answer.status, 404, path);
  }
});

test("session reports the expanded canonical computer tool count", async () => {
  const { handlers } = fakeHandlers();
  const gateway = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await gateway(request("ordax_session"));
  const json = await response.json();
  assert.equal(response.status, 200);
  assert.equal(json.result.structuredContent.ok, true);
  assert.equal(json.result.structuredContent.authenticated, true);
  assert.equal(json.result.structuredContent.mcp_tool_count, PRODUCT_MCP_DIRECT_TOOLS.size);
  assert.match(json.result.structuredContent.mcp_tool_surface_revision, /^catalog-v1-[0-9a-f]{64}$/);
  // The authenticated diagnostics must reflect tools/list, not a parallel
  // hand-maintained inventory that can drift when actions are introduced.
  const listing = await gateway(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  }));
  const listed = await listing.json() as any;
  const names = listed.result.tools.map((tool: { name: string }) => tool.name);
  assert.deepEqual(json.result.structuredContent.mcp_tool_names, names);
  assert.equal(new Set(names).size, names.length);
  for (const tool of ["computer_transfer_begin", "computer_transfer_chunk", "computer_transfer_status",
    "computer_transfer_commit", "computer_transfer_abort"]) {
    assert.ok(names.includes(tool), tool);
  }
  assert.ok(names.includes("project_create"));
});

test("Forge MCP publishes continuous improvement guidance and the vendor-neutral Forge App projection boundary", async () => {
  const { handlers } = fakeHandlers();
  const gateway = createCanonicalProductMcpGateway(ENV, handlers);
  const session = await gateway(request("ordax_session"));
  const payload = await session.json() as any;
  const protocol = payload.result?.structuredContent?.operational_protocol;
  assert.equal(protocol?.revision, "ordax.mcp.operational-protocol/6");
  assert.equal(protocol?.guidance_only, true);
  const rules = new Map((protocol?.rules ?? []).map((rule: any) => [rule.id, rule.text]));
  const evolution = String(rules.get("continuous_evolution") ?? "");
  assert.match(evolution, /standing responsibility of every AI/i);
  assert.match(evolution, /evidence-backed opportunities/i);
  assert.match(evolution, /low-risk, reversible improvements/i);
  assert.match(evolution, /actual owner approval and existing gates/i);
  assert.match(evolution, /must not be delegated to the user/i);
  const boundaries = String(rules.get("boundaries") ?? "");
  assert.doesNotMatch(boundaries, /ADR-033/);
  assert.match(boundaries, /single public MCP entry for any signed Product MCP client/);
  assert.match(boundaries, /never register a second public Forge MCP endpoint/i);
  assert.match(boundaries, /live Forge App-owned typed tool catalog/);
  assert.match(boundaries, /Platform owns the public MCP protocol/);
  assert.match(boundaries, /Forge App owns the Forge product/);
  assert.match(boundaries, /Runtime owns local device execution/);
  assert.match(boundaries, /do not duplicate them in Runtime SQLite/i);
  assert.doesNotMatch(boundaries, /Forge product work belongs to the independent Forge MCP/i);

  const initialized = await gateway(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "initialize" }),
  }));
  const hello = await initialized.json() as any;
  assert.match(hello.result.instructions, /Continuous improvement is a standing responsibility of every AI using Forge MCP/);
  assert.match(hello.result.instructions, /single public MCP entry/);
});

test("ordax_session returns OAuth identity without opening a conversation binding",async()=>{
  const {handlers}=fakeHandlers();
  let resolves=0,opens=0;
  const gateway=createCanonicalProductMcpGateway(ENV,handlers,fetch,PRODUCT_MCP_DIRECT_TOOLS,{
    resolve:async()=>{resolves++;return {ok:false,error:"central_session_marker_required"};},
    open:async()=>{opens++;throw new Error("ordax_session must not open an Owner challenge");},
  });
  const response=await gateway(request("ordax_session"));
  const payload=await response.json() as any;
  assert.equal(payload.result?.structuredContent?.ok,true);
  assert.doesNotMatch(JSON.stringify(payload),/challenge_id|owner_selection|device_binding|central_session_marker_required/);
  assert.equal(resolves,0);
  assert.equal(opens,0);
});
test("session never invents Device authority when canonical binding is unresolved", async () => {
  const { handlers } = fakeHandlers();
  const gateway = createCanonicalProductMcpGateway(
    ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {
      open: async () => Response.json({ ok: true, status: "awaiting_owner" }, { status: 202 }),
      resolve: async () => ({ ok: false as const, error: "central_session_unbound" }),
    },
  );
  const response = await gateway(request("ordax_session"));
  const json = await response.json() as any;
  assert.equal(json.result.structuredContent.authenticated, true);
  assert.equal("device_binding" in json.result.structuredContent, false);
  assert.equal("owner_selection" in json.result.structuredContent, false);
});

test("project tool Owner-selection denial carries the challenge_id in the tool result", async () => {
  const { handlers } = fakeHandlers();
  const challenge = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const gateway = createCanonicalProductMcpGateway(ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {
    authenticate: async () => ({ ok: true, ownerUserId: "11111111-1111-4111-8111-111111111111",
      clientId: "22222222-2222-4222-8222-222222222222",
      expiresAt: Math.floor(Date.now() / 1000) + 3600 } as any),
    resolve: async () => ({ ok: false as const, error: "central_session_unbound" }),
    open: async () => Response.json({ ok: true, status: "awaiting_owner", challenge_id: challenge,
      expires_at: new Date(Date.now() + 300000).toISOString() }, { status: 202 }),
  });
  const response = await gateway(request("blender_status",
    { device_id: "33333333-3333-4333-8333-333333333333" }, true));
  const payload = await response.json() as any;
  const result = payload.result?.structuredContent;
  assert.equal(result?.error, "central_session_owner_selection_required");
  assert.equal(result?.challenge_id, challenge);
  assert.equal(result?.action_dispatched, false);
  assert.equal(result?.owner_confirmation_required, true);
});

test("restricted MCP projection reports only allowed names in session diagnostics", async () => {
  const { handlers } = fakeHandlers();
  const allowed = new Set(["ordax_session", "ordax_targets"]);
  const gateway = createCanonicalProductMcpGateway(ENV, handlers, fetch, allowed);
  const response = await gateway(request("ordax_session"));
  const json = await response.json() as any;
  assert.deepEqual(json.result.structuredContent.mcp_tool_names, ["ordax_session", "ordax_targets"]);
  assert.equal(json.result.structuredContent.mcp_tool_count, 2);
  assert.equal(json.result.structuredContent.mcp_tool_names.includes("computer_transfer_commit"), false);
});

test("advertised MCP projection includes device terminal and supervised processes", async () => {
  const { handlers } = fakeHandlers();
  const gateway = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await gateway(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }));
  assert.equal(response.status, 200);
  const payload = await response.json();
  const names = new Set(payload.result.tools.map((tool: { name: string }) => tool.name));
  assert.equal(names.size, PRODUCT_MCP_DIRECT_TOOLS.size);
  for (const name of [
    "computer_terminal_exec",
    "computer_process_start", "computer_process_status", "computer_process_list",
    "computer_process_logs", "computer_process_write_stdin", "computer_process_stop",
    "blender_status", "blender_scene_snapshot", "blender_object_inspect",
    "blender_modeling_schema", "blender_start", "blender_transform",
    "blender_create_primitive", "blender_rig_create", "blender_apply_material", "blender_save",
    "project_text_read", "workspace_directory_list", "git_status",
    "app_intelligence_catalog", "projects_list", "project_create",
  ]) {
    assert.equal(names.has(name), true, name);
  }
  assert.equal(names.has("project_create"), true);
  assert.equal(names.has("blender_run_script"), false);
  const rig = payload.result.tools.find((tool: { name: string }) => tool.name === "blender_rig_create");
  assert.equal(rig?.inputSchema.properties.project.pattern, "^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$");
  assert.equal(rig?.inputSchema.required.includes("project"), false);
});

test("MCP initialize identifies the official Forge MCP and never an obsolete Studio or Control Plane service", async () => {
  const { handlers } = fakeHandlers();
  const gateway = createCanonicalProductMcpGateway(ENV, handlers);
  const response = await gateway(new Request(MCP_URL, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
  }));
  const json = await response.json();
  assert.equal(json.result.serverInfo.name, "Forge MCP");
  assert.equal(json.result.serverInfo.version, "0.5.1");
  assert.match(json.result.instructions, /Forge MCP/);
  assert.doesNotMatch(json.result.instructions, /OrdaX MCP|OrdaX Platform MCP/);
  assert.doesNotMatch(json.result.instructions, /Use ORDAX Studio only/);
});

test("attested session recovery auto-opens once and waits only for Runtime proof", async () => {
  let checks = 0, opens = 0, waits = 0;
  const resolved = await resolveOrBootstrapAttestedSession(request("computer_access_status"), ENV, {
    resolve: async () => {
      checks++;
      return checks < 3 ? { ok: false, error: "central_session_unbound" }
        : { ok: true, ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            clientId: "product-client-123", deviceId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" };
    },
    open: async () => { opens++; return Response.json({ ok: true, status: "pending" }, { status: 202 }); },
    wait: async (milliseconds) => { assert.equal(milliseconds, 2000); waits++; },
  });
  assert.equal(resolved.ok, true);
  assert.equal(checks, 3);
  assert.equal(opens, 1);
  assert.equal(waits, 2);
});

test("native twenty-second heartbeat confirmation succeeds without a manual session call", async () => {
  let checks = 0, opens = 0, waitedMs = 0;
  const confirmed = await resolveOrBootstrapAttestedSession(request("computer_text_read"), ENV, {
    resolve: async () => {
      checks++;
      return waitedMs < 24000 ? { ok: false, error: "central_session_unbound" }
        : { ok: true, ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            clientId: "product-client-123", deviceId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" };
    },
    open: async () => { opens++; return Response.json({ ok: true, status: "pending" }, { status: 202 }); },
    wait: async (milliseconds) => { assert.ok([2000, 4000].includes(milliseconds)); waitedMs += milliseconds; },
  });
  assert.equal(confirmed.ok, true);
  assert.equal(waitedMs, 24000, "covers the actual 20s heartbeat plus confirmation latency");
  assert.equal(checks, 9, "8 recovery SQL resolves rather than 12 at 24 seconds");
  assert.equal(opens, 1, "never duplicates the device challenge");
});

test("bound-open race still requires canonical SQL confirmation, never trusts a response hint", async () => {
  let checks = 0, waits = 0;
  const confirmed = await resolveOrBootstrapAttestedSession(request("computer_windows"), ENV, {
    resolve: async () => {
      checks++;
      return checks === 1 ? { ok: false, error: "central_session_unbound" }
        : { ok: true, ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            clientId: "product-client-123", deviceId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" };
    },
    open: async () => Response.json({ ok: true, status: "bound",
      device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" }),
    wait: async () => { waits++; },
  });
  assert.equal(confirmed.ok, true);
  assert.equal(checks, 2);
  assert.equal(waits, 0, "already-confirmed binding has no artificial polling delay");

  let failures = 0;
  const denied = await resolveOrBootstrapAttestedSession(request("computer_windows"), ENV, {
    resolve: async () => { failures++; return { ok: false, error: "central_session_unbound" }; },
    open: async () => Response.json({ ok: true, status: "bound",
      device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" }),
    wait: async () => {},
  });
  assert.equal(denied.ok, false);
  assert.equal(denied.error, "central_session_pending");
  assert.equal(failures, 12, "opening a bound ticket is never sufficient to authorize a device");
});

test("session recovery conserves SQL reads across a full 32-second pending window", async () => {
  let checks = 0, elapsed = 0;
  const intervals: number[] = [];
  const result = await resolveOrBootstrapAttestedSession(request("computer_windows"), ENV, {
    resolve: async () => {
      checks++;
      return { ok: false as const, error: "central_session_unbound" };
    },
    open: async () => Response.json({ ok: true, status: "pending" }, { status: 202 }),
    wait: async (milliseconds) => { elapsed += milliseconds; intervals.push(milliseconds); },
  });
  assert.deepEqual(result, { ok: false, error: "central_session_pending" });
  assert.equal(elapsed, 32000, "preserves the original attestation window");
  assert.deepEqual(intervals, [2000, 2000, 2000, 2000, 4000, 4000, 4000, 4000, 4000, 4000]);
  assert.equal(checks, 11, "10 recovery SQL reads instead of 16, plus initial read");
});

test("attested recovery never retries revoked, missing-marker or rejected challenges", async () => {
  for (const error of ["central_session_marker_required", "central_session_revoked", "central_session_invalid"]) {
    let opens = 0;
    const result = await resolveOrBootstrapAttestedSession(request("computer_access_status"), ENV, {
      resolve: async () => ({ ok: false, error }),
      open: async () => { opens++; return Response.json({ ok: true }); },
      wait: async () => { throw new Error("must_not_wait"); },
    });
    assert.equal(result.ok, false);
    assert.equal(result.error, error);
    assert.equal(opens, 0);
  }
  let retries = 0;
  const denied = await resolveOrBootstrapAttestedSession(request("computer_access_status"), ENV, {
    resolve: async () => { retries++; return { ok: false, error: "central_session_unbound" }; },
    open: async () => Response.json({ ok: false, error: "central_device_target_missing" }, { status: 403 }),
    wait: async () => { throw new Error("must_not_wait"); },
  });
  assert.equal(denied.ok, false);
  assert.equal(denied.error, "central_device_target_missing");
  assert.equal(retries, 1);
});

test("first device operation accepts native five-second cadence without the legacy long wait", async () => {
  let checks = 0, opens = 0, waits = 0;
  const confirmed = await resolveOrBootstrapAttestedSession(request("computer_directory_list"), ENV, {
    resolve: async () => {
      checks++;
      return checks < 4 ? { ok: false, error: "central_session_unbound" } :
        { ok: true, ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          clientId: "product-client-123", deviceId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd" };
    },
    open: async () => { opens++; return Response.json({ ok: true, status: "pending" }, { status: 202 }); },
    wait: async (milliseconds) => { assert.equal(milliseconds, 2000); waits++; },
  });
  assert.equal(confirmed.ok, true);
  assert.equal(opens, 1);
  assert.equal(waits, 3);
  assert.equal(checks, 4);
});


test("published MCP Worker passes request-owned waitUntil to both attested action handlers", async () => {
  const source = await readFile(new URL("../cloudflare/src/product_mcp_entry.ts", import.meta.url), "utf8");
  assert.match(source, /scheduleWake: \(wake: Promise<void>\) => context\.waitUntil\(wake\)/);
  assert.match(source, /createAttestedProjectActionHandler\(env, trusted, wakeDependencies\)/);
  assert.match(source, /createAttestedDeviceActionHandler\(env, trusted, wakeDependencies\)/);
  assert.match(source, /createCanonicalProductMcpGateway\(env\)\(request, context\)/);
  assert.doesNotMatch(source, /void notifyProductDeviceWake\(/);
});


test("Owner Project binding intent is a trusted Product path but remains default-off in release config", async () => {
  const { isProductTrustedClientPath } = await import("../cloudflare/src/product_mcp_entry.ts");
  const exact = "/v3/owner/project-onboarding/device-binding-intents";
  assert.equal(isProductTrustedClientPath(exact), true);
  for (const lookalike of [
    exact + "/extra",
    "/v3/owner/project-onboarding/device-binding-intent",
    "/v3/owner/device-binding-intents",
  ]) assert.equal(isProductTrustedClientPath(lookalike), false, lookalike);

  const source = await readFile(
    new URL("../cloudflare/src/product_mcp_entry.ts", import.meta.url), "utf8",
  );
  const release = await readFile(
    new URL("../cloudflare/wrangler.mcp.toml", import.meta.url), "utf8",
  );
  assert.match(source, /PRODUCT_OWNER_PROJECT_DEVICE_BINDING_INTENTS_PATH/);
  assert.match(source, /handleProductOwnerProjectOnboarding\(request, env\)/);
  assert.doesNotMatch(release, /OWNER_PROJECT_DEVICE_BINDING_ENABLED\s*=/,
    "merging source must not activate Project binding before Runtime attestation");
});


test("one Forge MCP discovery merges Forge App tools without name collisions", async () => {
  const { handlers } = fakeHandlers();
  const forgeCalls: string[] = [];
  const forgeGateway = async (request: Request) => {
    const body = await request.json() as any;
    forgeCalls.push(body.method);
    if (body.method === "tools/list") {
      return Response.json({ jsonrpc: "2.0", id: body.id, result: { tools: [
        { name: "forge_connection_status" },
        { name: "forge_app_status" },
      ] } });
    }
    return Response.json({ jsonrpc: "2.0", id: body.id,
      error: { code: -32601, message: "Method not found" } });
  };
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined, forgeGateway,
  );
  const response = await gateway(new Request("https://mcp.ordax.com.br/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 41, method: "tools/list" }),
  }));
  assert.equal(response.status, 200);
  const payload = await response.json() as any;
  const names = payload.result.tools.map((tool: any) => tool.name);
  assert.ok(names.includes("forge_status"), "retain the OrdaX Runtime status tool");
  assert.ok(names.includes("forge_app_status"), "expose Forge App status under its unique name");
  assert.ok(names.includes("forge_connection_status"));
  assert.equal(new Set(names).size, names.length, "combined MCP catalog must be unique");
  assert.deepEqual(forgeCalls, ["tools/list"]);
});

test("Forge tool calls and native executor routes enter through the canonical Forge MCP host", async () => {
  const { handlers, calls } = fakeHandlers();
  const paths: string[] = [];
  const forgeGateway = async (request: Request) => {
    const url = new URL(request.url);
    paths.push(url.pathname);
    const body = request.method === "POST" && url.pathname === "/mcp"
      ? await request.json() as any : null;
    return Response.json(body ? { jsonrpc: "2.0", id: body.id,
      result: { structuredContent: { routed: "forge", tool: body.params?.name } } } : { ok: true });
  };
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined, forgeGateway,
  );
  const toolCall = await gateway(new Request("https://mcp.ordax.com.br/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 42, method: "tools/call",
      params: { name: "forge_projects_list", arguments: {} } }),
  }));
  const toolPayload = await toolCall.json() as any;
  assert.deepEqual(toolPayload.result.structuredContent,
    { routed: "forge", tool: "forge_projects_list" });
  assert.equal(paths[0], "/mcp");
  assert.equal(calls.session, 0, "Forge calls must not be mistaken for OrdaX Runtime tools");

  const native = await gateway(new Request("https://mcp.ordax.com.br/v1/forge/instance/register", {
    method: "POST", headers: { "content-type": "application/json" }, body: "{}",
  }));
  assert.equal(native.status, 200);
  assert.equal(paths[1], "/v1/forge/instance/register");
});

test("retired Forge hostname is not routed and workers.dev cannot expose native Forge routes", async () => {
  const { handlers } = fakeHandlers();
  let routed = 0;
  const forgeGateway = async () => { routed++; return Response.json({ ok: true }); };
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined, forgeGateway,
  );
  const retired = await gateway(new Request("https://forge-mcp.ordax.com.br/v1/forge/instance/register", {
    method: "POST", headers: { "content-type": "application/json" }, body: "{}",
  }));
  assert.equal(retired.status, 404);
  const workersDev = await gateway(new Request(
    "https://ordax-mcp.ordaxsystems.workers.dev/v1/forge/instance/register",
    { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
  ));
  assert.equal(workersDev.status, 404);
  assert.equal(routed, 0);
});


test("Forge discovery stays absent when the Forge RPC transport is not configured", async () => {
  const { handlers } = fakeHandlers();
  let routed = 0;
  const gateway = createCanonicalProductMcpGateway(
    ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined,
    async () => { routed++; return Response.json({ jsonrpc: "2.0", id: 44, result: { tools: [] } }); },
  );
  const response = await gateway(new Request("https://mcp.ordax.com.br/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 44, method: "tools/list" }),
  }));
  assert.equal(response.status, 200);
  assert.equal(routed, 0);
  const payload = await response.json() as any;
  assert.ok(Array.isArray(payload.result.tools));
});

test("Forge tool execution fails closed when the Forge RPC transport is not configured", async () => {
  const { handlers } = fakeHandlers();
  let routed = 0;
  const gateway = createCanonicalProductMcpGateway(
    ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined,
    async () => { routed++; return Response.json({ ok: true }); },
  );
  const response = await gateway(new Request("https://mcp.ordax.com.br/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 45, method: "tools/call",
      params: { name: "forge_projects_list", arguments: {} } }),
  }));
  assert.equal(response.status, 503);
  assert.equal(routed, 0);
});


test("Forge App private API is served only through canonical Forge MCP hostname", async () => {
  const { handlers } = fakeHandlers();
  const paths: string[] = [];
  const forgeGateway = async (request: Request) => {
    paths.push(new URL(request.url).pathname);
    return Response.json({ ok: true });
  };
  const gateway = createCanonicalProductMcpGateway(
    FORGE_ENV, handlers, fetch, PRODUCT_MCP_DIRECT_TOOLS, {}, undefined, forgeGateway,
  );
  const native = await gateway(new Request(
    "https://mcp.ordax.com.br/v1/forge/instance/presence",
    { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
  ));
  assert.equal(native.status, 200);
  assert.deepEqual(paths, ["/v1/forge/instance/presence"]);

  const retired = await gateway(new Request(
    "https://forge-mcp.ordax.com.br/v1/forge/instance/presence",
    { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
  ));
  assert.equal(retired.status, 404);
  assert.deepEqual(paths, ["/v1/forge/instance/presence"]);
});
