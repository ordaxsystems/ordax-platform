import assert from "node:assert/strict";
import test from "node:test";
import {
  catalogAllowsAttestedDeviceAction,
  desktopSessionAllowsDeviceAction,
  createAttestedDeviceActionHandler,
  validAttestedDeviceActionArguments,
} from "../cloudflare/src/product_mcp_attested_device_action.ts";

const OWNER = "11111111-1111-4111-8111-111111111111";
const DEVICE = "22222222-2222-4222-8222-222222222222";
const REQUEST = "33333333-3333-4333-8333-333333333333";
const EFFECT = "44444444-4444-4444-8444-444444444444";
const OPERATION = "55555555-5555-4555-8555-555555555555";
const CLIENT = "chatgpt-product-mcp";
const ENV = Object.freeze({});
const TRUSTED = Object.freeze({ ownerUserId: OWNER, clientId: CLIENT, deviceId: DEVICE });

function actionRequest(
  action: string,
  args: Record<string, unknown> = {},
  deviceId = DEVICE,
  spaceId: string | null = null,
) {
  return new Request("https://mcp.example/v3/product/actions", {
    method: "POST",
    headers: { authorization: "Bearer test", "content-type": "application/json" },
    body: JSON.stringify({
      device_id: deviceId,
      space_id: spaceId,
      action,
      project: null,
      arguments: args,
    }),
  });
}

function grantGroup(
  profile_key: string,
  capability: string,
  access_mode: "read" | "write",
) {
  return {
    profile_key,
    space_id: null,
    project_id: null,
    valid_until: null,
    capabilities: [{ capability, access_mode }],
  };
}

function catalog(...groups: Array<Record<string, unknown>>) {
  return {
    ok: true,
    targets: [{ device_id: DEVICE, grant_groups: groups }],
  };
}

const identity = async () => ({
  ok: true as const,
  ownerUserId: OWNER,
  clientKind: "product-mcp" as const,
  clientId: CLIENT,
  expiresAt: 2_000_000_000,
});

test("explicit Space action requires the exact Space-scoped grant and preserves Space through enqueue", async () => {
  const SPACE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const OTHER_SPACE = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const action = "computer.screen_info";
  const spaceGrant = {
    profile_key: "computer-observe",
    scope_kind: "space",
    space_id: SPACE,
    project_id: null,
    valid_until: null,
    capabilities: [{ capability: action, access_mode: "read" }],
  };
  assert.equal(catalogAllowsAttestedDeviceAction(catalog(spaceGrant), DEVICE, action, SPACE), true);
  assert.equal(catalogAllowsAttestedDeviceAction(catalog(spaceGrant), DEVICE, action, OTHER_SPACE), false);
  assert.equal(catalogAllowsAttestedDeviceAction(catalog(grantGroup("computer-observe", action, "read")), DEVICE, action, SPACE), false);

  let calls = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(spaceGrant),
    enqueue: async (_env, input) => {
      calls++;
      assert.equal(input.spaceId, SPACE);
      assert.equal(input.projectId, null);
      assert.equal(input.deviceId, DEVICE);
      assert.equal(input.capability, action);
      assert.equal(input.accessMode, "read");
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await handler(actionRequest(action, {}, DEVICE, SPACE))).status, 202);
  assert.equal(calls, 1);

  const globalGrant = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-observe", action, "read")),
    enqueue: async () => { throw Error("global device grant must not authorize explicit Space"); },
  });
  assert.equal((await globalGrant(actionRequest(action, {}, DEVICE, SPACE))).status, 403);

  const connectedOnly = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => ({
      ok: true,
      targets: [{ device_id: DEVICE, client_connected: true, grant_groups: [] }],
    }),
    enqueue: async () => { throw Error("connected OAuth consent must not authorize explicit Space"); },
  });
  assert.equal((await connectedOnly(actionRequest(action, {}, DEVICE, SPACE))).status, 403);
});

test("Native Aura consultation uses only an exact dedicated Owner grant and prompt envelope", async () => {
  const action="ordax.intelligence.respond";
  const args={prompt:"Estado atual",intent:"summarize",maxTokens:512};
  assert.equal(validAttestedDeviceActionArguments(action,args),true);
  for(const invalid of [
    {},{prompt:""},{prompt:"x".repeat(32001)},{prompt:"ask",modelId:"untrusted"},
    {prompt:"ask",context:[]},{prompt:"ask",subjectId:OWNER},{prompt:"ask",spaceId:DEVICE},
    {prompt:"ask",provider:"external"},{prompt:"ask",intent:"execute"},
    {prompt:"ask",maxTokens:0},{prompt:"ask",maxTokens:2049},
  ])assert.equal(validAttestedDeviceActionArguments(action,invalid),false,JSON.stringify(invalid).slice(0,100));
  let count=0;
  const handler=createAttestedDeviceActionHandler(ENV,TRUSTED,{
    authenticate:identity,
    listTargets:async()=>catalog(grantGroup("ordax-intelligence-consult",action,"read")),
    enqueue:async(_env,input)=>{
      count++;
      assert.equal(input.capability,action);
      assert.equal(input.accessMode,"read");
      assert.equal(input.projectId,null);
      assert.deepEqual(input.payload,args);
      return {ok:true,replayed:false,request_id:REQUEST,effect_id:EFFECT,status:"queued"};
    },
  });
  assert.equal((await handler(actionRequest(action,args))).status,202);
  assert.equal(count,1);
  for(const name of ["full-computer-control","ordax-surface-control","app-intelligence-read"]){
    const denied=createAttestedDeviceActionHandler(ENV,TRUSTED,{
      authenticate:identity,
      listTargets:async()=>catalog(grantGroup(name,action,"read")),
      enqueue:async()=>{throw Error("A grant from another authority must never run Aura")},
    });
    const response=await denied(actionRequest(action,args));
    assert.equal(response.status,403,name);
    assert.deepEqual(await response.json(),{ok:false,error:"product_grant_not_resolved",
      required_profile:"ordax-intelligence-consult",
      owner_action:"authorize_in_ordax_owner_permissions",action_dispatched:false});
  }
});

test("device process lifecycle validates payload and grant scope independently", async () => {
  const proc = "66666666-6666-4666-8666-666666666666";
  const cases: Array<[string, Record<string, unknown>, "read" | "write"]> = [
    ["computer.process_start", { argv: ["node", "--version"] }, "write"],
    ["computer.process_status", { process_id: proc }, "read"],
    ["computer.process_list", {}, "read"],
    ["computer.process_logs", { process_id: proc, max_bytes: 4096 }, "read"],
    ["computer.process_write_stdin", { process_id: proc, text: "hello", newline: true }, "write"],
    ["computer.process_stop", { process_id: proc }, "write"],
  ];
  for (const [action, args, mode] of cases) {
    assert.equal(validAttestedDeviceActionArguments(action, args), true, action);
    let calls = 0;
    const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup("device-native-process", action, mode)),
      enqueue: async (_env, input) => {
        calls++;
        assert.equal(input.capability, action);
        assert.equal(input.projectId, null);
        assert.equal(input.accessMode, mode);
        return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
      },
    });
    assert.equal((await handler(actionRequest(action, args))).status, 202, action);
    assert.equal(calls, 1);
    const wrong = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup("computer-process-control", action, mode)),
      enqueue: async () => { throw Error("wrong profile must not enqueue"); },
    });
    assert.equal((await wrong(actionRequest(action, args))).status, 403, action);
  }

  const bad: Array<[string, Record<string, unknown>]> = [
    ["computer.process_start", { argv: [] }],
    ["computer.process_start", { argv: ["node"], project: "made-up" }],
    ["computer.process_start", { argv: ["node"], wait_seconds: 20 }],
    ["computer.process_list", { project: "fake" }],
    ["computer.process_status", { process_id: "../escape" }],
    ["computer.process_logs", { process_id: proc, max_bytes: 99999999 }],
    ["computer.process_write_stdin", { process_id: proc, text: "A".repeat(66000) }],
    ["computer.process_stop", { process_id: "" }],
  ];
  for (const [action, args] of bad) {
    assert.equal(validAttestedDeviceActionArguments(action, args), false, action);
  }
});

test("device terminal requires its own Owner grant and no project binding", async () => {
  assert.equal(validAttestedDeviceActionArguments("computer.terminal_exec", {
    argv: ["node", "--version"], cwd: "C:\\\\projects", timeout_seconds: 30,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.terminal_exec", {
    argv: ["node"], command: "echo unsafe", shell: true,
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.terminal_exec", {
    argv: [], timeout_seconds: 0,
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.terminal_exec", {
    command: "echo ok", shell: true,
  }), true);
  let calls = 0;
  const args = { argv: ["node", "--version"] };
  const granted = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("device-native-terminal", "computer.terminal_exec", "write")),
    enqueue: async (_env, input) => {
      calls += 1;
      assert.equal(input.capability, "computer.terminal_exec");
      assert.equal(input.projectId, null);
      assert.equal(input.accessMode, "write");
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await granted(actionRequest("computer.terminal_exec", args))).status, 202);
  assert.equal(calls, 1);
  const denied = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-filesystem", "computer.terminal_exec", "write")),
    enqueue: async () => { throw Error("must not enqueue"); },
  });
  assert.equal((await denied(actionRequest("computer.terminal_exec", args))).status, 403);
});

test("attested device argument allowlist covers observation, interactive and promoted safe reads", () => {
  assert.equal(validAttestedDeviceActionArguments("computer.access_status", {}), true);
  assert.equal(validAttestedDeviceActionArguments("computer.active_window", {}), true);
  assert.equal(validAttestedDeviceActionArguments("computer.screen_info", {}), true);
  assert.equal(validAttestedDeviceActionArguments("computer.windows", { max_items: 100 }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.processes", { query: "node", max_items: 50 }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "desktop" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window", handle: "0x5F01DC" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", {
    mode: "window", handle: "0x5F01DC", expected_pid: 15172, include_preview: true,
  }), true);
  // Shape-only at the gateway: mode "window" without a handle still passes
  // validation; the Runtime rejects it with window_handle_required.
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window", handle: "1234" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window", handle: "0xZZZ" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window", handle: "0x5F01DC", expected_pid: 0 }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window", handle: "0x5F01DC", expected_pid: 4_294_967_296 }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "fullscreen" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.screenshot", { mode: "window", handle: "0x5F01DC", extra: 1 }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.focus_window", { handle: "0x1234" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.click", { x: 20, y: 30, button: "left", clicks: 2 }), true);
  // Shape-only at the gateway: a background click without a handle still
  // passes validation; the Runtime rejects it with
  // background_target_handle_required, and rejects two targets with
  // background_click_target_ambiguous.
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, control_name: "OK",
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, x: 10, y: 20,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, control_text: "OK",
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.click", { mode: "background" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "1234", expected_pid: 15172, control_name: "OK",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 0, control_name: "OK",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, control_name: "",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, control_name: "A".repeat(129),
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, control_name: "O\nK",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "sideways", handle: "0x5F01DC", expected_pid: 15172, control_name: "OK",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", {
    mode: "background", handle: "0x5F01DC", expected_pid: 15172, control_name: "OK", extra: 1,
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.mouse_move", { x: -10, y: 40, duration_ms: 250 }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.drag", {
    from_x: 1, from_y: 2, to_x: 3, to_y: 4, duration_ms: 100,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.launch_app", { application: "notepad.exe", args: [] }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.scroll", { amount: -3, horizontal: false }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.type", {
    text: "hello", handle: "0x5F01DC", expected_pid: 15172,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.type", { text: "hello" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.type", {
    text: "x", handle: "0x5F01DC", expected_pid: 15172, mode: "foreground",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.type", {
    text: "x", handle: "0x5F01DC", expected_pid: 15172, mode: "background",
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.type", {
    text: "x", handle: "0x5F01DC", expected_pid: 15172, extra: 1,
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.hotkey", { keys: ["CTRL", "L"] }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_read", { max_bytes: 4096 }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.file_stat", { path: "C:\\work\\file.txt" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.directory_list", {
    path: "C:\\work", max_depth: 2, max_entries: 200, include_hidden: false,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.text_read", {
    path: "C:\\work\\file.txt", start_line: 10, end_line: 20,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.search", {
    root: "C:\\work", query: "needle", mode: "both", max_results: 20, max_depth: 4,
  }), true);

  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_write", { text: "hello" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_write", { text: "" }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_write", { text: "x".repeat(8193) }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_write", { text: "📝".repeat(2100) }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_write", { text: "x", extra: true }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.terminate_process",
    { pid: 1234, expected_name: "notepad.exe", force: false, tree: false }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.terminate_process",
    { pid: 0, expected_name: "notepad.exe" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.terminate_process",
    { pid: 1234, expected_name: "" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.terminate_process",
    { pid: 1234, expected_name: "notepad.exe", force: "yes" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.directory_create", {
    path: "C:\\work\\new", parents: true,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.path_move", {
    source: "C:\\work\\old.txt", destination: "C:\\work\\new.txt",
    expected_sha256: "a".repeat(64),
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.path_remove", {
    path: "C:\\work\\old.txt", recursive: false,
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.path_move", {
    source: "same", destination: "same",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.path_remove", {
    path: "x", recursive: "true",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.path_move", {
    source: "x", destination: "y", expected_sha256: "not-a-hash",
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: "no" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: "new", create: true }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: "updated", expected_sha256: "a".repeat(64) }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.text_patch", {
    path: "x", expected_sha256: "a".repeat(64), replacements: [{ old: "before", new: "after", expected_count: 1 }],
  }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: "changed", expected_sha256: "A".repeat(64) }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: ("bad" + String.fromCharCode(0) + "text"), create: true }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: "x".repeat(8193), create: true }), true);
  assert.equal(validAttestedDeviceActionArguments("computer.text_write", { path: "x", content: "x".repeat(32769), create: true }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_patch", {
    path: "x", expected_sha256: "a".repeat(64), replacements: Array.from({ length: 17 }, () => ({ old: "x", new: "y" })),
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_patch", {
    path: "x", expected_sha256: "a".repeat(64), replacements: [{ old: "x", new: "y", extra: "no" }],
  }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.click", { x: 1, y: 2, extra: true }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.hotkey", { keys: [] }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.scroll", { amount: 101 }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.text_read", { path: "x", start_line: 20, end_line: 10 }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.clipboard_read", { max_bytes: 1_048_577 }), false);
});

test("observation enqueue remains least-privilege read authority", async () => {
  let observed: any = null;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-observe", "computer.windows", "read")),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    now: () => 1_700_000_000_000,
    operationId: () => OPERATION,
  });
  const response = await handler(actionRequest("computer.windows", { max_items: 25 }));
  assert.equal(response.status, 202);
  assert.equal(observed.deviceId, DEVICE);
  assert.equal(observed.capability, "computer.windows");
  assert.equal(observed.accessMode, "read");
  assert.deepEqual(observed.payload, { max_items: 25 });
  assert.equal(observed.idempotencyKey, `mcp-read-${OPERATION}`);
});

test("promoted filesystem read uses the dedicated filesystem profile", async () => {
  let observed: any = null;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-filesystem", "computer.text_read", "read")),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => OPERATION,
  });
  const response = await handler(actionRequest("computer.text_read", { path: "C:\\work\\readme.txt" }));
  assert.equal(response.status, 202);
  assert.equal(observed.capability, "computer.text_read");
  assert.equal(observed.accessMode, "read");
  assert.deepEqual(observed.payload, { path: "C:\\work\\readme.txt" });
});

test("typed text create and patch are independently granted and preserve write scope", async () => {
  for (const [action, args] of [
    ["computer.text_write", { path: "/safe/notes.txt", content: "created", create: true }],
    ["computer.text_patch", { path: "/safe/notes.txt", expected_sha256: "a".repeat(64), replacements: [{ old: "old", new: "new" }] }],
  ] as const) {
    let observed: any = null;
    const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup("computer-text-edit", action, "write")),
      enqueue: async (_env, input) => {
        observed = input;
        return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
      },
      operationId: () => OPERATION,
    });
    const response = await handler(actionRequest(action, args));
    assert.equal(response.status, 202, action);
    assert.equal(observed.capability, action);
    assert.equal(observed.accessMode, "write");
    assert.equal(observed.projectId, null);
    assert.equal(observed.deviceId, DEVICE);
    assert.equal(observed.idempotencyKey, `mcp-write-${OPERATION}`);
    assert.deepEqual(observed.payload, args);
  }
});

test("computer-text-edit cannot borrow observation, interactive or wrong access mode", () => {
  for (const action of ["computer.text_write", "computer.text_patch"]) {
    for (const group of [
      grantGroup("computer-observe", action, "write"),
      grantGroup("interactive-computer-control", action, "write"),
      grantGroup("computer-text-edit", action, "read"),
    ]) {
      assert.equal(catalogAllowsAttestedDeviceAction(catalog(group), DEVICE, action), false, group.profile_key);
    }
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("computer-text-edit", action, "write")), DEVICE, action,
    ), true);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("computer-filesystem", action, "write")), DEVICE, action,
    ), true); // explicitly granted legacy superset, not an automatic grant
  }
});

test("promoted clipboard read uses the dedicated clipboard profile", async () => {
  let observed: any = null;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-clipboard", "computer.clipboard_read", "read")),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => OPERATION,
  });
  const response = await handler(actionRequest("computer.clipboard_read", { max_bytes: 8192 }));
  assert.equal(response.status, 202);
  assert.equal(observed.capability, "computer.clipboard_read");
  assert.equal(observed.accessMode, "read");
});

test("interactive write enqueue requires interactive profile and preserves write access mode", async () => {
  let observed: any = null;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("interactive-computer-control", "computer.click", "write")),
    enqueue: async (_env, input) => {
      observed = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => OPERATION,
  });
  const response = await handler(actionRequest("computer.click", { x: 100, y: 200 }));
  assert.equal(response.status, 202);
  assert.equal(observed.capability, "computer.click");
  assert.equal(observed.accessMode, "write");
  assert.deepEqual(observed.payload, { x: 100, y: 200 });
  assert.equal(observed.idempotencyKey, `mcp-write-${OPERATION}`);
});

test("interactive screenshot stays read-mode but cannot borrow computer-observe", async () => {
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("computer-observe", "computer.screenshot", "read")),
    DEVICE,
    "computer.screenshot",
  ), false);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("interactive-computer-control", "computer.screenshot", "read")),
    DEVICE,
    "computer.screenshot",
  ), true);
});

test("filesystem and clipboard reads cannot borrow observation or interactive grants", () => {
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("computer-observe", "computer.text_read", "read")),
    DEVICE,
    "computer.text_read",
  ), false);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("interactive-computer-control", "computer.clipboard_read", "read")),
    DEVICE,
    "computer.clipboard_read",
  ), false);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("computer-filesystem", "computer.text_read", "read")),
    DEVICE,
    "computer.text_read",
  ), true);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("computer-clipboard", "computer.clipboard_read", "read")),
    DEVICE,
    "computer.clipboard_read",
  ), true);
});

test("overlapping observe and interactive groups remain deterministic", () => {
  const mixed = catalog(
    grantGroup("computer-observe", "computer.windows", "read"),
    grantGroup("interactive-computer-control", "computer.click", "write"),
  );
  assert.equal(catalogAllowsAttestedDeviceAction(mixed, DEVICE, "computer.windows"), true);
  assert.equal(catalogAllowsAttestedDeviceAction(mixed, DEVICE, "computer.click"), true);
});

test("connected OAuth MCP app receives device access without per-profile grants",()=>{
  const connected={ok:true,targets:[{
    device_id:DEVICE,client_connected:true,grant_groups:[],
  }]};
  for(const action of ["computer.terminal_exec","computer.type","computer.screenshot",
    "forge.app_read","ordax.surface.status","usb.list","workspace.repository_catalog"]){
    assert.equal(catalogAllowsAttestedDeviceAction(connected,DEVICE,action),true,action);
  }
  assert.equal(catalogAllowsAttestedDeviceAction({
    ok:true,targets:[{device_id:DEVICE,client_connected:false,grant_groups:[]}],
  },DEVICE,"computer.terminal_exec"),false);
});
test("full-computer-control is an explicit alternative authority for published actions", () => {
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("full-computer-control", "computer.hotkey", "write")),
    DEVICE,
    "computer.hotkey",
  ), true);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("full-computer-control", "computer.text_read", "read")),
    DEVICE,
    "computer.text_read",
  ), true);
});

test("explicit Space never borrows a global device grant (#118)", async () => {
  const unauthorizedSpace = "782c01a5-0ee3-4589-9f9b-11555191f35a";
  let catalogReads = 0;
  let enqueues = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => {
      catalogReads++;
      return catalog(grantGroup("computer-observe", "computer.screen_info", "read"));
    },
    enqueue: async () => {
      enqueues++;
      throw new Error("explicit ungranted Space must never dispatch");
    },
  });
  const base = await actionRequest("computer.screen_info").json() as Record<string, unknown>;
  for (const mutation of [
    { space_id: unauthorizedSpace },  // Canonical UUID previously accepted with only global grants.
    { space_id: "not-a-uuid" },
    { project: "ordaxsystems/ordax-platform" },
    { space_id: undefined }, // Missing scope must not be treated as an implicit global grant.
  ]) {
    const body = { ...base, ...mutation };
    if (mutation.space_id === undefined && Object.hasOwn(mutation, "space_id")) delete body.space_id;
    const response = await handler(new Request("https://mcp.example/v3/product/actions", {
      method: "POST",
      headers: { authorization: "Bearer test", "content-type": "application/json" },
      body: JSON.stringify(body),
    }));
    if (mutation.space_id === unauthorizedSpace) {
      assert.equal(response.status, 403);
      assert.deepEqual(await response.json(), {
        ok: false, error: "product_grant_not_resolved",
        required_profile: "computer-observe",
        owner_action: "authorize_in_ordax_owner_permissions",
        action_dispatched: false,
      });
    } else {
      assert.equal(response.status, 400);
      assert.deepEqual(await response.json(), { ok: false, error: "product_device_action_invalid" });
    }
  }
  assert.equal(catalogReads, 1);
  assert.equal(enqueues, 0);
});

test("ungranted target cannot borrow the conversation device grant", async () => {
  let touched = false;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => { touched = true; return catalog(); },
    enqueue: async () => { touched = true; throw new Error("must not enqueue"); },
  });
  const other = "66666666-6666-4666-8666-666666666666";
  const response = await handler(actionRequest("computer.click", { x: 1, y: 2 }, other));
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "product_grant_not_resolved");
  assert.equal(touched, true);
});

test("missing grant returns the capability family's owner remediation without enqueue", async () => {
  for (const [action, args, expectedProfile] of [
    ["computer.windows", {}, "computer-observe"],
    ["computer.click", { x: 1, y: 2 }, "interactive-computer-control"],
    ["computer.screenshot", {}, "interactive-computer-control"],
    ["computer.text_read", { path: "C:\\work\\x.txt" }, "computer-text-edit"],
    ["computer.text_write", { path: "/safe/new.txt", content: "new", create: true }, "computer-text-edit"],
    ["computer.text_patch", { path: "/safe/x.txt", expected_sha256: "a".repeat(64), replacements: [{ old: "x", new: "y" }] }, "computer-text-edit"],
    ["computer.clipboard_read", {}, "computer-clipboard"],
  ] as const) {
    let enqueued = false;
    const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup("computer-observe", "computer.active_window", "read")),
      enqueue: async () => { enqueued = true; throw new Error("must not enqueue"); },
    });
    const response = await handler(actionRequest(action, args));
    assert.equal(response.status, 403);
    // The denial names the exact profile the Owner must grant; it never
    // authorizes the call or enqueues anything.
    assert.deepEqual(await response.json(),{ok:false,error:"product_grant_not_resolved",
      required_profile:expectedProfile,
      owner_action:"authorize_in_ordax_owner_permissions",action_dispatched:false});
    assert.equal(enqueued, false);
  }
});

test("OAuth owner mismatch and unpublished mutation capability both fail closed", async () => {
  const wrongIdentity = async () => ({
    ok: true as const,
    ownerUserId: "77777777-7777-4777-8777-777777777777",
    clientKind: "product-mcp" as const,
    clientId: CLIENT,
    expiresAt: 2_000_000_000,
  });
  const mismatch = createAttestedDeviceActionHandler(ENV, TRUSTED, { authenticate: wrongIdentity });
  const denied = await mismatch(actionRequest("computer.click", { x: 1, y: 2 }));
  assert.equal(denied.status, 403);
  assert.equal((await denied.json()).error, "trusted_operation_required");

  const unpublished = createAttestedDeviceActionHandler(ENV, TRUSTED, { authenticate: identity });
  const blocked = await unpublished(actionRequest("computer.activity_status", {}));
  assert.equal(blocked.status, 400);
  assert.equal((await blocked.json()).error, "product_device_action_invalid");
});

test("canonical filesystem owner grant dispatches typed create move remove as writes", async () => {
  for (const [action, args] of [
    ["computer.directory_create", { path: "C:/scratch/new", parents: true }],
    ["computer.path_move", { source: "C:/scratch/a", destination: "C:/scratch/b", overwrite: false }],
    ["computer.path_remove", { path: "C:/scratch/a", recursive: false }],
  ] as const) {
    let observed: any = null;
    const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup("computer-filesystem", action, "write")),
      enqueue: async (_env, input) => {
        observed = input;
        return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
      },
      operationId: () => OPERATION,
    });
    const response = await handler(actionRequest(action, args));
    assert.equal(response.status, 202, action);
    assert.equal(observed.capability, action);
    assert.equal(observed.accessMode, "write");
    assert.equal(observed.deviceId, DEVICE);
    assert.equal(observed.projectId, null);
    assert.deepEqual(observed.payload, args);
  }
});

test("filesystem mutation rejects read grants, observation grants and unsigned device context", async () => {
  for (const action of ["computer.directory_create", "computer.path_move", "computer.path_remove"]) {
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("computer-filesystem", action, "read")), DEVICE, action), false);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("computer-observe", action, "write")), DEVICE, action), false);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("full-computer-control", action, "write")), DEVICE, action), true);
  }
  let dispatched = false;
  const denied = createAttestedDeviceActionHandler(ENV, null, {
    authenticate: identity,
    enqueue: async () => {
      dispatched = true;
      throw new Error("must_not_dispatch");
    },
  });
  const response = await denied(actionRequest("computer.path_remove", { path: "C:/scratch/important" }));
  assert.equal(response.status, 403);
  assert.equal(dispatched, false);
});

test("Owner clipboard and guarded process control enqueue exact write authority", async () => {
  for (const [action, args, profile] of [
    ["computer.clipboard_write", { text: "hello from owner" }, "computer-clipboard"],
    ["computer.terminate_process", { pid: 4321, expected_name: "notepad.exe", force: false, tree: false }, "computer-process-control"],
  ] as const) {
    let observed: any = null;
    const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup(profile, action, "write")),
      enqueue: async (_env, input) => {
        observed = input;
        return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
      },
      operationId: () => OPERATION,
    });
    const response = await handler(actionRequest(action, args));
    assert.equal(response.status, 202, action);
    assert.equal(observed.capability, action);
    assert.equal(observed.accessMode, "write");
    assert.equal(observed.deviceId, DEVICE);
    assert.deepEqual(observed.payload, args);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup(profile, action, "read")), DEVICE, action), false);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("computer-observe", action, "write")), DEVICE, action), false);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("full-computer-control", action, "write")), DEVICE, action), true);
  }
});

test("Orchestrator status enqueues only a dedicated read grant with no model identity or path", async () => {
  const action = "forge.app_read";
  assert.equal(validAttestedDeviceActionArguments(action, {}), true);
  for (const args of [{ path: "C:/fake" }, { grant_id: OWNER }, { operation: "tasks.create" }]) {
    assert.equal(validAttestedDeviceActionArguments(action, args), false);
  }
  let calls = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("forge-app-read", action, "read")),
    enqueue: async (_env, input) => {
      calls++;
      assert.equal(input.capability, action);
      assert.equal(input.projectId, null);
      assert.equal(input.accessMode, "read");
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await handler(actionRequest(action))).status, 202);
  assert.equal(calls, 1);
  for (const profile of ["computer-full-control", "computer-read", "device-native-process"]) {
    const denied = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup(profile, action, "read")),
      enqueue: async () => { throw Error("wrong authority must not enqueue"); },
    });
    assert.equal((await denied(actionRequest(action))).status, 403);
  }
});

test("cross-device without specific target grant never dispatches", async () => {
  const other = "99999999-9999-4999-8999-999999999999";
  let catalogQueries = 0;
  let enqueues = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => {
      catalogQueries++;
      return catalog(grantGroup("full-computer-control", "computer.terminal_exec", "write"));
    },
    enqueue: async () => {
      enqueues++;
      throw Error("must_not_enqueue");
    },
  });

  const response = await handler(actionRequest("computer.terminal_exec", { argv: ["id"] }, other));
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "product_grant_not_resolved");
  assert.equal(catalogQueries, 1);
  assert.equal(enqueues, 0);

  const malformed = await handler(actionRequest("computer.terminal_exec", { argv: [] }));
  assert.equal(malformed.status, 400);
  assert.equal((await malformed.json()).error, "product_device_action_invalid");
  assert.equal(catalogQueries, 1);
});

test("attested device write retries preserve one PostgreSQL key and replay the original receipt", async () => {
  const digest = "a".repeat(64);
  const keys: string[] = [];
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("full-computer-control", "computer.terminal_exec", "write")),
    enqueue: async (_env, input) => {
      keys.push(input.idempotencyKey);
      return { ok: true, replayed: keys.length > 1,
        request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => { assert.fail("stable MCP write retry must not generate random UUIDs"); },
  });
  const args = { argv: ["cmd.exe", "/c", "echo", "ok"] };
  const first = await handler(actionRequest("computer.terminal_exec", args), digest);
  const retried = await handler(actionRequest("computer.terminal_exec", args), digest);
  assert.equal(first.status, 202);
  assert.equal(retried.status, 200);
  assert.equal((await first.json()).request_id, REQUEST);
  assert.equal((await retried.json()).request_id, REQUEST);
  assert.deepEqual(keys, [`mcp-write-${digest}`, `mcp-write-${digest}`]);
  const invalid = await handler(actionRequest("computer.terminal_exec", args), "not-a-hash");
  assert.equal(invalid.status, 400);
  assert.equal(keys.length, 2, "invalid correlation never reaches PostgreSQL");
  const missing = await handler(actionRequest("computer.terminal_exec", args), null);
  assert.equal(missing.status, 400);
  assert.equal(keys.length, 2);
});

test("attested device reads stay fresh even when the retry digest is reused", async () => {
  const digest = "c".repeat(64);
  const ids = [
    "66666666-6666-4666-8666-666666666661",
    "66666666-6666-4666-8666-666666666662",
    "66666666-6666-4666-8666-666666666663",
  ];
  const keys: string[] = [];
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-observe", "computer.screen_info", "read")),
    enqueue: async (_env, input) => {
      keys.push(input.idempotencyKey);
      return { ok: true, replayed: false,
        request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => ids.shift() ?? assert.fail("unexpected third read"),
  });
  assert.equal((await handler(actionRequest("computer.screen_info"), digest)).status, 202);
  assert.equal((await handler(actionRequest("computer.screen_info"), digest)).status, 202);
  // A missing OpenAI-specific marker must not block a fresh read.
  assert.equal((await handler(actionRequest("computer.screen_info"), null)).status, 202);
  assert.deepEqual(keys, [
    "mcp-read-66666666-6666-4666-8666-666666666661",
    "mcp-read-66666666-6666-4666-8666-666666666662",
    "mcp-read-66666666-6666-4666-8666-666666666663",
  ]);
});

test("attested device action forwards only the trusted Worker wake scheduler", async () => {
  const scheduleWake = (_wake: Promise<void>) => {};
  let received: any = null;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-observe", "computer.screen_info", "read")),
    enqueue: async (_env, input) => {
      received = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    scheduleWake,
  });
  const response = await handler(actionRequest("computer.screen_info"));
  assert.equal(response.status, 202);
  assert.equal(received.scheduleWake, scheduleWake);
  assert.equal(Object.hasOwn(received.payload, "scheduleWake"), false);
  const noContext = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-observe", "computer.screen_info", "read")),
    enqueue: async (_env, input) => {
      assert.equal(Object.hasOwn(input, "scheduleWake"), false);
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await noContext(actionRequest("computer.screen_info"))).status, 202);
});

test("Native Surface app activation is fresh after interleaving apps with a reused MCP call identity", async () => {
  const action = "ordax.surface.open";
  const digest = "a".repeat(64);
  const ids = [
    "66666666-6666-4666-8666-666666666661",
    "66666666-6666-4666-8666-666666666662",
    "66666666-6666-4666-8666-666666666663",
  ];
  const enqueued: Array<{ appId: unknown; key: string }> = [];
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("ordax-surface-control", action, "write")),
    enqueue: async (_env, input) => {
      enqueued.push({ appId: input.payload.appId, key: input.idempotencyKey });
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => ids.shift() ?? assert.fail("each app activation needs a distinct operation"),
  });
  for (const appId of ["account", "store", "account"]) {
    const response = await handler(actionRequest(action, { appId }), digest);
    assert.equal(response.status, 202, appId);
  }
  assert.deepEqual(enqueued, [
    { appId: "account", key: "mcp-write-66666666-6666-4666-8666-666666666661" },
    { appId: "store", key: "mcp-write-66666666-6666-4666-8666-666666666662" },
    { appId: "account", key: "mcp-write-66666666-6666-4666-8666-666666666663" },
  ]);
});

test("Native OrdaX app activation is distinct from Windows and requires a real Owner grant",async()=>{
  const action="ordax.surface.open";
  assert.equal(validAttestedDeviceActionArguments("ordax.surface.status",{}),true);
  assert.equal(validAttestedDeviceActionArguments("ordax.surface.status",{extra:1}),false);
  for(const appId of ["account","settings","system","store"])
    assert.equal(validAttestedDeviceActionArguments(action,{appId}),true);
  for(const invalid of [{},{appId:"Windows"},{appId:"files"},{appId:"system",command:"terminal"}])
    assert.equal(validAttestedDeviceActionArguments(action,invalid),false);
  for(const profile of ["full-computer-control","computer-observe","ordax-surface-read"]){
    assert.equal(catalogAllowsAttestedDeviceAction(catalog(grantGroup(profile,action,"write")),DEVICE,action),false,profile);
  }
  assert.equal(catalogAllowsAttestedDeviceAction(catalog(grantGroup("ordax-surface-control",action,"write")),DEVICE,action),true);
  assert.equal(catalogAllowsAttestedDeviceAction(catalog(grantGroup("ordax-surface-control","ordax.surface.status","read")),DEVICE,"ordax.surface.status"),true);
  let dispatched=0;
  const handler=createAttestedDeviceActionHandler(ENV,TRUSTED,{
    authenticate:identity,
    listTargets:async()=>catalog(grantGroup("ordax-surface-control",action,"write")),
    enqueue:async(_env,input)=>{
      dispatched++;
      assert.equal(input.capability,action);
      assert.equal(input.projectId,null);
      assert.equal(input.accessMode,"write");
      return {ok:true,replayed:false,request_id:REQUEST,effect_id:EFFECT,status:"queued"};
    },
  });
  assert.equal((await handler(actionRequest(action,{appId:"system"}))).status,202);
  assert.equal(dispatched,1);
});

test("Native read-grant cannot be inherited from Windows observation profile",()=>{
  const read="ordax.surface.status";
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("ordax-surface-read",read,"read")),DEVICE,read),true);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("ordax-surface-control",read,"read")),DEVICE,read),true);
  for(const wrongProfile of ["computer-observe","full-computer-control",
    "device-native-terminal","ordax-surface-read-extra"]){
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup(wrongProfile,read,"read")),DEVICE,read),false,wrongProfile);
  }
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("ordax-surface-read",read,"write")),DEVICE,read),false);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("ordax-surface-read","ordax.surface.open","write")),
    DEVICE,"ordax.surface.open"),false);
});

test("offline device is reported immediately without a fabricated queued receipt", async () => {
  let accepted = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("device-native-terminal", "computer.terminal_exec", "write")),
    enqueue: async () => {
      accepted++;
      return { ok: false, error: "product_device_offline" };
    },
  });
  const response = await handler(actionRequest("computer.terminal_exec", { argv: ["cmd.exe", "/c", "echo", "hi"] }), "a".repeat(64));
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    ok: false, error: "product_device_offline", action_dispatched: false,
  });
  assert.equal(accepted, 1);
});

test("saturated device reports busy immediately without creating a pending receipt", async () => {
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("device-native-terminal", "computer.terminal_exec", "write")),
    enqueue: async () => ({ ok: false, error: "product_device_busy" }),
  });
  const response = await handler(
    actionRequest("computer.terminal_exec", { argv: ["cmd.exe", "/c", "echo", "hi"] }),
    "f".repeat(64),
  );
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {
    ok: false, error: "product_device_busy", action_dispatched: false,
  });
});

test("local Blender uses a separate device grant, typed arguments and null project/Space", async () => {
  const action = "computer.blender_rig_create";
  const args = { name: "Rig", bones: [{ name: "Root", head: [0,0,0], tail: [0,0,1] }] };
  assert.equal(validAttestedDeviceActionArguments(action, args), true);
  assert.equal(validAttestedDeviceActionArguments(action, { ...args, project: "repo" }), false);
  assert.equal(validAttestedDeviceActionArguments("computer.blender_run_script", {}), false);
  const allowed = catalog(grantGroup("device-blender-control", action, "write"));
  // The broad profile inherits Blender only when the canonical target says DEV.
  const broad = catalog(grantGroup("full-computer-control", action, "write"));
  assert.equal(catalogAllowsAttestedDeviceAction(broad, DEVICE, action), false, "unknown channel fails closed");
  assert.equal(catalogAllowsAttestedDeviceAction({
    ...broad, targets: [{ ...broad.targets[0], channel: "production" }],
  }, DEVICE, action), false, "production remains isolated");
  assert.equal(catalogAllowsAttestedDeviceAction({
    ...broad, targets: [{ ...broad.targets[0], channel: "development" }],
  }, DEVICE, action), true, "DEV full-computer-control inherits Blender");
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("project-blender-control", action, "write")), DEVICE, action), false);
  assert.equal(catalogAllowsAttestedDeviceAction(catalog(grantGroup("device-blender-control", action, "read")), DEVICE, action), false);
  let calls = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => allowed,
    enqueue: async (_env, input) => {
      calls++;
      assert.equal(input.capability, action);
      assert.equal(input.projectId, null);
      assert.equal(input.spaceId, null);
      assert.equal(input.accessMode, "write");
      assert.deepEqual(input.payload, args);
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await handler(actionRequest(action, { ...args, project: "fake" }))).status, 400);
  assert.equal((await handler(actionRequest(action, args))).status, 202);
  assert.equal(calls, 1);
});

test("second granted Owner device is routed without borrowing the bound device", async () => {
  const other = "99999999-9999-4999-8999-999999999999";
  let delivered: any = null;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => ({ ok: true, targets: [
      { device_id: DEVICE, grant_groups: [grantGroup("computer-observe", "computer.windows", "read")] },
      { device_id: other, grant_groups: [grantGroup("device-native-terminal", "computer.terminal_exec", "write")] },
    ] }),
    enqueue: async (_env, input) => {
      delivered = input;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
    operationId: () => OPERATION,
  });
  const response = await handler(actionRequest("computer.terminal_exec", { argv: ["whoami"] }, other));
  assert.equal(response.status, 202);
  assert.equal((await response.json()).device_id, other);
  assert.equal(delivered.deviceId, other);
  assert.equal(delivered.ownerUserId, OWNER);
  assert.equal(delivered.capability, "computer.terminal_exec");
});

test("Native Desktop denies Windows-only actions before any queue or executor attempt", async () => {
  let enqueues = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => ({
      ok: true,
      targets: [{
        device_id: DEVICE,
        grant_groups: [grantGroup("computer-observe", "computer.processes", "read")],
        runtime_capabilities: [
          "agent.status", "computer.access_status",
          "ordax.surface.open", "ordax.surface.status",
        ],
      }],
    }),
    enqueue: async () => { enqueues++; throw Error("unavailable action cannot enqueue"); },
  });
  const response = await handler(actionRequest("computer.processes", {}));
  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), {
    ok: false,
    error: "product_runtime_capability_unavailable",
    action_dispatched: false,
    owner_action: "choose_device_with_runtime_capability_or_update_runtime",
  });
  assert.equal(enqueues, 0);
});

test("computer text batch read reuses the filesystem grant with bounded paths", async () => {
  const action = "computer.text_read_batch";
  assert.equal(validAttestedDeviceActionArguments(action, { paths: ["C:\\work\\a.txt", "C:\\work\\b.txt"] }), true);
  assert.equal(validAttestedDeviceActionArguments(action, { paths: ["C:\\work\\a.txt"], max_total_bytes: 786432 }), true);
  for (const invalid of [
    {},
    { paths: [] },
    { paths: ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt", "f.txt", "g.txt", "h.txt", "i.txt", "j.txt", "k.txt", "l.txt", "m.txt", "n.txt", "o.txt", "p.txt", "q.txt"] },
    { paths: [""] },
    { paths: [42] },
    { paths: ["a.txt"], max_total_bytes: 65535 },
    { paths: ["a.txt"], max_total_bytes: 786433 },
    { paths: ["a.txt"], unexpected: true },
  ]) assert.equal(validAttestedDeviceActionArguments(action, invalid), false, JSON.stringify(invalid));
  let calls = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-filesystem", action, "read")),
    enqueue: async (_env, input) => {
      calls++;
      assert.equal(input.capability, action);
      assert.equal(input.accessMode, "read");
      assert.equal(input.projectId, null);
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await handler(actionRequest(action, { paths: ["C:\\work\\a.txt"] }))).status, 202);
  assert.equal(calls, 1);
  const denied = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("computer-observe", "computer.active_window", "read")),
    enqueue: async () => { throw Error("batch read without a filesystem grant must never enqueue"); },
  });
  const response = await denied(actionRequest(action, { paths: ["C:\\work\\a.txt"] }));
  assert.equal(response.status, 403);
  assert.deepEqual(await response.json(), { ok: false, error: "product_grant_not_resolved",
    required_profile: "computer-filesystem",
    owner_action: "authorize_in_ordax_owner_permissions", action_dispatched: false });
});

test("device system metrics require their dedicated read profile, never full-computer-control by inference", async () => {
  const action = "computer.system_metrics";
  assert.equal(validAttestedDeviceActionArguments(action, {}), true);
  assert.equal(validAttestedDeviceActionArguments(action, { cpu: true }), false);
  let calls = 0;
  const handler = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => catalog(grantGroup("device-system-metrics-read", action, "read")),
    enqueue: async (_env, input) => {
      calls++;
      assert.equal(input.capability, action);
      assert.equal(input.accessMode, "read");
      assert.equal(input.projectId, null);
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await handler(actionRequest(action, {}))).status, 202);
  assert.equal(calls, 1);
  for (const name of ["full-computer-control", "computer-observe"]) {
    const denied = createAttestedDeviceActionHandler(ENV, TRUSTED, {
      authenticate: identity,
      listTargets: async () => catalog(grantGroup(name, action, "read")),
      enqueue: async () => { throw Error("metrics without the dedicated grant must never enqueue"); },
    });
    const response = await denied(actionRequest(action, {}));
    assert.equal(response.status, 403, name);
    assert.deepEqual(await response.json(), { ok: false, error: "product_grant_not_resolved",
      required_profile: "device-system-metrics-read",
      owner_action: "authorize_in_ordax_owner_permissions", action_dispatched: false });
  }
  // The dedicated profile is exact: its capability is not part of the broad
  // computer grant, so the catalog preflight must not treat it as covered.
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("full-computer-control", action, "read")), DEVICE, action), false);
  assert.equal(catalogAllowsAttestedDeviceAction(
    catalog(grantGroup("device-system-metrics-read", action, "read")), DEVICE, action), true);
});

test("Desktop session gate is fail-closed only when explicitly enabled", async () => {
  const action = "computer.system_metrics";
  const now = Date.now();
  const freshSession = {
    account_authenticated: true,
    pin_unlocked: false,
    subject_fingerprint: "c".repeat(64),
    attested_at: new Date(now - 30_000).toISOString(),
  };
  const targetCatalog = (desktop_session?: unknown) => ({
    ok: true,
    targets: [{
      device_id: DEVICE,
      grant_groups: [grantGroup("device-system-metrics-read", action, "read")],
      ...(desktop_session === undefined ? {} : { desktop_session }),
    }],
  });

  assert.equal(desktopSessionAllowsDeviceAction(targetCatalog(freshSession), DEVICE, now), true);
  assert.equal(desktopSessionAllowsDeviceAction(targetCatalog(), DEVICE, now), false);
  assert.equal(desktopSessionAllowsDeviceAction(targetCatalog({
    ...freshSession, account_authenticated: false,
  }), DEVICE, now), false);
  assert.equal(desktopSessionAllowsDeviceAction(targetCatalog({
    ...freshSession, attested_at: new Date(now - 11 * 60_000).toISOString(),
  }), DEVICE, now), false);
  assert.equal(desktopSessionAllowsDeviceAction({
    ok: true,
    targets: [
      { device_id: DEVICE, desktop_session: freshSession },
      { device_id: DEVICE, desktop_session: freshSession },
    ],
  }, DEVICE, now), false);

  let enqueued = 0;
  const enabledEnv = { PRODUCT_DESKTOP_LOGIN_REQUIRED: "enabled" };
  const enabled = createAttestedDeviceActionHandler(enabledEnv as any, TRUSTED, {
    authenticate: identity,
    listTargets: async () => targetCatalog(freshSession),
    enqueue: async () => {
      enqueued++;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  const allowed = await enabled(actionRequest(action, {}));
  assert.equal(allowed.status, 202);
  assert.equal(enqueued, 1);

  for (const session of [
    undefined,
    { ...freshSession, account_authenticated: false },
    { ...freshSession, attested_at: new Date(now - 11 * 60_000).toISOString() },
    { ...freshSession, extra: "not-canonical" },
  ]) {
    const denied = createAttestedDeviceActionHandler(enabledEnv as any, TRUSTED, {
      authenticate: identity,
      listTargets: async () => targetCatalog(session),
      enqueue: async () => { throw Error("Desktop session gate must block before enqueue"); },
    });
    const response = await denied(actionRequest(action, {}));
    assert.equal(response.status, 403);
    assert.deepEqual(await response.json(), {
      ok: false,
      error: "product_mcp_desktop_session_required",
      action_dispatched: false,
      owner_action: "sign_in_on_ordax_desktop",
    });
  }

  // The flag is deliberately off by default; older Desktop/Runtime agents
  // remain operational until an operator explicitly enables the policy.
  const observationOnly = createAttestedDeviceActionHandler(ENV, TRUSTED, {
    authenticate: identity,
    listTargets: async () => targetCatalog(),
    enqueue: async () => {
      enqueued++;
      return { ok: true, replayed: false, request_id: REQUEST, effect_id: EFFECT, status: "queued" };
    },
  });
  assert.equal((await observationOnly(actionRequest(action, {}))).status, 202);
  assert.equal(enqueued, 2);
});

test("app intelligence requires its dedicated read profile, never full-computer-control by inference", () => {
  assert.equal(validAttestedDeviceActionArguments("intelligence.app_catalog", {}), true);
  assert.equal(validAttestedDeviceActionArguments("intelligence.app_catalog", { extra: 1 }), false);
  assert.equal(validAttestedDeviceActionArguments("intelligence.app_detail", { app_id: "ordax.surface" }), true);
  assert.equal(validAttestedDeviceActionArguments("intelligence.app_detail", {}), false);
  assert.equal(validAttestedDeviceActionArguments("intelligence.app_detail", { app_id: "" }), false);
  for (const action of ["intelligence.app_catalog", "intelligence.app_detail"]) {
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("app-intelligence-read", action, "read")), DEVICE, action), true);
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("full-computer-control", action, "read")), DEVICE, action), true,
      "full-computer-control is the explicit total-access grant (D1)");
    assert.equal(catalogAllowsAttestedDeviceAction(
      catalog(grantGroup("device-system-metrics-read", action, "read")), DEVICE, action), false);
  }
});
