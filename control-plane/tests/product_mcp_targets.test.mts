import assert from "node:assert/strict";
import test from "node:test";
import { handleOrdaxMcp } from "../cloudflare/src/mcp_http.ts";
import { OWNER_MCP_GRANT_PROFILES } from "../cloudflare/src/product_owner_grant_profiles.ts";

async function listTargets(targets: unknown[], authenticated = true) {
  let created = 0;
  const response = await handleOrdaxMcp(new Request("https://ordax.example/mcp", {
    method: "POST", headers: { "content-type": "application/json", authorization: "Bearer fixture" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ordax_targets", arguments: {} } }),
  }), {
    session: async () => Response.json({ ok: authenticated }, { status: authenticated ? 200 : 401 }),
    targets: async request => {
      assert.equal(request.headers.get("authorization"), "Bearer fixture");
      return Response.json({ ok: true, targets });
    },
    createAction: async () => { created++; return Response.json({ ok: false }); },
    getAction: async () => Response.json({ ok: false }),
  });
  assert.equal(created, 0);
  return { status: response.status, body: await response.json() };
}

test("canonical target identity, offline presence and authorized grant groups remain visible to the plugin", async () => {
  const { body } = await listTargets([{
    device_id: "desktop-1", device_name: "Desktop principal", online: false,
    last_seen_at: "2026-10-09T12:00:00Z", device_kind: "desktop", channel: "stable",
    private_token: "must-not-leak", raw_path: "C:/private",
    grant_groups: [{ grant_group_id: "internal", profile_key: "project-read", space_id: "space-1", project_id: "project-1", valid_until: null,
      capabilities: [{ capability: "workspace.text_read", access_mode: "read", secret: "never" }] }],
  }]);
  const result = body.result.structuredContent;
  assert.equal(body.result.isError, false);
  assert.equal(result.targets[0].name, "Desktop principal"); assert.equal(result.targets[0].device_name, "Desktop principal");
  assert.equal(result.targets[0].online, false); assert.equal(result.targets[0].last_seen_at, "2026-10-09T12:00:00.000Z");
  assert.deepEqual(result.targets[0].grant_groups[0], {
    profile_key: "project-read", space_id: "space-1", project_id: "project-1", valid_until: null,
    capabilities: [{ capability: "workspace.text_read", access_mode: "read" }],
  });
  assert.ok(!JSON.stringify(result).includes("must-not-leak")); assert.ok(!JSON.stringify(result).includes("C:/private"));
  assert.ok(!JSON.stringify(result).includes("internal")); assert.ok(!JSON.stringify(result).includes("never"));
});

test("retired D1 target fields cannot restore obsolete grants, names or fake connectivity", async () => {
  const { body } = await listTargets([{ device_id: "legacy", name: "Legado", last_seen_at: "2026-10-09T12:00:00Z", grants: [{ space_id: "space", actions: ["git.status"], projects: ["demo"] }] }]);
  const target = body.result.structuredContent.targets[0];
  assert.equal(target.name, "ORDAX device"); assert.equal(target.online, null);
  assert.equal(Object.hasOwn(target, "grants"), false);
  assert.deepEqual(target.grant_groups, []);
  assert.ok(!JSON.stringify(body).includes("git.status"));
  assert.ok(!JSON.stringify(body).includes("Legado"));
});

test("invalid presence, scope data and unbounded groups cannot become capabilities", async () => {
  const { body } = await listTargets([null, { device_id: "../escape" }, {
    device_id: "valid", online: "true", last_seen_at: "invalid",
    grant_groups: Array(140).fill({ profile_key: "x".repeat(129), capabilities: [null, { capability: "computer.click", access_mode: "admin" }] }),
  }]);
  const targets = body.result.structuredContent.targets;
  assert.equal(targets.length, 1); assert.equal(targets[0].online, null); assert.equal(targets[0].last_seen_at, null);
  assert.equal(targets[0].grant_groups.length, 128); assert.equal(targets[0].grant_groups[0].profile_key, null);
  assert.deepEqual(targets[0].grant_groups[0].capabilities, []);
});

test("mixed desktop and mobile discovery exposes metadata without executing or granting file access", async () => {
  const { body } = await listTargets([
    { device_id: "owned-mobile", device_name: "Telefone", device_kind: "mobile", online: true,
      grant_groups: [], files: ["private-phone-file"], camera: true, execute: true },
    { device_id: "owned-desktop", device_name: "Estação", device_kind: "desktop", online: false,
      grant_groups: [] },
  ]);
  const targets = body.result.structuredContent.targets;
  assert.equal(targets.length, 2);
  assert.equal(targets[0].device_id, "owned-mobile");
  assert.equal(targets[0].device_kind, "mobile");
  assert.equal(targets[0].online, true);
  assert.equal(Object.hasOwn(targets[0], "grants"), false);
  assert.deepEqual(targets[0].grant_groups, []);
  assert.equal(targets[1].device_kind, "desktop");
  assert.equal(targets[1].online, false);
  for (const field of ["files", "camera", "execute"]) assert.equal(Object.hasOwn(targets[0], field), false);
  assert.ok(!JSON.stringify(body).includes("private-phone-file"));
});

test("unauthenticated discovery remains unavailable", async () => {
  const result = await listTargets([{ device_id: "private-device" }], false);
  assert.equal(result.status, 401); assert.ok(!JSON.stringify(result.body).includes("private-device"));
});

test("client-scoped target routing excludes offline grants from online candidates and never dispatches",async()=>{
  const desktop="dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const notebook="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const discover={profile_key:"mcp-discovery",space_id:null,project_id:null,
    valid_until:null,capabilities:[{capability:"product.target.read",access_mode:"read"}]};
  const action={profile_key:"full-computer-control",space_id:null,project_id:null,
    valid_until:null,capabilities:[{capability:"computer.windows",access_mode:"read"}]};
  const {body}=await listTargets([
    {device_id:desktop,online:true,grant_groups:[discover]},
    {device_id:notebook,online:false,grant_groups:[discover,action]}
  ]);
  const result=body.result.structuredContent;
  assert.equal(result.client_device_routing.state,"no_online_action_grant_candidate");
  assert.equal("candidate_device_id" in result.client_device_routing,false);
  assert.equal("reported_online" in result.client_device_routing,false);
  assert.equal("owner_action" in result.client_device_routing,false);
  assert.equal(result.client_device_routing.attested,false);
  assert.equal(result.client_device_routing.dispatch_authorized,false);
  assert.equal(result.client_device_routing.authoritative_for_current_session,false);
  assert.equal(result.client_device_routing.current_session_authority,"authenticated_owner_client_and_exact_device_grant");
  assert.deepEqual(result.targets[0].connection_diagnostic, {
    state: "device_action_grant_required", attested: false, dispatch_proven: false,
    owner_action: "authorize_in_ordax_owner_permissions",
  });
  assert.deepEqual(result.targets[1].connection_diagnostic, {
    state: "reported_offline", attested: false, dispatch_proven: false,
  });
  assert.ok(!JSON.stringify(result).includes("authorized_device_id"));
});

test("routing never promotes discovery, expired, project or incomplete grants",async()=>{
  const desktop="dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const discovery={profile_key:"mcp-discovery",space_id:null,project_id:null,valid_until:null,
    capabilities:[{capability:"product.target.read",access_mode:"read"}]};
  const denied=[
    discovery,
    {profile_key:"project-native-process",space_id:"space",project_id:"project",valid_until:null,
      capabilities:[{capability:"process.start",access_mode:"write"}]},
    {profile_key:"computer-observe",space_id:null,project_id:null,
      valid_until:"2020-01-01T00:00:00Z",capabilities:[{capability:"computer.windows",access_mode:"read"}]},
  ];
  const onlyDiscovery=(await listTargets([{device_id:desktop,online:true,grant_groups:denied}]))
    .body.result.structuredContent;
  assert.deepEqual(onlyDiscovery.client_device_routing,{
    state:"no_device_action_grant",owner_action:"authorize_in_ordax_owner_permissions",
    basis:"current_oauth_client_target_catalog",authoritative_for_current_session:false,
    current_session_authority:"authenticated_owner_client_and_exact_device_grant",attested:false,dispatch_authorized:false
  });
  assert.equal(onlyDiscovery.targets[0].connection_diagnostic.state,"device_action_grant_required");
  const partial=(await listTargets([{device_id:desktop,grant_groups:Array(128).fill(discovery)}]))
    .body.result.structuredContent;
  assert.equal("client_device_routing" in partial,false);
  const missingGroups=(await listTargets([{device_id:desktop}])).body.result.structuredContent;
  assert.equal("client_device_routing" in missingGroups,false);
});

test("routing never promotes malformed or omitted grant scopes, expiry or truncated capability lists", async () => {
  const device_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const complete = {
    profile_key: "device-native-terminal", space_id: null, project_id: null,
    valid_until: null,
    capabilities: [{ capability: "computer.terminal_exec", access_mode: "write" }],
  };
  const invalid = [
    { ...complete, valid_until: "invalid-expiry" },
    { ...complete, valid_until: undefined },
    { ...complete, space_id: undefined },
    { ...complete, project_id: undefined },
    { ...complete, capabilities: Array(129).fill(complete.capabilities[0]) },
  ];
  for (const grant of invalid) {
    const { body } = await listTargets([{ device_id, online: true, grant_groups: [grant] }]);
    const result = body.result.structuredContent;
    assert.equal("client_device_routing" in result, false);
    assert.equal("connection_diagnostic" in result.targets[0], false);
    assert.equal(result.targets[0].device_id, device_id);
  }
});

test("an online aligned grant remains unverified, not presumed ready", async () => {
  const canonical = OWNER_MCP_GRANT_PROFILES["full-computer-control"];
  const { body } = await listTargets([{
    device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", online: true,
    grant_groups: [{
      profile_key: "full-computer-control", space_id: null, project_id: null,
      valid_until: null,
      capabilities: canonical.capabilities.map(item => ({
        capability: item.capability, access_mode: item.accessMode,
      })),
    }],
  }]);
  const target = body.result.structuredContent.targets[0];
  assert.deepEqual(target.connection_diagnostic, {
    state: "online_grant_unverified", attested: false, dispatch_proven: false,
  });
  assert.equal("profile_alignment" in target.grant_groups[0], false);
});

test("existing full-control Owner grant reports snapshot-only extensions without blanket reauthorization", async () => {
  const desktop = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const canonical = OWNER_MCP_GRANT_PROFILES["full-computer-control"];
  assert.ok(canonical);
  const oldCapabilities = canonical.capabilities
    .filter(item => !item.capability.startsWith("computer.transfer_"))
    .map(item => ({ capability: item.capability, access_mode: item.accessMode }));
  const { body } = await listTargets([{
    device_id: desktop, online: true, grant_groups: [{
      profile_key: "full-computer-control", space_id: null, project_id: null,
      valid_until: null, capabilities: oldCapabilities,
    }],
  }]);
  const group = body.result.structuredContent.targets[0].grant_groups[0];
  assert.equal(group.capabilities.length, oldCapabilities.length);
  assert.equal(group.profile_alignment.state, "grant_snapshot_subset");
  assert.equal(group.profile_alignment.profile_reauthorization_required, false);
  assert.equal(group.profile_alignment.capability_authorization, "per_action");
  assert.equal(group.profile_alignment.attested, false);
  assert.deepEqual(body.result.structuredContent.targets[0].connection_diagnostic, {
    state: "online_grant_unverified", attested: false, dispatch_proven: false,
  });
  assert.deepEqual(group.profile_alignment.ungranted_profile_capabilities, [
    { capability: "computer.transfer_abort", access_mode: "write" },
    { capability: "computer.transfer_begin", access_mode: "write" },
    { capability: "computer.transfer_chunk", access_mode: "write" },
    { capability: "computer.transfer_commit", access_mode: "write" },
    { capability: "computer.transfer_status", access_mode: "read" },
  ]);
  assert.equal(group.capabilities.some((item: { capability: string }) =>
    item.capability.startsWith("computer.transfer_")), false);
  assert.equal(body.result.structuredContent.client_device_routing.attested, false);
  assert.equal(body.result.structuredContent.client_device_routing.dispatch_authorized, false);
});

test("DEV full computer grant stays usable when its optional Blender extension is absent", async () => {
  const canonical = OWNER_MCP_GRANT_PROFILES["full-computer-control"];
  const baseComputer = canonical.capabilities
    .filter(item => !item.capability.startsWith("computer.blender_"))
    .map(item => ({ capability: item.capability, access_mode: item.accessMode }));
  const device = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const { body } = await listTargets([{
    device_id: device, online: true, channel: "development", grant_groups: [{
      profile_key: "full-computer-control", space_id: null, project_id: null,
      valid_until: null, capabilities: baseComputer,
    }],
  }]);
  const target = body.result.structuredContent.targets[0];
  const group = target.grant_groups[0];
  assert.equal(group.profile_alignment.state, "grant_snapshot_subset");
  assert.equal(group.profile_alignment.profile_reauthorization_required, false);
  assert.equal(group.profile_alignment.capability_authorization, "per_action");
  assert.deepEqual(group.profile_alignment.ungranted_profile_capabilities.map(
    (item: { capability: string }) => item.capability,
  ), canonical.capabilities.filter(item => item.capability.startsWith("computer.blender_")).map(item => item.capability));
  assert.deepEqual(target.connection_diagnostic, {
    state: "online_grant_unverified", attested: false, dispatch_proven: false,
  });
  assert.equal(target.grant_groups[0].capabilities.some((item: { capability: string }) =>
    item.capability === "computer.terminal_exec"), true);
});

test("aligned grants are quiet and expired or non-device grants never claim current profile drift", async () => {
  const canonical = OWNER_MCP_GRANT_PROFILES["full-computer-control"];
  const capabilities = canonical.capabilities.map(item => ({
    capability: item.capability, access_mode: item.accessMode,
  }));
  const group = (overrides: Record<string, unknown>) => ({
    profile_key: "full-computer-control", space_id: null, project_id: null,
    valid_until: null, capabilities, ...overrides,
  });
  const { body } = await listTargets([{
    device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    grant_groups: [
      group({}),
      group({ capabilities: [], valid_until: "2020-01-01T00:00:00Z" }),
      group({ capabilities: [], space_id: "space-one", project_id: "project-one" }),
      group({ capabilities: undefined }),
      group({ capabilities: Array(129).fill({ capability: "computer.windows", access_mode: "read" }) }),
    ],
  }]);
  for (const result of body.result.structuredContent.targets[0].grant_groups) {
    assert.equal("profile_alignment" in result, false);
  }
});

test("multiple action targets remain ambiguous, never automatically selected",async()=>{
  const action={profile_key:"computer-observe",space_id:null,project_id:null,
    valid_until:null,capabilities:[{capability:"computer.windows",access_mode:"read"}]};
  const targets=["dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"].map(device_id=>({
    device_id,online:true,grant_groups:[action]
  }));
  const result=(await listTargets(targets)).body.result.structuredContent;
  assert.equal(result.client_device_routing.state,"multiple_action_grant_candidates");
  assert.equal("owner_action" in result.client_device_routing, false);
  assert.equal("owner_action_scope" in result.client_device_routing, false);
  assert.equal(result.client_device_routing.authoritative_for_current_session,false);
  assert.equal(result.client_device_routing.current_session_authority,"authenticated_owner_client_and_exact_device_grant");
  assert.equal("candidate_device_id" in result.client_device_routing,false);
  assert.deepEqual(result.client_device_routing.options, targets.map(t=>({
    device_id:t.device_id,display_name:"ORDAX device",reported_online:true,
    device_kind:null,target_type:"ordax_runtime_endpoint",
  })));
  assert.equal(result.client_device_routing.dispatch_authorized,false);
});

test("offline granted devices are preserved but never counted as online routing candidates", async () => {
  const action={profile_key:"computer-observe",space_id:null,project_id:null,
    valid_until:null,capabilities:[{capability:"computer.windows",access_mode:"read"}]};
  const onlineId="dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const offlineId="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const result=(await listTargets([
    {device_id:onlineId,device_name:"Current computer",online:true,grant_groups:[action]},
    {device_id:offlineId,device_name:"Old computer",online:false,grant_groups:[action]},
  ])).body.result.structuredContent;
  assert.equal(result.client_device_routing.state,"single_action_grant_candidate");
  assert.equal(result.client_device_routing.candidate_device_id,onlineId);
  assert.equal(result.client_device_routing.reported_online,true);
  assert.equal("options" in result.client_device_routing,false);
  assert.equal(result.targets.length,2,"offline device remains visible in the inventory");
  const offline=result.targets.find((target: {device_id:string})=>target.device_id===offlineId);
  assert.equal(offline.connection_diagnostic.state,"reported_offline");
  assert.equal(offline.grant_groups[0].capabilities[0].capability,"computer.windows");
});

test("offline grants do not trigger Owner reauthorization when no device is online", async()=>{
  const action={profile_key:"computer-observe",space_id:null,project_id:null,
    valid_until:null,capabilities:[{capability:"computer.windows",access_mode:"read"}]};
  const offlineId="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const result=(await listTargets([{
    device_id:offlineId,online:false,grant_groups:[action],
  }])).body.result.structuredContent;
  assert.equal(result.client_device_routing.state,"no_online_action_grant_candidate");
  assert.equal("owner_action" in result.client_device_routing,false);
  assert.equal(result.targets[0].connection_diagnostic.state,"reported_offline");
});

test("device-reported Runtime manifest distinguishes grants from executable actions", async () => {
  const id = "99999999-9999-4999-8999-999999999999";
  const result = (await listTargets([{
    device_id: id,
    online: true,
    device_name: "OrdaX Desktop",
    runtime_capabilities: [
      "agent.status", "computer.access_status",
      "ordax.surface.open", "ordax.surface.status",
    ],
    grant_groups: [{
      profile_key: "computer-observe", space_id: null, project_id: null,
      valid_until: null,
      capabilities: [
        { capability: "computer.access_status", access_mode: "read" },
        { capability: "computer.processes", access_mode: "read" },
      ],
    }],
  }])).body.result.structuredContent;
  const target = result.targets[0];
  assert.equal(target.runtime_capability_diagnostic.state, "device_reported");
  assert.deepEqual(target.runtime_capability_diagnostic.unsupported_granted_actions, ["computer.processes"]);
  assert.equal(target.connection_diagnostic.state, "online_grant_runtime_mismatch");
  assert.equal(target.runtime_capability_diagnostic.availability_is_not_authorization, true);
  assert.equal(result.client_device_routing.dispatch_authorized, false);
});

test("heartbeat runtime identity distinguishes targets and invalid identity stays null", async () => {
  const result = (await listTargets([
    {
      device_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      device_name: "DevAgent",
      device_kind: "desktop",
      online: true,
      runtime_kind: "desktop-agent",
      agent_version: "1.31.0",
      grant_groups: [],
    },
    {
      device_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      device_name: "OrdaX Desktop",
      device_kind: "desktop",
      online: true,
      runtime_kind: "ordax-os",
      grant_groups: [],
    },
    {
      device_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      device_name: "Rogue",
      device_kind: "desktop",
      online: true,
      runtime_kind: "studio-x",
      agent_version: "  ",
      grant_groups: [],
    },
    {
      device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      device_name: "Control",
      device_kind: "desktop",
      online: true,
      runtime_kind: "desktop-agent",
      agent_version: "1.0\u0001",
      grant_groups: [],
    },
  ])).body.result.structuredContent;
  const targets = result.targets;
  assert.equal(targets[0].runtime_kind, "desktop-agent");
  assert.equal(targets[0].agent_version, "1.31.0");
  assert.equal(targets[1].runtime_kind, "ordax-os");
  assert.equal(targets[1].agent_version, null);
  assert.equal(targets[2].runtime_kind, null);
  assert.equal(targets[2].agent_version, null);
  assert.equal(targets[3].runtime_kind, "desktop-agent");
  assert.equal(targets[3].agent_version, null);
});

test("target projection preserves only validated Desktop instance and login metadata", async () => {
  const validId = "11111111-1111-4111-8111-111111111111";
  const invalidId = "not-a-device";
  const catalogDigest = "b".repeat(64);
  const subjectFingerprint = "c".repeat(64);
  const attestedAt = new Date().toISOString();
  const result = (await listTargets([
    {
      device_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      device_name: "Desktop valid",
      online: true,
      runtime_kind: "desktop-agent",
      instance_id: validId,
      catalog_digest: catalogDigest,
      desktop_session: {
        account_authenticated: true,
        pin_unlocked: false,
        subject_fingerprint: subjectFingerprint,
        attested_at: attestedAt,
      },
      grant_groups: [],
    },
    {
      device_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      device_name: "Desktop invalid",
      online: true,
      instance_id: invalidId,
      catalog_digest: "bad",
      desktop_session: {
        account_authenticated: "yes",
        pin_unlocked: false,
        subject_fingerprint: "email@example.invalid",
        attested_at: "not-a-date",
      },
      grant_groups: [],
    },
  ])).body.result.structuredContent;

  assert.deepEqual(
    {
      instance_id: result.targets[0].instance_id,
      catalog_digest: result.targets[0].catalog_digest,
      desktop_session: result.targets[0].desktop_session,
    },
    {
      instance_id: validId,
      catalog_digest: catalogDigest,
      desktop_session: {
        account_authenticated: true,
        pin_unlocked: false,
        subject_fingerprint: subjectFingerprint,
        attested_at: attestedAt,
      },
    },
  );
  assert.equal(result.targets[1].instance_id, null);
  assert.equal(result.targets[1].catalog_digest, null);
  assert.equal(result.targets[1].desktop_session, null);
});

