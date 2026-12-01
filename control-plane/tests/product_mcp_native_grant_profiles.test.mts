import assert from "node:assert/strict";
import test from "node:test";
import { ownerMcpGrantProfile, productCapabilityAccessMode } from "../cloudflare/src/product_owner_grant_profiles.ts";

test("terminal grant cannot be inherited from local full-computer-control", () => {
  const owner = ownerMcpGrantProfile("full-computer-control");
  const terminal = ownerMcpGrantProfile("project-native-terminal");
  assert.equal(owner?.scope, "device");
  assert.equal(owner?.capabilities.some(c => c.capability === "computer.terminal_exec"), true);
  assert.equal(owner?.capabilities.some(c => c.capability === "computer.process_start"), true);
  assert.equal(ownerMcpGrantProfile("device-native-terminal"), null);
  assert.equal(ownerMcpGrantProfile("device-native-process"), null);
  assert.equal(terminal?.scope, "project");
  assert.deepEqual(terminal?.capabilities, [{ capability: "terminal.exec", accessMode: "write" }]);
});

test("supervisor grant retains independent read and write modes", () => {
  const supervisor = ownerMcpGrantProfile("project-native-process");
  assert.equal(supervisor?.scope, "project");
  assert.deepEqual(
    supervisor?.capabilities.map(c => [c.capability, c.accessMode]),
    [
      ["process.list", "read"], ["process.logs", "read"],
      ["process.start", "write"], ["process.status", "read"],
      ["process.stop", "write"], ["process.write_stdin", "write"],
    ],
  );
  for (const capability of ["terminal.exec", "process.start", "process.write_stdin", "process.stop"]) {
    assert.equal(productCapabilityAccessMode(capability), "write", capability);
  }
  for (const capability of ["process.list", "process.logs", "process.status"]) {
    assert.equal(productCapabilityAccessMode(capability), "read", capability);
  }
});

test("workspace snapshot grant is project-scoped and read-only", () => {
  const workspace = ownerMcpGrantProfile("project-workspace-read");
  assert.deepEqual(workspace, {
    scope: "project",
    capabilities: [{ capability: "workspace.project_snapshot", accessMode: "read" }],
  });
  assert.equal(productCapabilityAccessMode("workspace.project_snapshot"), "read");
  assert.equal(ownerMcpGrantProfile("full-computer-control")?.capabilities.some(
    item => item.capability === "workspace.project_snapshot",
  ), false);
});

test("OrdaX Native grants are not Windows Computer Control grants",()=>{
  const read=ownerMcpGrantProfile("ordax-surface-read");
  const control=ownerMcpGrantProfile("ordax-surface-control");
  assert.deepEqual(read,{
    scope:"device",capabilities:[{capability:"ordax.surface.status",accessMode:"read"}],
  });
  assert.deepEqual(control,{
    scope:"device",capabilities:[
      {capability:"ordax.surface.open",accessMode:"write"},
      {capability:"ordax.surface.status",accessMode:"read"},
    ],
  });
  for(const name of ["full-computer-control","computer-observe","device-native-terminal"]){
    assert.equal(ownerMcpGrantProfile(name)?.capabilities.some(x=>x.capability.startsWith("ordax.surface.")) ?? false,false,name);
  }
  assert.equal(productCapabilityAccessMode("ordax.surface.open"),"write");
});

test("OrdaX Aura consultation has one dedicated Device grant; no Computer Control inheritance", () => {
  const ai = ownerMcpGrantProfile("ordax-intelligence-consult");
  assert.deepEqual(ai,{
    scope:"device",
    capabilities:[{capability:"ordax.intelligence.respond",accessMode:"read"}],
  });
  for (const name of ["full-computer-control","ordax-surface-control","app-intelligence-read",
                      "computer-observe","device-native-terminal"]) {
    assert.equal(ownerMcpGrantProfile(name)?.capabilities.some(
      item=>item.capability==="ordax.intelligence.respond") ?? false,false,name);
  }
  assert.equal(productCapabilityAccessMode("ordax.intelligence.respond"),"read");
});

test("Blender Owner profile is project-scoped, typed, and isolated from Computer Control", () => {
  const blender = ownerMcpGrantProfile("project-blender-control");
  assert.equal(blender?.scope, "project");
  const actions = new Map(blender?.capabilities.map(x => [x.capability, x.accessMode]));
  assert.equal(actions.size, 10);
  assert.equal(actions.get("blender.live_rig_create"), "write");
  assert.equal(actions.get("blender.live_status"), "read");
  assert.equal(actions.get("blender.live_save"), "write");
  assert.equal(actions.has("blender.live_run_script"), false);
  assert.equal(ownerMcpGrantProfile("full-computer-control")?.capabilities.some(
    x => x.capability.startsWith("blender.")), false);
  assert.equal(productCapabilityAccessMode("blender.live_scene_snapshot"), "read");
  assert.equal(productCapabilityAccessMode("blender.live_rig_create"), "write");
});

test("one full computer activation includes typed device Blender and repository discovery", () => {
  const full = ownerMcpGrantProfile("full-computer-control");
  assert.equal(full?.scope, "device");
  const capabilities = new Map(full?.capabilities.map(item => [item.capability, item.accessMode]));
  assert.equal(capabilities.size, 50);
  for (const action of [
    "computer.terminal_exec", "computer.process_start", "computer.process_stop", "computer.activity_status",
    "computer.text_read", "computer.text_write", "computer.path_remove",
    "computer.blender_start", "computer.blender_save", "workspace.repository_catalog",
  ]) assert.ok(capabilities.has(action), action);
  assert.equal(capabilities.get("workspace.repository_catalog"), "read");
  assert.equal(ownerMcpGrantProfile("device-blender-control"), null);
  assert.equal(ownerMcpGrantProfile("repository-catalog-read"), null);
  assert.equal(ownerMcpGrantProfile("computer-observe"), null);
  assert.equal(ownerMcpGrantProfile("interactive-computer-control"), null);
  assert.equal(ownerMcpGrantProfile("computer-filesystem"), null);
  assert.equal(ownerMcpGrantProfile("computer-text-edit"), null);
  assert.equal(ownerMcpGrantProfile("computer-clipboard"), null);
  assert.equal(ownerMcpGrantProfile("computer-process-control"), null);
});
