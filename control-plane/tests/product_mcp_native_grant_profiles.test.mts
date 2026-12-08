import assert from "node:assert/strict";
import test from "node:test";
import { ownerMcpGrantProfile, productCapabilityAccessMode } from "../cloudflare/src/product_owner_grant_profiles.ts";

test("terminal grant cannot be inherited from local full-computer-control", () => {
  const owner = ownerMcpGrantProfile("full-computer-control");
  const terminal = ownerMcpGrantProfile("project-native-terminal");
  assert.equal(owner?.scope, "device");
  assert.equal(owner?.capabilities.some(c => c.capability === "terminal.exec"), false);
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
    capabilities: [
    { capability: "agent.project_health", accessMode: "read" },
    { capability: "git.diff", accessMode: "read" },
    { capability: "git.status", accessMode: "read" },
    { capability: "project.inventory", accessMode: "read" },
    { capability: "project.preview_status", accessMode: "read" },
    { capability: "project.search_text", accessMode: "read" },
    { capability: "project.text_read", accessMode: "read" },
    { capability: "project.text_read_batch", accessMode: "read" },
    { capability: "workspace.directory_list", accessMode: "read" },
    { capability: "workspace.file_stat", accessMode: "read" },
    { capability: "workspace.project_snapshot", accessMode: "read" },
    { capability: "workspace.text_read", accessMode: "read" },
    ],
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
    assert.equal(ownerMcpGrantProfile(name)?.capabilities.some(x=>x.capability.startsWith("ordax.surface.")),false,name);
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
      item=>item.capability==="ordax.intelligence.respond"),false,name);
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

test("Blender on a device has independent typed read/write authority", () => {
  const local = ownerMcpGrantProfile("device-blender-control");
  const project = ownerMcpGrantProfile("project-blender-control");
  assert.equal(local?.scope, "device");
  assert.equal(local?.capabilities.length, 10);
  for (const item of project!.capabilities) {
    const deviceAction = item.capability.replace("blender.live_", "computer.blender_");
    assert.deepEqual(local?.capabilities.find(x => x.capability === deviceAction),
      { capability: deviceAction, accessMode: item.accessMode });
    assert.equal(ownerMcpGrantProfile("full-computer-control")?.capabilities.some(x => x.capability === deviceAction), true);
  }
});
