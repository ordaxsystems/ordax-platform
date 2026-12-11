import {
  APP_INTELLIGENCE_DEVICE_ACTIONS,
  COMPUTER_DEVICE_ACTIONS,
  OWNER_DEVICE_COMPUTER_GRANT_PROFILES,
  NATIVE_SURFACE_DEVICE_ACTIONS,
  NATIVE_INTELLIGENCE_DEVICE_ACTIONS,
  PROJECT_BROWSER_ACTIONS,
  PROJECT_BLENDER_ACTIONS,
  PROJECT_WORKSPACE_READ_ACTIONS,
  PROJECT_WORKSPACE_WRITE_ACTIONS,
  PROJECT_GIT_ACTIONS,
  DEVICE_BLENDER_ACTIONS,
  DEVICE_SYSTEM_METRICS_ACTIONS,
  PROJECT_ARTIFACT_ACTIONS,
  PROJECT_LOCAL_SERVICE_ACTIONS,
  PROJECT_CONTINUITY_ACTIONS,
  REPOSITORY_CATALOG_DEVICE_ACTIONS,
  USB_MEDIA_DEVICE_ACTIONS,
} from "./product_action_scope.ts";

export type OwnerGrantProfile = Readonly<{
  scope: "device" | "project";
  capabilities: readonly Readonly<{ capability: string; accessMode: "read" | "write" }>[];
}>;

const WRITE_ACTIONS = new Set<string>([
  "computer.click", "computer.clipboard_write", "computer.directory_create",
  "computer.drag", "computer.focus_window", "computer.hotkey", "computer.launch_app",
  "computer.mouse_move", "computer.path_move", "computer.path_remove", "computer.scroll",
  "computer.terminate_process", "computer.text_patch", "computer.text_write", "computer.type",
  "computer.transfer_begin", "computer.transfer_chunk", "computer.transfer_commit", "computer.transfer_abort",
  "browser.click", "browser.navigate", "browser.start", "browser.tab_open", "browser.stop", "browser.type",
  "computer.terminal_exec", "terminal.exec", "process.start", "process.write_stdin", "process.stop",
  "computer.process_start", "computer.process_write_stdin", "computer.process_stop",
  "continuity.update", "handoff.create", "ordax.surface.open",
  "blender.live_start", "blender.live_object_transform", "blender.live_create_primitive",
  "blender.live_rig_create", "blender.live_material_apply", "blender.live_save",
  "project.text_write", "project.text_patch",
  "workspace.text_write", "workspace.text_patch", "workspace.directory_create",
  "workspace.path_move", "workspace.path_remove", "git.command",
  "workspace.project_create", "workspace.bind_project",
]);

export function productCapabilityAccessMode(capability: string): "read" | "write" {
  const canonical = DEVICE_BLENDER_ACTIONS.has(capability)
    ? capability.replace("computer.blender_", "blender.live_") : capability;
  return WRITE_ACTIONS.has(canonical) ? "write" : "read";
}

function profile(scope: "device" | "project", capabilities: Iterable<string>): OwnerGrantProfile {
  const names = [...new Set(capabilities)].sort();
  return Object.freeze({
    scope,
    capabilities: Object.freeze(names.map((capability) => Object.freeze({
      capability, accessMode: productCapabilityAccessMode(capability),
    }))),
  });
}

// The broad computer grant contains computer-control capabilities only.
// DEV Blender remains the explicit, channel-limited extension; app intelligence
// and repository discovery keep their own least-privilege profiles below.
const computerWithoutUsb = [...COMPUTER_DEVICE_ACTIONS].filter((action) => !USB_MEDIA_DEVICE_ACTIONS.has(action));
const fullComputer = profile("device", [...computerWithoutUsb, ...DEVICE_BLENDER_ACTIONS]);
const computerProfiles = Object.fromEntries(Object.entries(OWNER_DEVICE_COMPUTER_GRANT_PROFILES)
  .map(([key, capabilities]) => [key, profile("device", capabilities)]));

export const OWNER_MCP_GRANT_PROFILES: Readonly<Record<string, OwnerGrantProfile>> = Object.freeze({
  "full-computer-control": fullComputer,
  ...computerProfiles,
  "app-intelligence-read": profile("device", APP_INTELLIGENCE_DEVICE_ACTIONS),
  "ordax-surface-read": profile("device", ["ordax.surface.status"]),
  "ordax-surface-control": profile("device", NATIVE_SURFACE_DEVICE_ACTIONS),
  "ordax-intelligence-consult": profile("device", NATIVE_INTELLIGENCE_DEVICE_ACTIONS),
  "usb-media-read": profile("device", USB_MEDIA_DEVICE_ACTIONS),
  // Read-only CPU/RAM/disk metrics. Dedicated least-privilege profile, like
  // usb-media-read: never folded into full-computer-control by inference.
  // The Owner grants it explicitly; stored groups gain nothing automatically.
  "device-system-metrics-read": profile("device", DEVICE_SYSTEM_METRICS_ACTIONS),
  "repository-catalog-read": profile("device", [...REPOSITORY_CATALOG_DEVICE_ACTIONS, "projects.list"]),
  // One-tap bundle for ordax_system_context: the three read capabilities
  // the composite tool dispatches. It adds no capability that does not
  // already have its own least-privilege profile; each section is still
  // authorized by its canonical handler.
  "system-context": profile("device", ["computer.system_metrics", "workspace.repository_catalog", "projects.list"]),
  // Creating or importing a project mutates the device workspace registry
  // and has no existing project binding, so it is device-scoped with its
  // own profile and never inherits full-computer-control.
  "project-workspace-admin": profile("device", ["workspace.project_create", "workspace.bind_project"]),
  "project-continuity": profile("project", PROJECT_CONTINUITY_ACTIONS),
  "forge-app-read": profile("device", ["forge.app_read"]),
  // Restarting the Forge Host stops a live process and relaunches it.
  // Dedicated least-privilege profile, like forge-app-read: never folded
  // into full-computer-control by inference. The Owner grants it explicitly.
  "forge-host-control": profile("device", ["forge.host_restart"]),
  // Project snapshots are a separate least-privilege Product grant. Runtime
  // still requires a live resource binding before it can read any local root.
  // The snapshot itself has no direct MCP tool; the 11 reads below do.
  "project-workspace-read": profile("project", ["workspace.project_snapshot", ...PROJECT_WORKSPACE_READ_ACTIONS]),
  "project-workspace-write": profile("project", PROJECT_WORKSPACE_WRITE_ACTIONS),
  "project-git": profile("project", PROJECT_GIT_ACTIONS),
  // Does not inherit project snapshots or terminal authority.
  "project-artifact-read": profile("project", PROJECT_ARTIFACT_ACTIONS),
  "project-local-service-read": profile("project", PROJECT_LOCAL_SERVICE_ACTIONS),
  "project-browser-automation": profile("project", PROJECT_BROWSER_ACTIONS),
  "device-native-terminal": profile("device", ["computer.terminal_exec"]),
  "device-native-process": profile("device", [
    "computer.process_start",
    "computer.process_status",
    "computer.process_list",
    "computer.process_logs",
    "computer.process_write_stdin",
    "computer.process_stop",
  ]),
  "device-blender-control": profile("device", DEVICE_BLENDER_ACTIONS),
  "project-blender-control": profile("project", PROJECT_BLENDER_ACTIONS),
  "project-native-terminal": profile("project", ["terminal.exec"]),
  "project-native-process": profile("project", [
    "process.start", "process.status", "process.list", "process.logs",
    "process.write_stdin", "process.stop",
  ]),
});

// Space-scoped device grants are intentionally narrower than device-wide grants.
export const SPACE_SCOPED_OWNER_GRANT_PROFILES: ReadonlySet<string> = new Set([
  "computer-observe",
]);

export function ownerMcpGrantProfile(key: string): OwnerGrantProfile | null {
  // Never resolve inherited Object.prototype members (e.g. "constructor")
  // as grant profiles supplied by an Owner request.
  return Object.hasOwn(OWNER_MCP_GRANT_PROFILES, key)
    ? OWNER_MCP_GRANT_PROFILES[key]
    : null;
}