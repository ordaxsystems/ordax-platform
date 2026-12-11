import {
  handleProductOwnerGrantAdmin,
  PRODUCT_OWNER_MCP_DEVICES_PATH,
  PRODUCT_OWNER_REMOTE_AUTHORITY_PATH,
  PRODUCT_OWNER_REMOTE_GRANT_GROUPS_PATH,
} from "../src/product_owner_grant_admin.ts";
import {
  listOwnerMcpDevicesD1,
  listOwnerMcpRemoteAuthorityD1,
  replaceOwnerMcpGrantGroupD1,
  revokeOwnerMcpGrantGroupD1,
  revokeOwnerProductDeviceD1,
  type ProductD1Database,
} from "./product_d1_action_store.ts";

type OwnerGrantAdminEnv = Parameters<typeof handleProductOwnerGrantAdmin>[1] & {
  DB: ProductD1Database;
};
type OwnerGrantAdminDeps = NonNullable<Parameters<typeof handleProductOwnerGrantAdmin>[2]>;

export function isProductOwnerGrantAdminD1Path(pathname: string): boolean {
  return pathname === PRODUCT_OWNER_REMOTE_AUTHORITY_PATH
    || pathname === PRODUCT_OWNER_MCP_DEVICES_PATH
    || pathname.startsWith(PRODUCT_OWNER_MCP_DEVICES_PATH + "/")
    || pathname === PRODUCT_OWNER_REMOTE_GRANT_GROUPS_PATH
    || pathname.startsWith(PRODUCT_OWNER_REMOTE_GRANT_GROUPS_PATH + "/");
}

/**
 * DEV-only adapter: the canonical handler retains JWT authentication,
 * Owner authorization, strict request parsing and public response schemas.
 * Only its persistence functions are replaced with D1 implementations.
 */
export function handleProductOwnerGrantAdminD1(
  request: Request,
  env: OwnerGrantAdminEnv,
): Promise<Response> {
  const db = env.DB;
  const deps: OwnerGrantAdminDeps = {
    listAuthority: (async (_currentEnv, ownerUserId, deviceId) =>
      listOwnerMcpRemoteAuthorityD1(db, ownerUserId, deviceId)) as OwnerGrantAdminDeps["listAuthority"],
    listDevices: (async (_currentEnv, ownerUserId) =>
      listOwnerMcpDevicesD1(db, ownerUserId)) as OwnerGrantAdminDeps["listDevices"],
    allowSpaceScopedGrants: true,
    revokeDevice: (async (_currentEnv, ownerUserId, deviceId) =>
      revokeOwnerProductDeviceD1(db, ownerUserId, deviceId)) as OwnerGrantAdminDeps["revokeDevice"],
    replaceGrantGroup: (async (_currentEnv, input) => {
      const validUntilMs = input.validUntil === null ? null : Date.parse(input.validUntil);
      if (validUntilMs !== null && !Number.isSafeInteger(validUntilMs)) {
        return { ok: false, error: "remote_grant_invalid" };
      }
      return replaceOwnerMcpGrantGroupD1(db, {
        ownerUserId: input.ownerUserId,
        deviceId: input.deviceId,
        clientId: input.clientId,
        profileKey: input.profileKey,
        spaceId: input.spaceId,
        projectId: input.projectId,
        capabilities: input.capabilities,
        validUntilMs,
      });
    }) as OwnerGrantAdminDeps["replaceGrantGroup"],
    revokeGrantGroup: (async (_currentEnv, ownerUserId, clientId, grantGroupId) =>
      revokeOwnerMcpGrantGroupD1(db, ownerUserId, clientId, grantGroupId)) as OwnerGrantAdminDeps["revokeGrantGroup"],
    unavailableError: "product_d1_unavailable",
  };
  return handleProductOwnerGrantAdmin(request, env, deps);
}
