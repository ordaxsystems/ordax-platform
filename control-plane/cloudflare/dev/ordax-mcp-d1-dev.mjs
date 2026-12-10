import {
  canonicalDeviceHeartbeatDigest,
  canonicalHeartbeatCapabilities,
  parseDesktopInstance,
} from "../src/product_device_presence_contract.ts";
import { canonicalDesktopSession } from "../src/product_desktop_session.ts";

const PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 64 * 1024;

function json(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function rpc(id, result) {
  return json({ jsonrpc: "2.0", id, result });
}

function rpcError(id, code, message) {
  return json({ jsonrpc: "2.0", id, error: { code, message } });
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

async function readD1Status(db) {
  const counts = await db.prepare(
    "SELECT " +
      "(SELECT COUNT(*) FROM product_devices) AS devices, " +
      "(SELECT COUNT(*) FROM product_owners) AS owners, " +
      "(SELECT COUNT(*) FROM product_spaces) AS spaces, " +
      "(SELECT COUNT(*) FROM product_projects) AS projects, " +
      "(SELECT COUNT(*) FROM product_action_requests) AS action_requests",
  ).first();

  const tableCount = await db.prepare(
    "SELECT COUNT(*) AS count FROM sqlite_master " +
      "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
  ).first();

  return {
    database: "ordax-product-state",
    backend: "cloudflare-d1",
    postgres_dependency: false,
    supabase_dependency: false,
    schema_tables: Number(tableCount?.count ?? 0),
    counts: {
      devices: Number(counts?.devices ?? 0),
      owners: Number(counts?.owners ?? 0),
      spaces: Number(counts?.spaces ?? 0),
      projects: Number(counts?.projects ?? 0),
      action_requests: Number(counts?.action_requests ?? 0),
    },
    capability_scope: "read-only-development-diagnostics",
  };
}

const PRODUCT_DEVICE_HEARTBEAT_PATH = "/v3/device/transport/heartbeat";
const DEVICE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_RUNTIME_KINDS = new Set(["ordax-os", "desktop-agent", "mobile-client", "other"]);

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest),
    (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function deviceTokenAccepted(db, deviceId, tokenSha256) {
  const row = await db.prepare(
    "SELECT 1 AS accepted FROM product_devices " +
      "WHERE device_id=? AND token_sha256=? AND state IN ('pending_owner','active') LIMIT 1",
  ).bind(deviceId, tokenSha256).first();
  return row?.accepted === 1;
}

async function handleDeviceHeartbeat(request, db) {
  if (request.method !== "POST") {
    return json({ ok: false, error: "method_not_allowed" }, 405);
  }

  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const token = request.headers.get("x-ordax-device-token") ?? "";
  if (!DEVICE_UUID_RE.test(deviceId) || token.length < 32 || token.length > 512 ||
      !/^[\x21-\x7e]+$/.test(token)) {
    return json({ ok: false, error: "device_auth_required" }, 401);
  }

  const tokenSha256 = await sha256Hex(token);
  const mediaType = (request.headers.get("content-type") ?? "")
    .split(";", 1)[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    return json({ ok: false, error: "content_type_invalid" }, 415);
  }

  const maxBytes = 196 * 1024;
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > maxBytes) {
    return json({ ok: false, error: "request_too_large" }, 413);
  }

  let body;
  try {
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > maxBytes) {
      return json({ ok: false, error: "request_too_large" }, 413);
    }
    body = JSON.parse(raw);
  } catch {
    const accepted = await deviceTokenAccepted(db, deviceId, tokenSha256).catch(() => false);
    return accepted
      ? json({ ok: false, error: "heartbeat_invalid" }, 400)
      : json({ ok: false, error: "invalid_device_token" }, 401);
  }

  const invalid = async () => {
    const accepted = await deviceTokenAccepted(db, deviceId, tokenSha256).catch(() => false);
    return accepted
      ? json({ ok: false, error: "heartbeat_invalid" }, 400)
      : json({ ok: false, error: "invalid_device_token" }, 401);
  };

  if (!isObject(body)) return invalid();

  const status = body.status;
  const agentVersion = typeof body.agent_version === "string" ? body.agent_version.trim() : "";
  const capabilityDigest = canonicalDeviceHeartbeatDigest(body);
  const actions = body.capabilities === undefined
    ? undefined
    : canonicalHeartbeatCapabilities(body.capabilities);
  if (actions === null) return invalid();
  if (actions !== undefined && (capabilityDigest === null ||
      await sha256Hex(JSON.stringify(actions)) !== capabilityDigest)) return invalid();

  const desktopSession = canonicalDesktopSession(body.desktop_session);
  const desktopInstance = parseDesktopInstance(body);
  const rawCapacity = body.max_concurrent_jobs;
  if (rawCapacity !== undefined && (typeof rawCapacity !== "number" ||
      !Number.isInteger(rawCapacity) || rawCapacity < 1 || rawCapacity > 32)) return invalid();

  const runtimeKind = body.runtime_kind === undefined ? "desktop-agent" : body.runtime_kind;
  if ((status !== "online" && status !== "busy" && status !== "offline") ||
      agentVersion.length < 1 || agentVersion.length > 80 ||
      capabilityDigest === null ||
      typeof runtimeKind !== "string" || !DEVICE_RUNTIME_KINDS.has(runtimeKind) ||
      (body.runtime_kind !== undefined &&
        !Object.prototype.hasOwnProperty.call(body, "capabilities_digest")) ||
      desktopInstance === null) return invalid();

  const now = Date.now();
  const online = status !== "offline" ? 1 : 0;
  const maxConcurrentJobs = rawCapacity === undefined ? 4 : rawCapacity;
  try {
    const result = await db.prepare(
      "INSERT INTO product_device_presence " +
        "(device_id,online,last_seen_at_ms,runtime_kind,agent_version,capability_digest," +
        "capabilities_json,max_concurrent_jobs,instance_id,catalog_digest,desktop_session_json,updated_at_ms) " +
        "SELECT d.device_id,?,?,?,?,?,?,?,?,?,?,? FROM product_devices d " +
        "WHERE d.device_id=? AND d.token_sha256=? AND d.state IN ('pending_owner','active') " +
        "ON CONFLICT(device_id) DO UPDATE SET " +
        "online=excluded.online,last_seen_at_ms=excluded.last_seen_at_ms," +
        "runtime_kind=excluded.runtime_kind,agent_version=excluded.agent_version," +
        "capability_digest=excluded.capability_digest," +
        "capabilities_json=CASE WHEN ?=1 THEN excluded.capabilities_json ELSE product_device_presence.capabilities_json END," +
        "max_concurrent_jobs=excluded.max_concurrent_jobs," +
        "instance_id=excluded.instance_id,catalog_digest=excluded.catalog_digest," +
        "desktop_session_json=excluded.desktop_session_json,updated_at_ms=excluded.updated_at_ms",
    ).bind(
      online,
      now,
      runtimeKind,
      agentVersion,
      capabilityDigest,
      actions === undefined ? null : JSON.stringify(actions),
      maxConcurrentJobs,
      desktopInstance.instanceId,
      desktopInstance.catalogDigest,
      desktopSession === null ? null : JSON.stringify(desktopSession),
      now,
      deviceId,
      tokenSha256,
      actions === undefined ? 0 : 1,
    ).run();

    const changes = Number(result.meta?.changes ?? 0);
    if (changes !== 1) return json({ ok: false, error: "invalid_device_token" }, 401);
    return json({ ok: true, recorded: true, server_time: new Date().toISOString() });
  } catch {
    return json({ ok: false, error: "product_capacity_unavailable" }, 503);
  }
}

const TOOLS = [
  {
    name: "ordax_dev_status",
    description:
      "Diagnóstico somente leitura do MCP de desenvolvimento e do banco D1. Não executa ações em computadores.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "ordax_dev_targets",
    description:
      "Lista dispositivos registrados no D1 com presença resumida. Somente leitura; não envia comandos.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "ordax_dev_recent_actions",
    description:
      "Lista recibos recentes sem expor payloads ou credenciais. Somente leitura.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: "ordax_dev_schema",
    description:
      "Lista as tabelas existentes no banco D1 de desenvolvimento. Somente leitura.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
];

async function callTool(db, name) {
  if (name === "ordax_dev_status") return readD1Status(db);

  if (name === "ordax_dev_targets") {
    const result = await db.prepare(
      "SELECT d.state, COUNT(*) AS total, " +
        "SUM(CASE WHEN p.online = 1 THEN 1 ELSE 0 END) AS online " +
        "FROM product_devices d " +
        "LEFT JOIN product_device_presence p ON p.device_id = d.device_id " +
        "GROUP BY d.state ORDER BY d.state",
    ).all();
    return { states: result.results ?? [], read_only: true };
  }

  if (name === "ordax_dev_recent_actions") {
    const result = await db.prepare(
      "SELECT status, COUNT(*) AS count " +
        "FROM product_action_requests GROUP BY status ORDER BY status",
    ).all();
    return { status_counts: result.results ?? [], read_only: true };
  }

  if (name === "ordax_dev_schema") {
    const result = await db.prepare(
      "SELECT name FROM sqlite_master " +
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    ).all();
    return {
      tables: (result.results ?? []).map((row) => row.name),
      read_only: true,
    };
  }

  throw new Error("tool_not_found");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      try {
        return json({ ok: true, ...(await readD1Status(env.DB)) });
      } catch {
        return json(
          { ok: false, backend: "cloudflare-d1", error: "d1_unavailable" },
          503,
        );
      }
    }

    if (url.pathname === PRODUCT_DEVICE_HEARTBEAT_PATH) {
      return handleDeviceHeartbeat(request, env.DB);
    }

    if (url.pathname !== "/mcp") return json({ error: "not_found" }, 404);
    if (request.method !== "POST") {
      return json({ error: "method_not_allowed" }, 405);
    }

    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (declaredLength > MAX_BODY_BYTES) {
      return json({ error: "request_too_large" }, 413);
    }

    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) {
      return json({ error: "request_too_large" }, 413);
    }

    let message;
    try {
      message = JSON.parse(raw);
    } catch {
      return rpcError(null, -32700, "parse_error");
    }

    if (!isObject(message) || message.jsonrpc !== "2.0" ||
        typeof message.method !== "string") {
      return rpcError(message?.id ?? null, -32600, "invalid_request");
    }

    const id = Object.hasOwn(message, "id") ? message.id : null;

    if (message.method === "notifications/initialized" ||
        message.method === "notifications/cancelled") {
      return new Response(null, {
        status: 202,
        headers: { "cache-control": "no-store" },
      });
    }

    if (message.method === "ping") return rpc(id, {});
    if (message.method === "initialize") {
      return rpc(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "ordax-mcp-d1-dev", version: "0.1.0" },
        instructions:
          "Ambiente de desenvolvimento Cloudflare D1. Ferramentas somente leitura. Nenhuma ferramenta executa ações em computadores reais.",
      });
    }
    if (message.method === "tools/list") return rpc(id, { tools: TOOLS });

    if (message.method === "tools/call") {
      if (!isObject(message.params) ||
          typeof message.params.name !== "string" ||
          (message.params.arguments !== undefined &&
            (!isObject(message.params.arguments) ||
              Object.keys(message.params.arguments).length !== 0))) {
        return rpcError(id, -32602, "invalid_params");
      }

      try {
        const value = await callTool(env.DB, message.params.name);
        return rpc(id, {
          content: [{ type: "text", text: JSON.stringify(value) }],
          structuredContent: value,
          isError: false,
        });
      } catch (error) {
        const code = error instanceof Error && error.message === "tool_not_found"
          ? "tool_not_found"
          : "d1_query_failed";
        return rpc(id, {
          content: [{ type: "text", text: JSON.stringify({ error: code }) }],
          isError: true,
        });
      }
    }

    return rpcError(id, -32601, "method_not_found");
  },
};
