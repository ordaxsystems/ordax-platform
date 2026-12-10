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

const PRODUCT_DEVICE_PRESENCE_PATH = "/v3/product/device/presence";
const DEVICE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DEVICE_HEX64_RE = /^[0-9a-f]{64}$/;

async function handleDevicePresence(request, db) {
  if (request.method !== "POST") {
    return json({ ok: false, error: "method_not_allowed" }, 405);
  }
  const deviceId = (request.headers.get("x-ordax-device-id") ?? "").trim().toLowerCase();
  const token = request.headers.get("x-ordax-device-token") ?? "";
  if (!DEVICE_UUID_RE.test(deviceId) || token.length < 32 || token.length > 512 ||
      !/^[\\x21-\\x7e]+$/.test(token)) {
    return json({ ok: false, error: "product_device_unauthorized" }, 401);
  }
  const mediaType = (request.headers.get("content-type") ?? "")
    .split(";", 1)[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    return json({ ok: false, error: "content_type_invalid" }, 415);
  }
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (contentLength > 16 * 1024) {
    return json({ ok: false, error: "request_too_large" }, 413);
  }
  let body;
  try {
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > 16 * 1024) {
      return json({ ok: false, error: "request_too_large" }, 413);
    }
    body = JSON.parse(raw);
  } catch {
    return json({ ok: false, error: "request_invalid" }, 400);
  }
  const required = ["online", "runtime_kind", "agent_version", "capability_digest"];
  const optional = ["instance_id", "catalog_digest"];
  if (!isObject(body) ||
      Object.keys(body).some((key) => !required.includes(key) && !optional.includes(key)) ||
      !required.every((key) => Object.hasOwn(body, key)) ||
      typeof body.online !== "boolean" ||
      !(body.runtime_kind === null ||
        ["ordax-os", "desktop-agent", "mobile-client", "other"].includes(body.runtime_kind)) ||
      !(body.agent_version === null ||
        (typeof body.agent_version === "string" && body.agent_version.length > 0 &&
          body.agent_version.length <= 80 && body.agent_version.trim() === body.agent_version &&
          !/[\\x00-\\x1f\\x7f]/.test(body.agent_version))) ||
      !(body.capability_digest === null ||
        (typeof body.capability_digest === "string" && DEVICE_HEX64_RE.test(body.capability_digest)))) {
    return json({ ok: false, error: "product_presence_invalid" }, 400);
  }
  const hasInstance = body.instance_id !== undefined && body.instance_id !== null;
  const hasCatalog = body.catalog_digest !== undefined && body.catalog_digest !== null;
  if (hasInstance !== hasCatalog ||
      (hasInstance && (!DEVICE_UUID_RE.test(String(body.instance_id)) ||
        typeof body.catalog_digest !== "string" || !DEVICE_HEX64_RE.test(body.catalog_digest)))) {
    return json({ ok: false, error: "product_presence_invalid" }, 400);
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const tokenSha256 = Array.from(new Uint8Array(digest),
    (byte) => byte.toString(16).padStart(2, "0")).join("");
  const now = Date.now();
  try {
    const result = await db.prepare(
      "INSERT INTO product_device_presence " +
        "(device_id,online,last_seen_at_ms,runtime_kind,agent_version,capability_digest,instance_id,catalog_digest,updated_at_ms) " +
        "SELECT d.device_id,?,?,?,?,?,?,?,? FROM product_devices d " +
        "WHERE d.device_id=? AND d.token_sha256=? AND d.state IN ('pending_owner','active') " +
        "ON CONFLICT(device_id) DO UPDATE SET " +
        "online=excluded.online,last_seen_at_ms=excluded.last_seen_at_ms," +
        "runtime_kind=excluded.runtime_kind,agent_version=excluded.agent_version," +
        "capability_digest=excluded.capability_digest,instance_id=excluded.instance_id," +
        "catalog_digest=excluded.catalog_digest,updated_at_ms=excluded.updated_at_ms"
    ).bind(
      body.online ? 1 : 0,
      now,
      body.runtime_kind,
      body.agent_version,
      body.capability_digest,
      hasInstance ? String(body.instance_id).toLowerCase() : null,
      hasCatalog ? String(body.catalog_digest).toLowerCase() : null,
      now,
      deviceId,
      tokenSha256,
    ).run();
    const changes = Number(result.meta?.changes ?? 0);
    if (changes !== 1) {
      return json({ ok: false, error: "product_device_unauthorized" }, 401);
    }
    return json({ ok: true, device_id: deviceId, changed: true });
  } catch {
    return json({ ok: false, error: "product_presence_unavailable" }, 503);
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
      "SELECT d.device_id, d.display_name, d.device_kind, d.channel, d.state, " +
        "p.online, p.last_seen_at_ms, p.runtime_kind, p.agent_version " +
        "FROM product_devices d " +
        "LEFT JOIN product_device_presence p ON p.device_id = d.device_id " +
        "ORDER BY d.display_name LIMIT 100",
    ).all();
    return { devices: result.results ?? [], read_only: true };
  }

  if (name === "ordax_dev_recent_actions") {
    const result = await db.prepare(
      "SELECT request_id, device_id, capability, access_mode, status, " +
        "created_at_ms, started_at_ms, finished_at_ms, error_code " +
        "FROM product_action_requests ORDER BY created_at_ms DESC LIMIT 20",
    ).all();
    return { actions: result.results ?? [], read_only: true };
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

    if (url.pathname === PRODUCT_DEVICE_PRESENCE_PATH) {
      return handleDevicePresence(request, env.DB);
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
