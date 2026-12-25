import {
  buildContext,
  buildContextFromSnapshot,
  logEvent,
  manageRule,
  queryEvents,
  queryEventsFromSnapshot,
  retireService,
  search,
  searchInSnapshot,
  upsertHost,
  upsertService,
} from "./db.ts";
import { OpsError, ValidationError } from "./guard.ts";
import { fetchLive } from "./live.ts";
import type { SnapshotCache } from "./snapshot.ts";
import type {
  AppDeps,
  IncidentInput,
  JsonRpcId,
  JsonRpcResponse,
  McpToolCallResult,
  ToolDefinition,
  UpsertHostInput,
  UpsertServiceInput,
  WorkerEnv,
} from "./types.ts";

export const SERVER_INFO = Object.freeze({ name: "vps-ops-mcp", version: "2.0.0" });
export const SERVER_INSTRUCTIONS =
  "VPS Ops Memory (Source of Truth). Before inspecting or changing any VPS (or alias), call ops_context(host?, service?). Call ops_live for real-time CPU/RAM/disk/traffic. Never restore TOMBSTONE services or write secrets/keys/passwords/proxy URIs. After ANY VPS change, service deploy/retire, incident resolution, or newly discovered gotcha, MUST write back via ops_upsert_*/ops_retire_service/ops_manage_rule/ops_log_event (skip writeback for pure read-only checks).";
export const SUPPORTED_PROTOCOLS = new Set(["2024-11-05", "2025-03-26", "2025-06-18"]);

export const TOOL_DEFINITIONS: readonly ToolDefinition[] = [
  {
    name: "ops_context",
    description:
      "Retrieve minimal, token-budgeted VPS operational context. " +
      "No args = Fleet Index + global redlines; host only = Host Card + active services + host rules; " +
      "host + service = Surgical Service Context (or TOMBSTONE warning if retired).",
    inputSchema: {
      type: "object",
      properties: {
        host: {
          type: "string",
          description: "Canonical host name or alias (e.g. hk-vps-01, 香港机).",
        },
        service: {
          type: "string",
          description: "Service name on the specified host.",
        },
        max_tokens: {
          type: "integer",
          minimum: 100,
          default: 1800,
          description: "Strict token budget.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ops_live",
    description:
      "Fetch live CPU/RAM/Swap/Disk/Load/Network telemetry from Prism Monitor and update cached host snapshot.",
    inputSchema: {
      type: "object",
      properties: {
        host: {
          type: "string",
          description: "Optional host name or alias; omit for all active hosts.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ops_search",
    description:
      "Search hosts, services, rules, incidents, and tombstones (supports English and Chinese queries).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Search query string." },
        include_retired: {
          type: "boolean",
          default: false,
          description: "Include retired hosts/services/inactive rules.",
        },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 10 },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "ops_events",
    description:
      "Query latest operational audit events, optionally filtered by host and/or service.",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "Optional host name or alias." },
        service: { type: "string", description: "Optional service name." },
        limit: { type: "integer", minimum: 1, maximum: 200, default: 10 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ops_upsert_host",
    description:
      "Create or update a VPS host record. Rejects secret material and persists to Cloudflare D1.",
    inputSchema: {
      type: "object",
      properties: {
        canonical_name: { type: "string" },
        aliases: { type: "array", items: { type: "string" } },
        status: { type: "string", enum: ["active", "decommissioned", "destroyed"] },
        env: { type: "string" },
        risk_level: { type: "string" },
        ssh_alias: { type: "string" },
        ssh_user: { type: "string" },
        ssh_key_ref: { type: "string" },
        ip: { type: "string" },
        provider: { type: "string" },
        billing_summary: { type: "string" },
        expiry_date: { type: "string" },
        renewal_auto: { type: "boolean" },
        specs_note: { type: "string" },
        region: { type: "string" },
        monitor_name: { type: "string" },
        security_summary: { type: "string" },
      },
      required: ["canonical_name"],
      additionalProperties: false,
    },
  },
  {
    name: "ops_upsert_service",
    description:
      "Create or update a service record on a host. Rejects secret material and persists to Cloudflare D1.",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "Canonical host name or alias." },
        name: { type: "string" },
        status: { type: "string", enum: ["active", "migrated", "deleted"] },
        kind: { type: "string" },
        deploy_path: { type: "string" },
        compose_or_unit: { type: "string" },
        listen_addr: { type: "string" },
        public_urls: { type: "array", items: { type: "string" } },
        domain: { type: "string" },
        tls_cert_lineage: { type: "string" },
        tls_expiry: { type: "string" },
        summary: { type: "string" },
        runbook_cmds: { type: "array", items: { type: "string" } },
        notes: { type: "string" },
      },
      required: ["host", "name"],
      additionalProperties: false,
    },
  },
  {
    name: "ops_retire_service",
    description:
      "Retire (delete or migrate) a service into a tombstone record so agents never accidentally restore it.",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "Canonical host name or alias." },
        name: { type: "string" },
        status: { type: "string", enum: ["deleted", "migrated"], default: "deleted" },
        reason: { type: "string" },
        do_not_restore: { type: "boolean", default: true },
        retired_date: {
          type: "string",
          description: "YYYY-MM-DD (defaults to today UTC).",
        },
      },
      required: ["host", "name", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "ops_manage_rule",
    description:
      "Add a new operational rule (global/host/service) or supersede an existing rule by id.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["add", "supersede"] },
        scope: { type: "string", enum: ["global", "host", "service"] },
        host: { type: "string" },
        service: { type: "string" },
        severity: { type: "string", enum: ["redline", "gotcha", "preference"] },
        title: { type: "string" },
        content: { type: "string" },
        rule_id: { type: "integer" },
        superseded_by: { type: "integer" },
        reason: { type: "string" },
      },
      required: ["action"],
      additionalProperties: false,
    },
  },
  {
    name: "ops_log_event",
    description:
      "Append an audit event (and optional incident record). Rejects secret material.",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "Optional host name or alias." },
        service: { type: "string" },
        action: { type: "string" },
        summary: { type: "string" },
        actor: { type: "string", default: "agent" },
        details: { type: "object" },
        incident: {
          type: "object",
          properties: {
            title: { type: "string" },
            root_cause: { type: "string" },
            resolution: { type: "string" },
            date: { type: "string" },
          },
          required: ["title"],
        },
      },
      required: ["action", "summary"],
      additionalProperties: false,
    },
  },
];

export type McpCacheStatus = "hit" | "miss" | "write" | "none";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalString(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  return String(value);
}

function optionalNumber(value: unknown): number | null {
  if (value === undefined || value === null) return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function parseJsonRpcId(raw: unknown): JsonRpcId {
  if (typeof raw === "string" || typeof raw === "number") {
    return raw;
  }
  return null;
}

async function callTool(
  env: WorkerEnv,
  name: string,
  args: unknown,
  deps: AppDeps,
  snapshotCache?: SnapshotCache
): Promise<{ result: McpToolCallResult; cacheStatus: McpCacheStatus }> {
  const db = env.DB;
  if (!isRecord(args)) {
    throw new ValidationError("Tool arguments must be a JSON object");
  }

  if (name === "ops_context") {
    const opts = {
      host: optionalString(args.host),
      service: optionalString(args.service),
      max_tokens: args.max_tokens !== undefined ? Number(args.max_tokens) : 1800,
    };
    let result;
    let cacheStatus: McpCacheStatus = "miss";
    if (snapshotCache) {
      const loaded = await snapshotCache.get(db);
      cacheStatus = loaded.cacheStatus;
      result = buildContextFromSnapshot(loaded.snapshot, opts);
    } else {
      result = await buildContext(db, opts);
    }
    const footer = `\n\n<!-- tokens: ${result.est_tokens}/${result.budget_tokens} truncated: ${String(result.truncated)} | writeback after changes: ops_upsert_*/ops_manage_rule/ops_log_event -->`;
    return {
      result: {
        content: [{ type: "text", text: result.text + footer }],
        isError: false,
      },
      cacheStatus,
    };
  }

  if (name === "ops_search") {
    if (typeof args.query !== "string" || !args.query.trim()) {
      throw new ValidationError("ops_search requires a non-empty 'query' string");
    }
    const opts = {
      query: args.query,
      include_retired: Boolean(args.include_retired ?? false),
      limit: args.limit !== undefined ? Number(args.limit) : 10,
    };
    let hits;
    let cacheStatus: McpCacheStatus = "miss";
    if (snapshotCache) {
      const loaded = await snapshotCache.get(db);
      cacheStatus = loaded.cacheStatus;
      hits = searchInSnapshot(loaded.snapshot, opts);
    } else {
      hits = await search(db, opts);
    }
    return {
      result: {
        content: [{ type: "text", text: JSON.stringify(hits) }],
        isError: false,
      },
      cacheStatus,
    };
  }

  if (name === "ops_events") {
    const opts = {
      host: optionalString(args.host),
      service: optionalString(args.service),
      limit: args.limit !== undefined ? Number(args.limit) : 10,
    };
    let events;
    let cacheStatus: McpCacheStatus = "miss";
    if (snapshotCache) {
      const loaded = await snapshotCache.get(db);
      cacheStatus = loaded.cacheStatus;
      events = queryEventsFromSnapshot(loaded.snapshot, opts);
    } else {
      events = await queryEvents(db, opts);
    }
    return {
      result: {
        content: [{ type: "text", text: JSON.stringify(events) }],
        isError: false,
      },
      cacheStatus,
    };
  }

  let result: unknown;
  if (name === "ops_live") {
    result = await fetchLive(db, {
      host: optionalString(args.host),
      url: env.PRISM_API_URL ?? "",
      fetchFn: deps.fetchFn ?? fetch,
      serviceBinding: deps.fetchFn ? null : env.PRISM_MONITOR ?? null,
    });
    snapshotCache?.invalidate();
  } else if (name === "ops_upsert_host") {
    result = await upsertHost(db, args as unknown as UpsertHostInput);
    snapshotCache?.invalidate();
  } else if (name === "ops_upsert_service") {
    result = await upsertService(db, args as unknown as UpsertServiceInput);
    snapshotCache?.invalidate();
  } else if (name === "ops_retire_service") {
    result = await retireService(db, {
      host: String(args.host ?? ""),
      name: String(args.name ?? ""),
      reason: String(args.reason ?? ""),
      status: String(args.status ?? "deleted"),
      do_not_restore: args.do_not_restore !== undefined ? Boolean(args.do_not_restore) : true,
      retired_date: optionalString(args.retired_date),
    });
    snapshotCache?.invalidate();
  } else if (name === "ops_manage_rule") {
    result = await manageRule(db, {
      action: String(args.action ?? ""),
      scope: optionalString(args.scope),
      host: optionalString(args.host),
      service: optionalString(args.service),
      severity: optionalString(args.severity),
      title: optionalString(args.title),
      content: optionalString(args.content),
      rule_id: optionalNumber(args.rule_id),
      superseded_by: optionalNumber(args.superseded_by),
      reason: String(args.reason ?? ""),
    });
    snapshotCache?.invalidate();
  } else if (name === "ops_log_event") {
    const details = isRecord(args.details) ? args.details : null;
    const incident = isRecord(args.incident) ? (args.incident as unknown as IncidentInput) : null;
    result = await logEvent(db, {
      action: String(args.action ?? ""),
      summary: String(args.summary ?? ""),
      host: optionalString(args.host),
      service: String(args.service ?? ""),
      actor: String(args.actor ?? "agent"),
      details,
      incident,
    });
    snapshotCache?.invalidate();
  } else {
    throw new ValidationError(`Unknown tool: ${JSON.stringify(name)}`);
  }

  return {
    result: {
      content: [{ type: "text", text: JSON.stringify(result) }],
      isError: false,
    },
    cacheStatus: "write",
  };
}

async function handleJsonRpcMessage(
  msg: unknown,
  env: WorkerEnv,
  deps: AppDeps,
  snapshotCache?: SnapshotCache
): Promise<{
  response: JsonRpcResponse | null;
  protocolVersion: string | null;
  cacheStatus: McpCacheStatus;
}> {
  if (!isRecord(msg)) {
    return {
      response: {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request" },
      },
      protocolVersion: null,
      cacheStatus: "none",
    };
  }

  const method = msg.method;
  const hasId =
    Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined && msg.id !== null;
  const msgId = hasId ? parseJsonRpcId(msg.id) : null;
  const params = isRecord(msg.params) ? msg.params : {};

  if (method === "initialize") {
    const clientProto = String(params.protocolVersion ?? "2024-11-05");
    const proto = SUPPORTED_PROTOCOLS.has(clientProto) ? clientProto : "2024-11-05";
    return {
      response: {
        jsonrpc: "2.0",
        id: msgId,
        result: {
          protocolVersion: proto,
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER_INFO,
          instructions: SERVER_INSTRUCTIONS,
        },
      },
      protocolVersion: proto,
      cacheStatus: "none",
    };
  }

  if (typeof method === "string" && method.startsWith("notifications/")) {
    return { response: null, protocolVersion: null, cacheStatus: "none" };
  }

  if (method === "ping") {
    return {
      response: hasId ? { jsonrpc: "2.0", id: msgId, result: {} } : null,
      protocolVersion: null,
      cacheStatus: "none",
    };
  }

  if (method === "tools/list") {
    return {
      response: {
        jsonrpc: "2.0",
        id: msgId,
        result: { tools: TOOL_DEFINITIONS },
      },
      protocolVersion: null,
      cacheStatus: "none",
    };
  }

  if (method === "tools/call") {
    const toolName = String(params.name ?? "");
    const toolArgs = params.arguments ?? {};
    let callResult: McpToolCallResult;
    let cacheStatus: McpCacheStatus = "none";
    try {
      const outcome = await callTool(env, toolName, toolArgs, deps, snapshotCache);
      callResult = outcome.result;
      cacheStatus = outcome.cacheStatus;
    } catch (err) {
      const errorName = err instanceof OpsError ? err.name : "InternalError";
      callResult = {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: errorName,
              message: err instanceof Error ? err.message : String(err),
            }),
          },
        ],
        isError: true,
      };
    }
    return {
      response: hasId ? { jsonrpc: "2.0", id: msgId, result: callResult } : null,
      protocolVersion: null,
      cacheStatus,
    };
  }

  if (!hasId) {
    return { response: null, protocolVersion: null, cacheStatus: "none" };
  }
  return {
    response: {
      jsonrpc: "2.0",
      id: msgId,
      error: { code: -32601, message: `Method not found: ${String(method)}` },
    },
    protocolVersion: null,
    cacheStatus: "none",
  };
}

export async function handleMcpRequest(
  request: Request,
  env: WorkerEnv,
  deps: AppDeps = {},
  snapshotCache?: SnapshotCache
): Promise<{ response: Response; cacheStatus: McpCacheStatus }> {
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return {
      response: new Response(null, {
        status: 204,
        headers: { Allow: "POST, DELETE, OPTIONS" },
      }),
      cacheStatus: "none",
    };
  }

  if (method === "GET") {
    return {
      response: new Response(
        JSON.stringify({
          error: "MethodNotAllowed",
          message:
            "Stateless Streamable HTTP MCP server does not expose SSE on GET /mcp. Use POST /mcp.",
        }),
        {
          status: 405,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            Allow: "POST, DELETE, OPTIONS",
          },
        }
      ),
      cacheStatus: "none",
    };
  }

  if (method === "DELETE") {
    return {
      response: new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      }),
      cacheStatus: "none",
    };
  }

  if (method !== "POST") {
    return {
      response: new Response(
        JSON.stringify({ error: "MethodNotAllowed", message: `Unsupported method: ${method}` }),
        {
          status: 405,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            Allow: "POST, DELETE, OPTIONS",
          },
        }
      ),
      cacheStatus: "none",
    };
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch (err) {
    return {
      response: new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32700,
            message: `Parse error: ${err instanceof Error ? err.message : "Invalid JSON"}`,
          },
        }),
        {
          status: 400,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        }
      ),
      cacheStatus: "none",
    };
  }

  const reqProto = request.headers.get("Mcp-Protocol-Version");
  let negotiatedProto = reqProto && SUPPORTED_PROTOCOLS.has(reqProto) ? reqProto : null;

  if (Array.isArray(body)) {
    if (body.length === 0) {
      return {
        response: new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid Request: empty batch" },
          }),
          {
            status: 400,
            headers: { "Content-Type": "application/json; charset=utf-8" },
          }
        ),
        cacheStatus: "none",
      };
    }
    const responses: JsonRpcResponse[] = [];
    let batchStatus: McpCacheStatus = "none";
    for (const item of body) {
      const { response, protocolVersion, cacheStatus } = await handleJsonRpcMessage(
        item,
        env,
        deps,
        snapshotCache
      );
      if (protocolVersion) negotiatedProto = protocolVersion;
      if (cacheStatus === "write" || cacheStatus === "miss" || batchStatus === "none") {
        batchStatus = cacheStatus;
      }
      if (response !== null) responses.push(response);
    }
    if (responses.length === 0) {
      const headers = new Headers();
      if (negotiatedProto) headers.set("Mcp-Protocol-Version", negotiatedProto);
      return { response: new Response(null, { status: 202, headers }), cacheStatus: batchStatus };
    }
    const headers = new Headers({ "Content-Type": "application/json; charset=utf-8" });
    if (negotiatedProto) headers.set("Mcp-Protocol-Version", negotiatedProto);
    return {
      response: new Response(JSON.stringify(responses), { status: 200, headers }),
      cacheStatus: batchStatus,
    };
  }

  const { response, protocolVersion, cacheStatus } = await handleJsonRpcMessage(
    body,
    env,
    deps,
    snapshotCache
  );
  if (protocolVersion) negotiatedProto = protocolVersion;
  if (response === null) {
    const headers = new Headers();
    if (negotiatedProto) headers.set("Mcp-Protocol-Version", negotiatedProto);
    return { response: new Response(null, { status: 202, headers }), cacheStatus };
  }

  const headers = new Headers({ "Content-Type": "application/json; charset=utf-8" });
  if (negotiatedProto) headers.set("Mcp-Protocol-Version", negotiatedProto);
  return {
    response: new Response(JSON.stringify(response), { status: 200, headers }),
    cacheStatus,
  };
}
