import { resolveHost, saveLiveSnapshotsBatch } from "./db.ts";
import type {
  D1DatabaseLike,
  FetchLike,
  FetchLiveResult,
  LiveSnapshot,
  ServiceFetcherLike,
} from "./types.ts";

export const DEFAULT_PRISM_BINDING_URL = "https://prism-monitor.internal/api/servers";
export const DEFAULT_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "User-Agent": "curl/8.9.1",
  Accept: "application/json",
});
export const DEFAULT_TIMEOUT_MS = 8000;

function toFloat(val: unknown, digits = 2): number | null {
  if (val === null || val === undefined || val === "") return null;
  const num = Number(val);
  if (!Number.isFinite(num)) return null;
  const factor = 10 ** digits;
  return Math.round(num * factor) / factor;
}

function toInt(val: unknown): number | null {
  if (val === null || val === undefined || val === "") return null;
  const num = Number(val);
  if (!Number.isFinite(num)) return null;
  return Math.round(num);
}

function formatTs(val: unknown): string {
  if (val === null || val === undefined || val === "") return "";
  if (typeof val === "number" && Number.isFinite(val)) {
    const ms = val > 1e11 ? val : val * 1000;
    return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  const text = String(val).trim();
  if (/^\d+$/.test(text)) {
    const num = Number(text);
    const ms = num > 1e11 ? num : num * 1000;
    return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  return text;
}

export function parsePrismServer(raw: Record<string, unknown>): LiveSnapshot {
  return {
    name: String(raw.name ?? "").trim(),
    region: String(raw.region ?? "").trim(),
    cpu_pct: toFloat(raw.cpu, 2),
    ram_used_mib: toFloat(raw.ram_used, 1),
    ram_total_mib: toFloat(raw.ram_total, 1),
    swap_used_mib: toFloat(raw.swap_used, 1),
    swap_total_mib: toFloat(raw.swap_total, 1),
    disk_used_mib: toFloat(raw.disk_used, 1),
    disk_total_mib: toFloat(raw.disk_total, 1),
    load_avg: String(raw.load_avg ?? "").trim(),
    net_in_bps: toInt(raw.net_in_speed),
    net_out_bps: toInt(raw.net_out_speed),
    net_rx_monthly: toInt(raw.net_rx_monthly),
    net_tx_monthly: toInt(raw.net_tx_monthly),
    os: String(raw.os ?? "").trim(),
    kernel: String(raw.kernel_version || raw.kernel || "").trim(),
    last_updated: formatTs(raw.last_updated),
    agent_version: String(raw.agent_version ?? "").trim(),
  };
}

function parseJsonDict(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const val: unknown = JSON.parse(raw);
    return val && typeof val === "object" && !Array.isArray(val)
      ? (val as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

interface HostMonitorRow {
  canonical_name: string;
  monitor_name: string;
  status: string;
  last_live_json: string;
}

export async function fetchLive(
  db: D1DatabaseLike,
  {
    host = null,
    url = "",
    timeoutMs = DEFAULT_TIMEOUT_MS,
    fetchFn = fetch,
    serviceBinding = null,
  }: {
    host?: string | null;
    url?: string;
    timeoutMs?: number;
    fetchFn?: FetchLike;
    serviceBinding?: ServiceFetcherLike | null;
  } = {}
): Promise<FetchLiveResult> {
  const effectiveUrl = url.trim() || (serviceBinding ? DEFAULT_PRISM_BINDING_URL : "");
  let rows: HostMonitorRow[];
  if (host) {
    const canonical = await resolveHost(db, host);
    const row = await db
      .prepare(
        "SELECT canonical_name, monitor_name, status, last_live_json FROM hosts WHERE canonical_name = ?"
      )
      .bind(canonical)
      .first<HostMonitorRow>();
    rows = row ? [row] : [];
  } else {
    const res = await db
      .prepare(
        "SELECT canonical_name, monitor_name, status, last_live_json FROM hosts WHERE status = 'active' ORDER BY canonical_name"
      )
      .all<HostMonitorRow>();
    rows = res.results ?? [];
  }

  const targets = new Map<string, string>();
  const cached: Record<string, Record<string, unknown>> = {};
  for (const row of rows) {
    const cname = String(row.canonical_name);
    const mname = String(row.monitor_name || cname).trim();
    targets.set(mname.toLowerCase(), cname);
    const prev = parseJsonDict(row.last_live_json);
    if (Object.keys(prev).length > 0) {
      cached[cname] = prev;
    }
  }

  if (!effectiveUrl) {
    return {
      ok: false,
      error: "Prism Monitor is not configured. Set PRISM_API_URL in wrangler.toml or bind PRISM_MONITOR.",
      source: "",
      hosts: {},
      cached,
    };
  }

  let payload: unknown;
  try {
    const activeFetch: FetchLike =
      serviceBinding && typeof serviceBinding.fetch === "function"
        ? (targetUrl, init) => serviceBinding.fetch(targetUrl, init)
        : fetchFn;
    const resp = await activeFetch(effectiveUrl, {
      method: "GET",
      headers: DEFAULT_HEADERS,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      return {
        ok: false,
        error: `Failed to fetch Prism Monitor telemetry: HTTP ${resp.status}`,
        source: effectiveUrl,
        hosts: {},
        cached,
      };
    }
    payload = await resp.json();
  } catch (err) {
    return {
      ok: false,
      error: `Failed to fetch Prism Monitor telemetry: ${err instanceof Error ? err.message : String(err)}`,
      source: effectiveUrl,
      hosts: {},
      cached,
    };
  }

  let serverItems: unknown[];
  if (
    payload &&
    typeof payload === "object" &&
    !Array.isArray(payload) &&
    Array.isArray((payload as { servers?: unknown }).servers)
  ) {
    serverItems = (payload as { servers: unknown[] }).servers;
  } else if (Array.isArray(payload)) {
    serverItems = payload;
  } else {
    return {
      ok: false,
      error: "Unexpected Prism Monitor payload shape",
      source: effectiveUrl,
      hosts: {},
      cached,
    };
  }

  const matched: Record<string, LiveSnapshot> = {};
  const toSave: Array<{ canonicalName: string; snapshot: LiveSnapshot }> = [];
  for (const item of serverItems) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const snap = parsePrismServer(item as Record<string, unknown>);
    const canonicalName = targets.get(snap.name.toLowerCase());
    if (!canonicalName) continue;
    matched[canonicalName] = snap;
    toSave.push({ canonicalName, snapshot: snap });
  }

  await saveLiveSnapshotsBatch(db, toSave);

  const missing = Array.from(targets.values()).filter((cname) => !(cname in matched));
  return {
    ok: true,
    source: effectiveUrl,
    hosts: matched,
    missing,
  };
}
