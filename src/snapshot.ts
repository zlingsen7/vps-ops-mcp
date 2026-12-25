import type {
  ContextResult,
  D1DatabaseLike,
  EntityType,
  EventRow,
  HostRow,
  IncidentRow,
  RuleRow,
  ServiceRow,
} from "./types.ts";

export interface ParsedHost {
  row: HostRow;
  aliases: string[];
  lastLive: Record<string, unknown>;
}

export interface ParsedService {
  row: ServiceRow;
  publicUrls: string[];
  runbookCmds: string[];
}

export interface SearchIndexDoc {
  entityType: EntityType;
  entityId: string;
  hostName: string;
  serviceName: string;
  status: string;
  title: string;
  titleLower: string;
  snippet: string;
  haystackLower: string;
  exactValues: Set<string>;
  typeOrder: number;
}

export interface MemoizedResponse {
  etag: string;
  body: string;
}

export interface OpsSnapshot {
  loadedAtMs: number;
  revision: string;
  hosts: ParsedHost[];
  activeHosts: ParsedHost[];
  retiredHosts: ParsedHost[];
  hostByCanonical: Map<string, ParsedHost>;
  hostByRef: Map<string, string>;
  services: ParsedService[];
  activeServicesByHost: Map<string, ParsedService[]>;
  serviceByHostAndLowerName: Map<string, ParsedService>;
  rules: RuleRow[];
  activeRules: RuleRow[];
  globalRedlines: RuleRow[];
  hostRulesByHost: Map<string, RuleRow[]>;
  hostRedlinesByHost: Map<string, RuleRow[]>;
  serviceRulesByKey: Map<string, RuleRow[]>;
  incidents: IncidentRow[];
  events: EventRow[];
  searchDocs: SearchIndexDoc[];
  contextMemo: Map<string, ContextResult>;
  dashboardMemo: Map<string, MemoizedResponse>;
  exportMemo: MemoizedResponse | null;
}

function jsonLoadsList(raw: string | null | undefined): string[] {
  if (!raw || raw === "[]") return [];
  try {
    const val: unknown = JSON.parse(raw);
    return Array.isArray(val) ? val.map((x) => String(x)) : [];
  } catch {
    return [];
  }
}

function jsonLoadsDict(raw: string | null | undefined): Record<string, unknown> {
  if (!raw || raw === "{}") return {};
  try {
    const val: unknown = JSON.parse(raw);
    return val && typeof val === "object" && !Array.isArray(val)
      ? (val as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function kindOrder(kind: string): number {
  if (kind === "docker") return 0;
  if (kind === "systemd") return 1;
  if (kind === "static") return 2;
  return 3;
}

function severityOrder(severity: string): number {
  if (severity === "redline") return 0;
  if (severity === "gotcha") return 1;
  return 2;
}

function buildSearchDocs(
  hosts: readonly ParsedHost[],
  services: readonly ParsedService[],
  rules: readonly RuleRow[],
  incidents: readonly IncidentRow[]
): SearchIndexDoc[] {
  const docs: SearchIndexDoc[] = [];

  for (const h of hosts) {
    const row = h.row;
    const title = h.aliases.length
      ? `${row.canonical_name} (${h.aliases.join(", ")})`
      : row.canonical_name;
    const body = [
      h.aliases.join(" "),
      row.ssh_alias,
      row.ssh_user,
      row.ip,
      row.provider,
      row.region,
      row.billing_summary,
      row.expiry_date,
      row.specs_note,
      row.security_summary,
    ]
      .filter(Boolean)
      .join(" ");
    const exactValues = new Set<string>(
      [row.canonical_name, ...h.aliases].map((v) => v.toLowerCase()).filter(Boolean)
    );
    docs.push({
      entityType: "host",
      entityId: row.canonical_name,
      hostName: row.canonical_name,
      serviceName: "",
      status: row.status,
      title,
      titleLower: title.toLowerCase(),
      snippet: body.length <= 220 ? body : body.slice(0, 217) + "...",
      haystackLower: `${row.canonical_name} ${row.aliases_json} ${body}`.toLowerCase(),
      exactValues,
      typeOrder: 0,
    });
  }

  for (const s of services) {
    const row = s.row;
    const entityType: EntityType = row.status === "active" ? "service" : "tombstone";
    const entityId = `${row.host_name}/${row.name}`;
    const body = [
      row.kind,
      row.deploy_path,
      row.compose_or_unit,
      row.listen_addr,
      s.publicUrls.join(" "),
      row.domain,
      row.tls_cert_lineage,
      row.tls_expiry,
      row.summary,
      s.runbookCmds.join(" "),
      row.notes,
      row.retired_date,
      row.retired_reason,
    ]
      .filter(Boolean)
      .join(" ");
    const exactValues = new Set<string>(
      [row.host_name, row.name, entityId].map((v) => v.toLowerCase()).filter(Boolean)
    );
    docs.push({
      entityType,
      entityId,
      hostName: row.host_name,
      serviceName: row.name,
      status: row.status,
      title: entityId,
      titleLower: entityId.toLowerCase(),
      snippet: body.length <= 220 ? body : body.slice(0, 217) + "...",
      haystackLower: `${row.host_name} ${row.name} ${body}`.toLowerCase(),
      exactValues,
      typeOrder: entityType === "service" ? 1 : 4,
    });
  }

  for (const r of rules) {
    const status = r.active ? "active" : "inactive";
    const body = `[${r.scope}/${r.severity}] ${r.content} ${r.superseded_reason || ""}`.trim();
    const hostName = r.host_name ? String(r.host_name) : "";
    const serviceName = r.service_name ? String(r.service_name) : "";
    const exactValues = new Set<string>(
      [hostName, serviceName, hostName && serviceName ? `${hostName}/${serviceName}` : ""]
        .map((v) => v.toLowerCase())
        .filter(Boolean)
    );
    docs.push({
      entityType: "rule",
      entityId: String(r.id),
      hostName,
      serviceName,
      status,
      title: String(r.title),
      titleLower: String(r.title).toLowerCase(),
      snippet: body.length <= 220 ? body : body.slice(0, 217) + "...",
      haystackLower: `${r.scope} ${hostName} ${serviceName} ${r.severity} ${r.title} ${r.content} ${r.superseded_reason || ""}`.toLowerCase(),
      exactValues,
      typeOrder: 2,
    });
  }

  for (const inc of incidents) {
    const body = [inc.date, inc.root_cause, inc.resolution].filter(Boolean).join(" ");
    const hostName = String(inc.host_name);
    const serviceName = String(inc.service_name || "");
    const exactValues = new Set<string>(
      [hostName, serviceName, hostName && serviceName ? `${hostName}/${serviceName}` : ""]
        .map((v) => v.toLowerCase())
        .filter(Boolean)
    );
    docs.push({
      entityType: "incident",
      entityId: String(inc.id),
      hostName,
      serviceName,
      status: "active",
      title: String(inc.title),
      titleLower: String(inc.title).toLowerCase(),
      snippet: body.length <= 220 ? body : body.slice(0, 217) + "...",
      haystackLower: `${hostName} ${serviceName} ${inc.date} ${inc.title} ${inc.root_cause} ${inc.resolution}`.toLowerCase(),
      exactValues,
      typeOrder: 3,
    });
  }

  return docs;
}

export async function loadOpsSnapshot(db: D1DatabaseLike): Promise<OpsSnapshot> {
  const [hostRes, svcRes, ruleRes, incRes, eventRes] = await db.batch([
    db.prepare(
      "SELECT * FROM hosts ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, canonical_name"
    ),
    db.prepare("SELECT * FROM services ORDER BY host_name, name"),
    db.prepare("SELECT * FROM rules ORDER BY id"),
    db.prepare("SELECT * FROM incidents ORDER BY date DESC, host_name, service_name, title"),
    db.prepare("SELECT * FROM events ORDER BY id ASC"),
  ]);

  const rawHosts = (hostRes?.results ?? []) as unknown as HostRow[];
  const rawServices = (svcRes?.results ?? []) as unknown as ServiceRow[];
  const rawRules = (ruleRes?.results ?? []) as unknown as RuleRow[];
  const rawIncidents = (incRes?.results ?? []) as unknown as IncidentRow[];
  const rawEvents = (eventRes?.results ?? []) as unknown as EventRow[];

  const hosts: ParsedHost[] = [];
  const activeHosts: ParsedHost[] = [];
  const retiredHosts: ParsedHost[] = [];
  const hostByCanonical = new Map<string, ParsedHost>();
  const hostByRef = new Map<string, string>();

  let maxHostUpd = "";
  for (const row of rawHosts) {
    if (row.updated_at > maxHostUpd) maxHostUpd = row.updated_at;
    const aliases = jsonLoadsList(row.aliases_json);
    const parsed: ParsedHost = {
      row,
      aliases,
      lastLive: jsonLoadsDict(row.last_live_json),
    };
    hosts.push(parsed);
    hostByCanonical.set(row.canonical_name, parsed);
    hostByRef.set(row.canonical_name.toLowerCase(), row.canonical_name);
    if (row.ssh_alias) {
      hostByRef.set(row.ssh_alias.toLowerCase(), row.canonical_name);
    }
    if (row.status === "active") activeHosts.push(parsed);
    else retiredHosts.push(parsed);
  }
  for (const h of hosts) {
    for (const alias of h.aliases) {
      const k = alias.trim().toLowerCase();
      if (k && !hostByRef.has(k)) {
        hostByRef.set(k, h.row.canonical_name);
      }
    }
  }

  const services: ParsedService[] = [];
  const activeServicesByHost = new Map<string, ParsedService[]>();
  const serviceByHostAndLowerName = new Map<string, ParsedService>();
  let maxSvcUpd = "";
  for (const row of rawServices) {
    if (row.updated_at > maxSvcUpd) maxSvcUpd = row.updated_at;
    const parsed: ParsedService = {
      row,
      publicUrls: jsonLoadsList(row.public_urls_json),
      runbookCmds: jsonLoadsList(row.runbook_cmds_json),
    };
    services.push(parsed);
    serviceByHostAndLowerName.set(`${row.host_name}\0${row.name.toLowerCase()}`, parsed);
    if (row.status === "active") {
      let list = activeServicesByHost.get(row.host_name);
      if (!list) {
        list = [];
        activeServicesByHost.set(row.host_name, list);
      }
      list.push(parsed);
    }
  }
  for (const list of activeServicesByHost.values()) {
    list.sort(
      (a, b) => kindOrder(a.row.kind) - kindOrder(b.row.kind) || a.row.name.localeCompare(b.row.name)
    );
  }

  const activeRules: RuleRow[] = [];
  const globalRedlines: RuleRow[] = [];
  const hostRulesByHost = new Map<string, RuleRow[]>();
  const hostRedlinesByHost = new Map<string, RuleRow[]>();
  const serviceRulesByKey = new Map<string, RuleRow[]>();
  let maxRuleUpd = "";

  for (const r of rawRules) {
    if (r.updated_at > maxRuleUpd) maxRuleUpd = r.updated_at;
    if (!r.active) continue;
    activeRules.push(r);
    if (r.scope === "global") {
      if (r.severity === "redline") globalRedlines.push(r);
    } else if (r.scope === "host" && r.host_name) {
      let list = hostRulesByHost.get(r.host_name);
      if (!list) {
        list = [];
        hostRulesByHost.set(r.host_name, list);
      }
      list.push(r);
      if (r.severity === "redline") {
        let rlist = hostRedlinesByHost.get(r.host_name);
        if (!rlist) {
          rlist = [];
          hostRedlinesByHost.set(r.host_name, rlist);
        }
        rlist.push(r);
      }
    } else if (r.scope === "service" && r.host_name && r.service_name) {
      const key = `${r.host_name}\0${r.service_name}`;
      let list = serviceRulesByKey.get(key);
      if (!list) {
        list = [];
        serviceRulesByKey.set(key, list);
      }
      list.push(r);
    }
  }

  for (const list of hostRulesByHost.values()) {
    list.sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity) || a.id - b.id);
  }
  for (const list of serviceRulesByKey.values()) {
    list.sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity) || a.id - b.id);
  }

  let maxIncId = 0;
  for (const inc of rawIncidents) {
    if (inc.id > maxIncId) maxIncId = inc.id;
  }
  const maxEventId = rawEvents.length > 0 ? (rawEvents[rawEvents.length - 1]?.id ?? 0) : 0;

  const revision = [
    `${maxHostUpd}:${rawHosts.length}`,
    `${maxSvcUpd}:${rawServices.length}`,
    `${maxRuleUpd}:${rawRules.length}`,
    `${maxIncId}:${rawIncidents.length}`,
    `${maxEventId}:${rawEvents.length}`,
  ].join("|");

  return {
    loadedAtMs: Date.now(),
    revision,
    hosts,
    activeHosts,
    retiredHosts,
    hostByCanonical,
    hostByRef,
    services,
    activeServicesByHost,
    serviceByHostAndLowerName,
    rules: rawRules,
    activeRules,
    globalRedlines,
    hostRulesByHost,
    hostRedlinesByHost,
    serviceRulesByKey,
    incidents: rawIncidents,
    events: rawEvents,
    searchDocs: buildSearchDocs(hosts, services, rawRules, rawIncidents),
    contextMemo: new Map(),
    dashboardMemo: new Map(),
    exportMemo: null,
  };
}

export class SnapshotCache {
  private readonly ttlMs: number;
  private entry: OpsSnapshot | null = null;
  private inflight: Promise<OpsSnapshot> | null = null;
  private generation = 0;

  constructor(ttlMs = 30_000) {
    this.ttlMs = ttlMs;
  }

  async get(
    db: D1DatabaseLike,
    { forceFresh = false }: { forceFresh?: boolean } = {}
  ): Promise<{ snapshot: OpsSnapshot; cacheStatus: "hit" | "miss" }> {
    if (!forceFresh && this.entry && Date.now() - this.entry.loadedAtMs < this.ttlMs) {
      return { snapshot: this.entry, cacheStatus: "hit" };
    }
    if (!forceFresh && this.inflight) {
      const snapshot = await this.inflight;
      return { snapshot, cacheStatus: "miss" };
    }
    const genAtStart = this.generation;
    const promise = loadOpsSnapshot(db).then((snap) => {
      if (this.generation === genAtStart) {
        this.entry = snap;
      }
      if (this.inflight === promise) {
        this.inflight = null;
      }
      return snap;
    }, (err) => {
      if (this.inflight === promise) {
        this.inflight = null;
      }
      throw err;
    });
    this.inflight = promise;
    const snapshot = await promise;
    return { snapshot, cacheStatus: "miss" };
  }

  invalidate(): void {
    this.generation += 1;
    this.entry = null;
    this.inflight = null;
  }
}
