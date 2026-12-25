import {
  HOST_STATUSES,
  NotFoundError,
  RULE_SCOPES,
  RULE_SEVERITIES,
  SERVICE_STATUSES,
  ValidationError,
  assertNoSecrets,
  fitBudget,
  parseEnum,
  validateRuleTarget,
  type BudgetSection,
} from "./guard.ts";
import { loadOpsSnapshot, type OpsSnapshot } from "./snapshot.ts";
import type {
  ContextResult,
  D1DatabaseLike,
  D1PreparedLike,
  EntityType,
  EventRecord,
  EventRow,
  HostRow,
  IncidentInput,
  IncidentRow,
  LiveSnapshot,
  LogEventInput,
  ManageRuleInput,
  RetireServiceInput,
  RuleRow,
  SearchHit,
  ServiceRow,
  UpsertHostInput,
  UpsertServiceInput,
} from "./types.ts";

const RETIRED_STATUSES = new Set<string>([
  "decommissioned",
  "destroyed",
  "deleted",
  "migrated",
  "inactive",
]);

function utcNow(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function utcToday(): string {
  return new Date().toISOString().slice(0, 10);
}

function jsonDumps(obj: unknown): string {
  return JSON.stringify(obj);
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

function pipeEscape(text: unknown): string {
  return String(text ?? "").replaceAll("|", "\\|").replaceAll("\n", " ").trim();
}

function escapeLike(token: string): string {
  return token.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

function formatFtsMatchQuery(tokens: readonly string[]): string {
  return tokens.map((tok) => `"${tok.replaceAll('"', '""')}"`).join(" ");
}

function formatLiveBrief(live: Record<string, unknown>): string {
  if (Object.keys(live).length === 0) {
    return "";
  }
  const parts: string[] = [];
  if (live.cpu_pct !== null && live.cpu_pct !== undefined) {
    parts.push(`CPU ${String(live.cpu_pct)}%`);
  }
  if (
    live.ram_used_mib !== null &&
    live.ram_used_mib !== undefined &&
    live.ram_total_mib !== null &&
    live.ram_total_mib !== undefined
  ) {
    parts.push(
      `RAM ${Math.round(Number(live.ram_used_mib))}/${Math.round(Number(live.ram_total_mib))}MiB`
    );
  }
  if (
    live.swap_used_mib !== null &&
    live.swap_used_mib !== undefined &&
    live.swap_total_mib
  ) {
    parts.push(
      `Swap ${Math.round(Number(live.swap_used_mib))}/${Math.round(Number(live.swap_total_mib))}MiB`
    );
  }
  if (
    live.disk_used_mib !== null &&
    live.disk_used_mib !== undefined &&
    live.disk_total_mib !== null &&
    live.disk_total_mib !== undefined
  ) {
    parts.push(
      `Disk ${Math.round(Number(live.disk_used_mib))}/${Math.round(Number(live.disk_total_mib))}MiB`
    );
  }
  if (typeof live.load_avg === "string" && live.load_avg) {
    parts.push(`Load ${live.load_avg}`);
  }
  if (typeof live.last_updated === "string" && live.last_updated) {
    parts.push(`@${live.last_updated}`);
  }
  return parts.join(" | ");
}

function formatRulesLines(rows: readonly RuleRow[]): string {
  return rows
    .map((r) => `- [${String(r.severity).toUpperCase()}] **${r.title}**: ${r.content}`)
    .join("\n");
}

function formatGlobalRedlinesCompact(rows: readonly RuleRow[], titlesOnly = false): string {
  if (!rows.length) return "";
  if (titlesOnly) {
    return rows.map((r) => String(r.title)).join(" | ");
  }
  return rows
    .map((r) => {
      const content = String(r.content ?? "").trim();
      let first = (content.split("。", 1)[0] ?? "").trim();
      if (first.length > 48) {
        first = first.slice(0, 47) + "…";
      }
      return `- **${r.title}**: ${first}`;
    })
    .join("\n");
}

export function resolveHostFromSnapshot(snapshot: OpsSnapshot, ref: unknown): string {
  const needle = String(ref ?? "").trim();
  if (!needle) {
    throw new ValidationError("Host reference must not be empty");
  }
  const canonical = snapshot.hostByRef.get(needle.toLowerCase());
  if (!canonical) {
    throw new NotFoundError(`Unknown host reference: ${JSON.stringify(ref)}`);
  }
  return canonical;
}

export async function resolveHost(db: D1DatabaseLike, ref: unknown): Promise<string> {
  const needle = String(ref ?? "").trim();
  if (!needle) {
    throw new ValidationError("Host reference must not be empty");
  }
  const lower = needle.toLowerCase();

  const direct = await db
    .prepare(
      "SELECT canonical_name FROM hosts WHERE LOWER(canonical_name) = ? OR LOWER(ssh_alias) = ? LIMIT 1"
    )
    .bind(lower, lower)
    .first<{ canonical_name: string }>();
  if (direct) {
    return String(direct.canonical_name);
  }

  const allHosts = await db
    .prepare("SELECT canonical_name, aliases_json FROM hosts")
    .all<{ canonical_name: string; aliases_json: string }>();
  for (const h of allHosts.results ?? []) {
    for (const alias of jsonLoadsList(h.aliases_json)) {
      if (alias.trim().toLowerCase() === lower) {
        return String(h.canonical_name);
      }
    }
  }

  throw new NotFoundError(`Unknown host reference: ${JSON.stringify(ref)}`);
}

export async function getStateRevision(db: D1DatabaseLike): Promise<string> {
  const results = await db.batch<{ v: string | number | null }>([
    db.prepare("SELECT COALESCE(MAX(updated_at), '') || ':' || COUNT(*) AS v FROM hosts"),
    db.prepare("SELECT COALESCE(MAX(updated_at), '') || ':' || COUNT(*) AS v FROM services"),
    db.prepare("SELECT COALESCE(MAX(updated_at), '') || ':' || COUNT(*) AS v FROM rules"),
    db.prepare("SELECT COALESCE(MAX(id), 0) || ':' || COUNT(*) AS v FROM incidents"),
    db.prepare("SELECT COALESCE(MAX(id), 0) || ':' || COUNT(*) AS v FROM events"),
  ]);
  const parts = results.map((r) => String(r.results?.[0]?.v ?? ""));
  return parts.join("|");
}

export function buildContextFromSnapshot(
  snapshot: OpsSnapshot,
  {
    host = null,
    service = null,
    max_tokens = 1800,
  }: { host?: string | null; service?: string | null; max_tokens?: number } = {}
): ContextResult {
  const budget = Number(max_tokens);
  if (!Number.isFinite(budget) || budget < 1) {
    throw new ValidationError("max_tokens must be >= 1");
  }
  if (service && !host) {
    throw new ValidationError("service requires host");
  }

  const normalizedHostKey = host ? String(host).trim().toLowerCase() : "";
  const normalizedSvcKey = service ? String(service).trim().toLowerCase() : "";
  const memoKey = `${normalizedHostKey}\0${normalizedSvcKey}\0${budget}`;
  const cached = snapshot.contextMemo.get(memoKey);
  if (cached) {
    return cached;
  }

  let result: ContextResult;

  if (!host) {
    const tableLines = [
      "| Host | Alias | SSH | IP | Expiry | Svcs |",
      "|---|---|---|---|---|---|",
    ];
    for (const parsed of snapshot.activeHosts) {
      const h = parsed.row;
      const aliases = parsed.aliases.join(",");
      const sshCmd = h.ssh_alias ? `\`ssh ${h.ssh_alias}\`` : "-";
      const svcCount = snapshot.activeServicesByHost.get(h.canonical_name)?.length ?? 0;
      tableLines.push(
        `| ${h.canonical_name} | ${pipeEscape(aliases)} | ${sshCmd} | ${h.ip} | ${h.expiry_date || "-"} | ${svcCount} |`
      );
    }
    tableLines.push(
      `\nRetired hosts: ${snapshot.retiredHosts.length} (excluded; query explicitly if needed).`
    );

    const sections: BudgetSection[] = [
      [0, "", "# Fleet Index\n" + tableLines.join("\n")],
      [1, "Global Redlines", formatGlobalRedlinesCompact(snapshot.globalRedlines, false)],
    ];
    const { text, meta } = fitBudget(sections, budget);
    result = { mode: "fleet", host: null, service: null, text, ...meta };
  } else {
    const canonicalHost = resolveHostFromSnapshot(snapshot, host);
    const parsedHost = snapshot.hostByCanonical.get(canonicalHost);
    if (!parsedHost) {
      throw new NotFoundError(`Unknown host: ${canonicalHost}`);
    }
    const hrow = parsedHost.row;
    const aliasSuffix = parsedHost.aliases.length ? ` (${parsedHost.aliases.join(", ")})` : "";

    if (hrow.status !== "active") {
      const body = [
        `# RETIRED HOST: ${canonicalHost}${aliasSuffix}`,
        `- **Status**: \`${hrow.status}\` — DO NOT CONNECT OR RESTORE`,
        `- **Region/Provider**: ${hrow.region || "-"} / ${hrow.provider || "-"}`,
        `- **Billing/End**: ${hrow.billing_summary || "-"} (date: ${hrow.expiry_date || "-"})`,
        `- **History**: ${hrow.specs_note || "-"}`,
        `- **Security**: ${hrow.security_summary || "-"}`,
      ].join("\n");
      const { text, meta } = fitBudget([[0, "", body]], budget);
      result = {
        mode: "retired_host",
        host: canonicalHost,
        service: service ?? null,
        text,
        ...meta,
      };
    } else if (!service) {
      const services = snapshot.activeServicesByHost.get(canonicalHost) ?? [];
      const hostRules = snapshot.hostRulesByHost.get(canonicalHost) ?? [];
      const liveStr = formatLiveBrief(parsedHost.lastLive);

      const headerLines = [
        `# Host: ${canonicalHost}${aliasSuffix}`,
        `- **SSH**: \`ssh ${hrow.ssh_alias}\` (\`${hrow.ssh_user}\`, \`${hrow.ssh_key_ref}\`) | **IP**: \`${hrow.ip}\` | **Region**: ${hrow.region}`,
        `- **Billing**: ${hrow.provider} | ${hrow.billing_summary} | **Expiry**: ${hrow.expiry_date} (auto=${hrow.renewal_auto ? "yes" : "no"})`,
        `- **Specs**: ${hrow.specs_note}`,
        `- **Security**: ${hrow.security_summary}`,
      ];
      if (liveStr) {
        headerLines.push(`- **Live**: ${liveStr}`);
      }

      const svcLines = [
        "| Service | Kind | Listen | Public URL | Summary |",
        "|---|---|---|---|---|",
      ];
      for (const parsedSvc of services) {
        const s = parsedSvc.row;
        const urlStr = parsedSvc.publicUrls[0] ?? (s.domain || "-");
        svcLines.push(
          `| ${s.name} | ${s.kind} | ${pipeEscape(s.listen_addr || "-")} | ${pipeEscape(urlStr)} | ${pipeEscape(s.summary)} |`
        );
      }

      const sections: BudgetSection[] = [
        [0, "", headerLines.join("\n")],
        [1, `Active Services (${services.length})`, svcLines.join("\n")],
        [2, "Host Rules", formatRulesLines(hostRules)],
        [3, "Global Redlines", formatGlobalRedlinesCompact(snapshot.globalRedlines, true)],
      ];
      const { text, meta } = fitBudget(sections, budget);
      result = { mode: "host", host: canonicalHost, service: null, text, ...meta };
    } else {
      const parsedSvc = snapshot.serviceByHostAndLowerName.get(
        `${canonicalHost}\0${normalizedSvcKey}`
      );
      if (!parsedSvc) {
        throw new NotFoundError(
          `Service ${JSON.stringify(service)} not found on host ${JSON.stringify(canonicalHost)}`
        );
      }
      const srow = parsedSvc.row;
      const hostHeader =
        `# ${canonicalHost}/${srow.name}\n` +
        `- **Host**: \`ssh ${hrow.ssh_alias}\` (\`${hrow.ssh_user}\`, \`${hrow.ip}\`) | ${hrow.security_summary}`;

      if (srow.status !== "active") {
        const flag = srow.do_not_restore ? "DO_NOT_RESTORE" : "RETIRED";
        const tombBody = [
          `# TOMBSTONE / ${flag}: ${canonicalHost}/${srow.name}`,
          `- **Host**: \`ssh ${hrow.ssh_alias}\` (\`${hrow.ip}\`)`,
          `- **Status**: \`${srow.status}\` | **Retired Date**: \`${srow.retired_date || "-"}\` | **Do Not Restore**: \`${srow.do_not_restore ? "true" : "false"}\``,
          `- **Reason**: ${srow.retired_reason || "-"}`,
        ].join("\n");
        const { text, meta } = fitBudget([[0, "", tombBody]], budget);
        result = {
          mode: "tombstone",
          host: canonicalHost,
          service: String(srow.name),
          text,
          ...meta,
        };
      } else {
        const cardLines = [
          hostHeader,
          `- **Kind**: \`${srow.kind}\` | **Path**: \`${srow.deploy_path || "-"}\` | **Unit/Compose**: \`${srow.compose_or_unit || "-"}\``,
          `- **Listen**: \`${srow.listen_addr || "-"}\` | **Domain**: \`${srow.domain || "-"}\``,
        ];
        if (parsedSvc.publicUrls.length) {
          cardLines.push(`- **URLs**: ${parsedSvc.publicUrls.join(", ")}`);
        }
        if (srow.tls_cert_lineage || srow.tls_expiry) {
          cardLines.push(
            `- **TLS**: \`${srow.tls_cert_lineage || "-"}\` (exp \`${srow.tls_expiry || "-"}\`)`
          );
        }
        cardLines.push(`- **Summary**: ${srow.summary}`);
        if (srow.notes) {
          cardLines.push(`- **Notes**: ${srow.notes}`);
        }
        if (parsedSvc.runbookCmds.length) {
          cardLines.push(
            "- **Runbook**:\n" + parsedSvc.runbookCmds.map((c) => `  - \`${c}\``).join("\n")
          );
        }

        const svcRules = snapshot.serviceRulesByKey.get(`${canonicalHost}\0${srow.name}`) ?? [];
        const hostRedlines = snapshot.hostRedlinesByHost.get(canonicalHost) ?? [];
        const sections: BudgetSection[] = [
          [0, "", cardLines.join("\n")],
          [1, "Service Rules", formatRulesLines(svcRules)],
          [2, "Host Redlines", formatRulesLines(hostRedlines)],
          [3, "Global Redlines", formatGlobalRedlinesCompact(snapshot.globalRedlines, true)],
        ];
        const { text, meta } = fitBudget(sections, budget);
        result = { mode: "service", host: canonicalHost, service: String(srow.name), text, ...meta };
      }
    }
  }

  if (snapshot.contextMemo.size < 256) {
    snapshot.contextMemo.set(memoKey, result);
  }
  return result;
}

export async function buildContext(
  db: D1DatabaseLike,
  opts: { host?: string | null; service?: string | null; max_tokens?: number } = {}
): Promise<ContextResult> {
  const snapshot = await loadOpsSnapshot(db);
  return buildContextFromSnapshot(snapshot, opts);
}

export function searchInSnapshot(
  snapshot: OpsSnapshot,
  {
    query,
    include_retired = false,
    limit = 10,
  }: { query?: string; include_retired?: boolean; limit?: number } = {}
): SearchHit[] {
  const rawQ = String(query ?? "").trim();
  if (!rawQ) return [];
  const tokens = rawQ
    .split(/\s+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  if (!tokens.length) return [];
  const qLower = rawQ.toLowerCase();
  const maxLimit = Math.max(1, Math.min(Number(limit) || 10, 100));

  const candidates: Array<{ rank: number; item: SearchHit }> = [];

  for (const doc of snapshot.searchDocs) {
    let matchedAll = true;
    for (let i = 0; i < tokens.length; i += 1) {
      if (!doc.haystackLower.includes(tokens[i]!)) {
        matchedAll = false;
        break;
      }
    }
    if (!matchedAll) continue;

    const exactHit = doc.exactValues.has(qLower);
    if (RETIRED_STATUSES.has(doc.status) && !include_retired && !exactHit) {
      continue;
    }

    let rank = 50 + doc.typeOrder;
    if (exactHit) {
      rank = 0;
    } else if (tokens.every((t) => doc.titleLower.includes(t))) {
      rank = 10 + doc.typeOrder;
    }

    candidates.push({
      rank,
      item: {
        entity_type: doc.entityType,
        entity_id: doc.entityId,
        host_name: doc.hostName || null,
        service_name: doc.serviceName || null,
        status: doc.status,
        title: doc.title,
        snippet: doc.snippet,
      },
    });
  }

  candidates.sort(
    (a, b) =>
      a.rank - b.rank ||
      a.item.entity_type.localeCompare(b.item.entity_type) ||
      a.item.entity_id.localeCompare(b.item.entity_id)
  );
  return candidates.slice(0, maxLimit).map((c) => c.item);
}

interface SearchCandidate {
  rank: number;
  bm25: number;
  item: SearchHit;
}

interface FtsRow {
  entity_type: string;
  entity_id: string;
  bm25_score: number;
}

function buildSearchCandidates(
  hosts: readonly HostRow[],
  services: readonly ServiceRow[],
  rules: readonly RuleRow[],
  incidents: readonly IncidentRow[],
  opts: {
    qLower: string;
    tokens: readonly string[];
    includeRetired: boolean;
    bm25Map?: ReadonlyMap<string, number>;
  }
): SearchCandidate[] {
  const candidates: SearchCandidate[] = [];

  const pushCandidate = (params: {
    entityType: EntityType;
    ftsKey: string;
    entityId: string;
    hostName: string;
    serviceName: string;
    status: string;
    title: string;
    body: string;
    extraExactValues?: string[];
    typeOrder: number;
  }) => {
    const exactValues = new Set(
      [
        params.hostName.toLowerCase(),
        params.serviceName.toLowerCase(),
        params.hostName && params.serviceName
          ? `${params.hostName}/${params.serviceName}`.toLowerCase()
          : "",
        ...(params.extraExactValues ?? []).map((v) => String(v).toLowerCase()),
      ].filter(Boolean)
    );
    const exactHit = exactValues.has(opts.qLower);
    if (RETIRED_STATUSES.has(params.status) && !opts.includeRetired && !exactHit) {
      return;
    }

    const titleLower = params.title.toLowerCase();
    let rank = 50 + params.typeOrder;
    if (exactHit) {
      rank = 0;
    } else if (opts.tokens.every((t) => titleLower.includes(t))) {
      rank = 10 + params.typeOrder;
    }

    const snippet =
      params.body.length <= 220 ? params.body : params.body.slice(0, 217) + "...";
    candidates.push({
      rank,
      bm25: opts.bm25Map?.get(params.ftsKey) ?? 0,
      item: {
        entity_type: params.entityType,
        entity_id: params.entityId,
        host_name: params.hostName || null,
        service_name: params.serviceName || null,
        status: params.status,
        title: params.title,
        snippet,
      },
    });
  };

  for (const h of hosts) {
    const aliases = jsonLoadsList(h.aliases_json);
    const title = aliases.length ? `${h.canonical_name} (${aliases.join(", ")})` : h.canonical_name;
    const body = [
      aliases.join(" "),
      h.ssh_alias,
      h.ssh_user,
      h.ip,
      h.provider,
      h.region,
      h.billing_summary,
      h.expiry_date,
      h.specs_note,
      h.security_summary,
    ]
      .filter(Boolean)
      .join(" ");
    pushCandidate({
      entityType: "host",
      ftsKey: `host:${h.canonical_name}`,
      entityId: String(h.canonical_name),
      hostName: String(h.canonical_name),
      serviceName: "",
      status: String(h.status),
      title,
      body,
      extraExactValues: aliases,
      typeOrder: 0,
    });
  }

  for (const s of services) {
    const urls = jsonLoadsList(s.public_urls_json);
    const cmds = jsonLoadsList(s.runbook_cmds_json);
    const entityType: EntityType = s.status === "active" ? "service" : "tombstone";
    const entityId = `${s.host_name}/${s.name}`;
    const body = [
      s.kind,
      s.deploy_path,
      s.compose_or_unit,
      s.listen_addr,
      urls.join(" "),
      s.domain,
      s.tls_cert_lineage,
      s.tls_expiry,
      s.summary,
      cmds.join(" "),
      s.notes,
      s.retired_date,
      s.retired_reason,
    ]
      .filter(Boolean)
      .join(" ");
    pushCandidate({
      entityType,
      ftsKey: `service:${entityId}`,
      entityId,
      hostName: String(s.host_name),
      serviceName: String(s.name),
      status: String(s.status),
      title: entityId,
      body,
      typeOrder: entityType === "service" ? 1 : 4,
    });
  }

  for (const r of rules) {
    const status = r.active ? "active" : "inactive";
    const body = `[${r.scope}/${r.severity}] ${r.content} ${r.superseded_reason || ""}`.trim();
    pushCandidate({
      entityType: "rule",
      ftsKey: `rule:${r.id}`,
      entityId: String(r.id),
      hostName: r.host_name ? String(r.host_name) : "",
      serviceName: r.service_name ? String(r.service_name) : "",
      status,
      title: String(r.title),
      body,
      typeOrder: 2,
    });
  }

  for (const inc of incidents) {
    const body = [inc.date, inc.root_cause, inc.resolution].filter(Boolean).join(" ");
    pushCandidate({
      entityType: "incident",
      ftsKey: `incident:${inc.id}`,
      entityId: String(inc.id),
      hostName: String(inc.host_name),
      serviceName: String(inc.service_name || ""),
      status: "active",
      title: String(inc.title),
      body,
      typeOrder: 3,
    });
  }

  candidates.sort(
    (a, b) =>
      a.rank - b.rank ||
      a.bm25 - b.bm25 ||
      a.item.entity_type.localeCompare(b.item.entity_type) ||
      a.item.entity_id.localeCompare(b.item.entity_id)
  );
  return candidates;
}

async function searchViaFts(
  db: D1DatabaseLike,
  tokens: readonly string[],
  qLower: string,
  includeRetired: boolean,
  maxLimit: number
): Promise<SearchHit[] | null> {
  let ftsRows: FtsRow[];
  try {
    const res = await db
      .prepare(
        `SELECT entity_type, entity_id, bm25(search_fts) AS bm25_score
         FROM search_fts
         WHERE search_fts MATCH ?
         ORDER BY bm25_score
         LIMIT ?`
      )
      .bind(formatFtsMatchQuery(tokens), maxLimit * 6)
      .all<FtsRow>();
    ftsRows = res.results ?? [];
  } catch {
    return null;
  }

  if (ftsRows.length === 0) {
    return [];
  }

  const hostIds: string[] = [];
  const svcKeys: string[] = [];
  const ruleIds: number[] = [];
  const incIds: number[] = [];
  const bm25Map = new Map<string, number>();

  for (const row of ftsRows) {
    const key = `${row.entity_type}:${row.entity_id}`;
    bm25Map.set(key, Number(row.bm25_score ?? 0));
    if (row.entity_type === "host") {
      hostIds.push(row.entity_id);
    } else if (row.entity_type === "service") {
      svcKeys.push(row.entity_id);
    } else if (row.entity_type === "rule") {
      const n = Number(row.entity_id);
      if (Number.isFinite(n)) ruleIds.push(n);
    } else if (row.entity_type === "incident") {
      const n = Number(row.entity_id);
      if (Number.isFinite(n)) incIds.push(n);
    }
  }

  const stmts: D1PreparedLike[] = [];
  const kinds: Array<"host" | "service" | "rule" | "incident"> = [];

  if (hostIds.length > 0) {
    const ph = hostIds.map(() => "?").join(", ");
    stmts.push(
      db.prepare(`SELECT * FROM hosts WHERE canonical_name IN (${ph})`).bind(...hostIds)
    );
    kinds.push("host");
  }
  if (svcKeys.length > 0) {
    const ph = svcKeys.map(() => "?").join(", ");
    stmts.push(
      db
        .prepare(`SELECT * FROM services WHERE (host_name || '/' || name) IN (${ph})`)
        .bind(...svcKeys)
    );
    kinds.push("service");
  }
  if (ruleIds.length > 0) {
    const ph = ruleIds.map(() => "?").join(", ");
    stmts.push(db.prepare(`SELECT * FROM rules WHERE id IN (${ph})`).bind(...ruleIds));
    kinds.push("rule");
  }
  if (incIds.length > 0) {
    const ph = incIds.map(() => "?").join(", ");
    stmts.push(db.prepare(`SELECT * FROM incidents WHERE id IN (${ph})`).bind(...incIds));
    kinds.push("incident");
  }

  if (stmts.length === 0) {
    return [];
  }

  const batchRes = await db.batch(stmts);
  let hosts: HostRow[] = [];
  let services: ServiceRow[] = [];
  let rules: RuleRow[] = [];
  let incidents: IncidentRow[] = [];

  for (let i = 0; i < kinds.length; i += 1) {
    const rows = batchRes[i]?.results ?? [];
    const kind = kinds[i];
    if (kind === "host") hosts = rows as unknown as HostRow[];
    else if (kind === "service") services = rows as unknown as ServiceRow[];
    else if (kind === "rule") rules = rows as unknown as RuleRow[];
    else if (kind === "incident") incidents = rows as unknown as IncidentRow[];
  }

  const candidates = buildSearchCandidates(hosts, services, rules, incidents, {
    qLower,
    tokens,
    includeRetired,
    bm25Map,
  });
  return candidates.slice(0, maxLimit).map((c) => c.item);
}

export async function search(
  db: D1DatabaseLike,
  {
    query,
    include_retired = false,
    limit = 10,
  }: { query?: string; include_retired?: boolean; limit?: number } = {}
): Promise<SearchHit[]> {
  const rawQ = String(query ?? "").trim();
  if (!rawQ) return [];
  const tokens = rawQ
    .split(/\s+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  if (!tokens.length) return [];
  const qLower = rawQ.toLowerCase();
  const maxLimit = Math.max(1, Math.min(Number(limit) || 10, 100));

  if (tokens.every((t) => Array.from(t).length >= 3)) {
    const ftsHits = await searchViaFts(db, tokens, qLower, include_retired, maxLimit);
    if (ftsHits !== null) {
      return ftsHits;
    }
  }

  const buildLikeClause = (expr: string) => {
    const parts: string[] = [];
    const params: string[] = [];
    for (const tok of tokens) {
      parts.push(`LOWER(${expr}) LIKE ? ESCAPE '\\'`);
      params.push(`%${escapeLike(tok)}%`);
    }
    return { where: parts.join(" AND "), params };
  };

  const hostExpr =
    "canonical_name || ' ' || aliases_json || ' ' || ssh_alias || ' ' || ssh_user || ' ' || ip || ' ' || provider || ' ' || region || ' ' || billing_summary || ' ' || expiry_date || ' ' || specs_note || ' ' || security_summary";
  const svcExpr =
    "host_name || ' ' || name || ' ' || kind || ' ' || deploy_path || ' ' || compose_or_unit || ' ' || listen_addr || ' ' || public_urls_json || ' ' || domain || ' ' || tls_cert_lineage || ' ' || tls_expiry || ' ' || summary || ' ' || runbook_cmds_json || ' ' || notes || ' ' || retired_date || ' ' || retired_reason";
  const ruleExpr =
    "scope || ' ' || COALESCE(host_name,'') || ' ' || COALESCE(service_name,'') || ' ' || severity || ' ' || title || ' ' || content || ' ' || superseded_reason";
  const incExpr =
    "host_name || ' ' || service_name || ' ' || date || ' ' || title || ' ' || root_cause || ' ' || resolution";

  const hFilter = buildLikeClause(hostExpr);
  const sFilter = buildLikeClause(svcExpr);
  const rFilter = buildLikeClause(ruleExpr);
  const iFilter = buildLikeClause(incExpr);

  const [hostRes, svcRes, ruleRes, incRes] = await db.batch([
    db
      .prepare(`SELECT * FROM hosts WHERE ${hFilter.where} LIMIT ?`)
      .bind(...hFilter.params, maxLimit * 4),
    db
      .prepare(`SELECT * FROM services WHERE ${sFilter.where} LIMIT ?`)
      .bind(...sFilter.params, maxLimit * 4),
    db
      .prepare(`SELECT * FROM rules WHERE ${rFilter.where} LIMIT ?`)
      .bind(...rFilter.params, maxLimit * 4),
    db
      .prepare(`SELECT * FROM incidents WHERE ${iFilter.where} LIMIT ?`)
      .bind(...iFilter.params, maxLimit * 4),
  ]);

  const candidates = buildSearchCandidates(
    (hostRes?.results ?? []) as unknown as HostRow[],
    (svcRes?.results ?? []) as unknown as ServiceRow[],
    (ruleRes?.results ?? []) as unknown as RuleRow[],
    (incRes?.results ?? []) as unknown as IncidentRow[],
    { qLower, tokens, includeRetired: include_retired }
  );
  return candidates.slice(0, maxLimit).map((c) => c.item);
}

export function queryEventsFromSnapshot(
  snapshot: OpsSnapshot,
  {
    host = null,
    service = null,
    limit = 10,
  }: { host?: string | null; service?: string | null; limit?: number } = {}
): EventRecord[] {
  const maxLimit = Math.max(1, Math.min(Number(limit) || 10, 200));
  const canonicalHost = host ? resolveHostFromSnapshot(snapshot, host) : null;
  const serviceLower = service ? String(service).trim().toLowerCase() : null;

  const out: EventRecord[] = [];
  for (let i = snapshot.events.length - 1; i >= 0 && out.length < maxLimit; i -= 1) {
    const r = snapshot.events[i]!;
    if (canonicalHost && r.host_name !== canonicalHost) continue;
    if (serviceLower && String(r.service_name ?? "").toLowerCase() !== serviceLower) continue;
    out.push({
      id: Number(r.id),
      ts: String(r.ts),
      host_name: r.host_name ?? null,
      service_name: String(r.service_name ?? ""),
      action: String(r.action),
      summary: String(r.summary),
      actor: String(r.actor),
      details: jsonLoadsDict(r.details_json),
    });
  }
  return out;
}

export async function queryEvents(
  db: D1DatabaseLike,
  {
    host = null,
    service = null,
    limit = 10,
  }: { host?: string | null; service?: string | null; limit?: number } = {}
): Promise<EventRecord[]> {
  const maxLimit = Math.max(1, Math.min(Number(limit) || 10, 200));
  const clauses: string[] = [];
  const params: unknown[] = [];
  if (host) {
    const canonical = await resolveHost(db, host);
    clauses.push("host_name = ?");
    params.push(canonical);
  }
  if (service) {
    clauses.push("LOWER(service_name) = LOWER(?)");
    params.push(String(service).trim());
  }
  const whereSql = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  params.push(maxLimit);

  const res = await db
    .prepare(`SELECT * FROM events ${whereSql} ORDER BY id DESC LIMIT ?`)
    .bind(...params)
    .all<EventRow>();

  return (res.results ?? []).map((r) => ({
    id: Number(r.id),
    ts: String(r.ts),
    host_name: r.host_name ?? null,
    service_name: String(r.service_name ?? ""),
    action: String(r.action),
    summary: String(r.summary),
    actor: String(r.actor),
    details: jsonLoadsDict(r.details_json),
  }));
}

async function prepareUpsertHostStatement(
  db: D1DatabaseLike,
  data: UpsertHostInput,
  now: string
): Promise<{ canonicalName: string; stmt: D1PreparedLike }> {
  const canonicalName = String(data.canonical_name ?? "").trim();
  if (!canonicalName) {
    throw new ValidationError("canonical_name is required");
  }
  const status = parseEnum(data.status ?? "active", HOST_STATUSES, "host status");

  const existing = await db
    .prepare("SELECT * FROM hosts WHERE canonical_name = ?")
    .bind(canonicalName)
    .first<HostRow>();

  const pick = (key: keyof HostRow & keyof UpsertHostInput, fallback = ""): string => {
    const incoming = data[key];
    if (incoming !== undefined && incoming !== null) {
      return String(incoming);
    }
    if (existing && existing[key] !== undefined && existing[key] !== null) {
      return String(existing[key]);
    }
    return fallback;
  };

  let aliasesJson = "[]";
  if ("aliases" in data && data.aliases !== undefined && data.aliases !== null) {
    if (!Array.isArray(data.aliases)) {
      throw new ValidationError("aliases must be an array of strings");
    }
    aliasesJson = jsonDumps(data.aliases.map((a) => String(a).trim()).filter(Boolean));
  } else if (existing) {
    aliasesJson = String(existing.aliases_json ?? "[]");
  }

  let lastLiveJson = "";
  if ("last_live" in data && data.last_live !== undefined && data.last_live !== null) {
    lastLiveJson =
      typeof data.last_live === "object" ? jsonDumps(data.last_live) : String(data.last_live);
  } else if (existing) {
    lastLiveJson = String(existing.last_live_json ?? "");
  }

  let renewalAuto = 0;
  if ("renewal_auto" in data && data.renewal_auto !== undefined && data.renewal_auto !== null) {
    renewalAuto = data.renewal_auto ? 1 : 0;
  } else if (existing) {
    renewalAuto = existing.renewal_auto ? 1 : 0;
  }

  const defaultSshAlias = status === "active" ? canonicalName : "";
  const stmt = db
    .prepare(
      `INSERT INTO hosts (
         canonical_name, aliases_json, status, env, risk_level,
         ssh_alias, ssh_user, ssh_key_ref, ip, provider,
         billing_summary, expiry_date, renewal_auto, specs_note,
         region, monitor_name, security_summary, last_live_json, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(canonical_name) DO UPDATE SET
         aliases_json = excluded.aliases_json,
         status = excluded.status,
         env = excluded.env,
         risk_level = excluded.risk_level,
         ssh_alias = excluded.ssh_alias,
         ssh_user = excluded.ssh_user,
         ssh_key_ref = excluded.ssh_key_ref,
         ip = excluded.ip,
         provider = excluded.provider,
         billing_summary = excluded.billing_summary,
         expiry_date = excluded.expiry_date,
         renewal_auto = excluded.renewal_auto,
         specs_note = excluded.specs_note,
         region = excluded.region,
         monitor_name = excluded.monitor_name,
         security_summary = excluded.security_summary,
         last_live_json = excluded.last_live_json,
         updated_at = excluded.updated_at`
    )
    .bind(
      canonicalName,
      aliasesJson,
      status,
      pick("env", ""),
      pick("risk_level", "medium"),
      pick("ssh_alias", defaultSshAlias),
      pick("ssh_user", ""),
      pick("ssh_key_ref", ""),
      pick("ip", ""),
      pick("provider", ""),
      pick("billing_summary", ""),
      pick("expiry_date", ""),
      renewalAuto,
      pick("specs_note", ""),
      pick("region", ""),
      pick("monitor_name", ""),
      pick("security_summary", ""),
      lastLiveJson,
      String(data.updated_at || now)
    );

  return { canonicalName, stmt };
}

export async function upsertHost(
  db: D1DatabaseLike,
  data: UpsertHostInput
): Promise<{
  ok: true;
  host: { canonical_name: string; status: string; ip: string; expiry_date: string } | null;
}> {
  assertNoSecrets(data, "upsert_host");
  const now = utcNow();
  const { canonicalName, stmt } = await prepareUpsertHostStatement(db, data, now);
  const [, rowRes] = await db.batch([
    stmt,
    db
      .prepare("SELECT canonical_name, status, ip, expiry_date FROM hosts WHERE canonical_name = ?")
      .bind(canonicalName),
  ]);
  const row = (rowRes?.results?.[0] ?? null) as
    | { canonical_name: string; status: string; ip: string; expiry_date: string }
    | null;
  return { ok: true, host: row };
}

async function prepareUpsertServiceStatement(
  db: D1DatabaseLike,
  data: UpsertServiceInput,
  now: string
): Promise<{ hostName: string; name: string; stmt: D1PreparedLike }> {
  const hostRef = String(data.host_name ?? data.host ?? "").trim();
  if (!hostRef) {
    throw new ValidationError("host_name is required");
  }
  const hostName = await resolveHost(db, hostRef);
  const name = String(data.name ?? "").trim();
  if (!name) {
    throw new ValidationError("service name is required");
  }
  const status = parseEnum(data.status ?? "active", SERVICE_STATUSES, "service status");

  const existing = await db
    .prepare("SELECT * FROM services WHERE host_name = ? AND name = ?")
    .bind(hostName, name)
    .first<ServiceRow>();

  const pick = (key: keyof ServiceRow & keyof UpsertServiceInput, fallback = ""): string => {
    const incoming = data[key];
    if (incoming !== undefined && incoming !== null) {
      return String(incoming);
    }
    if (existing && existing[key] !== undefined && existing[key] !== null) {
      return String(existing[key]);
    }
    return fallback;
  };

  let publicUrlsJson = "[]";
  if ("public_urls" in data && data.public_urls !== undefined && data.public_urls !== null) {
    if (!Array.isArray(data.public_urls)) {
      throw new ValidationError("public_urls must be an array of strings");
    }
    publicUrlsJson = jsonDumps(data.public_urls.map((u) => String(u)));
  } else if (existing) {
    publicUrlsJson = String(existing.public_urls_json ?? "[]");
  }

  let runbookCmdsJson = "[]";
  if ("runbook_cmds" in data && data.runbook_cmds !== undefined && data.runbook_cmds !== null) {
    if (!Array.isArray(data.runbook_cmds)) {
      throw new ValidationError("runbook_cmds must be an array of strings");
    }
    runbookCmdsJson = jsonDumps(data.runbook_cmds.map((c) => String(c)));
  } else if (existing) {
    runbookCmdsJson = String(existing.runbook_cmds_json ?? "[]");
  }

  let dnr: number;
  if ("do_not_restore" in data && data.do_not_restore !== undefined && data.do_not_restore !== null) {
    dnr = data.do_not_restore ? 1 : 0;
  } else if (existing) {
    dnr = existing.do_not_restore ? 1 : 0;
  } else {
    dnr = status === "active" ? 0 : 1;
  }

  const stmt = db
    .prepare(
      `INSERT INTO services (
         host_name, name, status, kind, deploy_path, compose_or_unit,
         listen_addr, public_urls_json, domain, tls_cert_lineage, tls_expiry,
         summary, runbook_cmds_json, notes, do_not_restore,
         retired_date, retired_reason, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(host_name, name) DO UPDATE SET
         status = excluded.status,
         kind = excluded.kind,
         deploy_path = excluded.deploy_path,
         compose_or_unit = excluded.compose_or_unit,
         listen_addr = excluded.listen_addr,
         public_urls_json = excluded.public_urls_json,
         domain = excluded.domain,
         tls_cert_lineage = excluded.tls_cert_lineage,
         tls_expiry = excluded.tls_expiry,
         summary = excluded.summary,
         runbook_cmds_json = excluded.runbook_cmds_json,
         notes = excluded.notes,
         do_not_restore = excluded.do_not_restore,
         retired_date = excluded.retired_date,
         retired_reason = excluded.retired_reason,
         updated_at = excluded.updated_at`
    )
    .bind(
      hostName,
      name,
      status,
      pick("kind"),
      pick("deploy_path"),
      pick("compose_or_unit"),
      pick("listen_addr"),
      publicUrlsJson,
      pick("domain"),
      pick("tls_cert_lineage"),
      pick("tls_expiry"),
      pick("summary"),
      runbookCmdsJson,
      pick("notes"),
      dnr,
      pick("retired_date"),
      pick("retired_reason"),
      String(data.updated_at || now)
    );

  return { hostName, name, stmt };
}

export async function upsertService(
  db: D1DatabaseLike,
  data: UpsertServiceInput
): Promise<{
  ok: true;
  service: {
    host_name: string;
    name: string;
    status: string;
    kind: string;
    listen_addr: string;
    domain: string;
  } | null;
}> {
  assertNoSecrets(data, "upsert_service");
  const now = utcNow();
  const { hostName, name, stmt } = await prepareUpsertServiceStatement(db, data, now);
  const [, rowRes] = await db.batch([
    stmt,
    db
      .prepare(
        "SELECT host_name, name, status, kind, listen_addr, domain FROM services WHERE host_name = ? AND name = ?"
      )
      .bind(hostName, name),
  ]);
  const row = (rowRes?.results?.[0] ?? null) as {
    host_name: string;
    name: string;
    status: string;
    kind: string;
    listen_addr: string;
    domain: string;
  } | null;
  return { ok: true, service: row };
}

export async function retireService(
  db: D1DatabaseLike,
  {
    host,
    name,
    reason,
    status = "deleted",
    do_not_restore = true,
    retired_date = null,
  }: RetireServiceInput
): Promise<{
  ok: true;
  tombstone: {
    host_name: string;
    name: string;
    status: "deleted" | "migrated";
    do_not_restore: boolean;
    retired_date: string;
    retired_reason: string;
  };
}> {
  const payload = { host, name, reason, status, do_not_restore, retired_date };
  assertNoSecrets(payload, "retire_service");
  const parsedStatus = parseEnum(status, SERVICE_STATUSES, "service status");
  if (parsedStatus === "active") {
    throw new ValidationError("retire_service requires status 'deleted' or 'migrated'");
  }
  const cleanReason = String(reason ?? "").trim();
  if (!cleanReason) {
    throw new ValidationError("retire_service requires a non-empty reason");
  }

  const now = utcNow();
  const rdate = String(retired_date || utcToday()).trim();
  const { hostName, name: svcName, stmt } = await prepareUpsertServiceStatement(
    db,
    {
      host_name: host,
      name,
      status: parsedStatus,
      do_not_restore: Boolean(do_not_restore),
      retired_date: rdate,
      retired_reason: cleanReason,
    },
    now
  );

  const eventStmt = db
    .prepare(
      `INSERT INTO events (ts, host_name, service_name, action, summary, actor, details_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      now,
      hostName,
      svcName,
      `retire:${parsedStatus}`,
      cleanReason,
      "agent",
      jsonDumps({ do_not_restore: Boolean(do_not_restore), retired_date: rdate })
    );

  await db.batch([stmt, eventStmt]);

  return {
    ok: true,
    tombstone: {
      host_name: hostName,
      name: svcName,
      status: parsedStatus,
      do_not_restore: Boolean(do_not_restore),
      retired_date: rdate,
      retired_reason: cleanReason,
    },
  };
}

async function addRuleInternal(
  db: D1DatabaseLike,
  data: {
    scope: string;
    severity: string;
    title: string;
    content: string;
    host_name?: string | null;
    service_name?: string | null;
    active?: boolean;
    superseded_by?: number | null;
    superseded_reason?: string;
    created_at?: string;
    updated_at?: string;
  },
  now: string
): Promise<{ ok: true; rule: Record<string, unknown> | null }> {
  const scope = parseEnum(data.scope ?? "global", RULE_SCOPES, "rule scope");
  const severity = parseEnum(data.severity ?? "gotcha", RULE_SEVERITIES, "rule severity");
  const title = String(data.title ?? "").trim();
  const content = String(data.content ?? "").trim();
  if (!title || !content) {
    throw new ValidationError("Rule title and content are required");
  }

  let { hostName, serviceName } = validateRuleTarget(scope, data.host_name, data.service_name);
  if (hostName !== null) {
    hostName = await resolveHost(db, hostName);
  }

  const active = data.active === undefined ? 1 : data.active ? 1 : 0;
  const supersededReason = String(data.superseded_reason ?? "");
  const createdAt = String(data.created_at || now);
  const updatedAt = String(data.updated_at || now);

  const existing = await db
    .prepare(
      `SELECT id FROM rules
       WHERE scope = ? AND COALESCE(host_name, '') = ?
         AND COALESCE(service_name, '') = ? AND title = ? AND active = ?
       LIMIT 1`
    )
    .bind(scope, hostName ?? "", serviceName ?? "", title, active)
    .first<{ id: number }>();

  let ruleId: number;
  if (existing) {
    ruleId = Number(existing.id);
    const [, rowRes] = await db.batch([
      db
        .prepare(
          "UPDATE rules SET severity = ?, content = ?, superseded_reason = ?, updated_at = ? WHERE id = ?"
        )
        .bind(severity, content, supersededReason, updatedAt, ruleId),
      db
        .prepare(
          "SELECT id, scope, host_name, service_name, severity, title, active FROM rules WHERE id = ?"
        )
        .bind(ruleId),
    ]);
    return { ok: true, rule: (rowRes?.results?.[0] ?? null) as Record<string, unknown> | null };
  }

  const res = await db
    .prepare(
      `INSERT INTO rules (
         scope, host_name, service_name, severity, title, content,
         active, superseded_by, superseded_reason, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      scope,
      hostName,
      serviceName,
      severity,
      title,
      content,
      active,
      data.superseded_by ?? null,
      supersededReason,
      createdAt,
      updatedAt
    )
    .run();
  ruleId = Number(res.meta?.last_row_id);

  const row = await db
    .prepare(
      "SELECT id, scope, host_name, service_name, severity, title, active FROM rules WHERE id = ?"
    )
    .bind(ruleId)
    .first();
  return { ok: true, rule: row };
}

export async function manageRule(
  db: D1DatabaseLike,
  {
    action,
    scope = null,
    host = null,
    service = null,
    severity = null,
    title = null,
    content = null,
    rule_id = null,
    superseded_by = null,
    reason = "",
  }: ManageRuleInput
): Promise<{ ok: true; rule: Record<string, unknown> | null }> {
  const act = String(action ?? "").trim().toLowerCase();
  const now = utcNow();

  if (act === "add") {
    if (!scope || !severity || !title || !content) {
      throw new ValidationError("action='add' requires scope, severity, title, and content");
    }
    const payload = {
      scope,
      severity,
      title,
      content,
      host_name: host,
      service_name: service,
    };
    assertNoSecrets(payload, "add_rule");
    return addRuleInternal(db, payload, now);
  }

  if (act === "supersede") {
    if (rule_id === null || rule_id === undefined) {
      throw new ValidationError("action='supersede' requires rule_id");
    }
    const id = Number(rule_id);
    const repId =
      superseded_by !== null && superseded_by !== undefined ? Number(superseded_by) : null;
    assertNoSecrets({ reason }, "supersede_rule");

    const checkStmts: D1PreparedLike[] = [db.prepare("SELECT id FROM rules WHERE id = ?").bind(id)];
    if (repId !== null) {
      checkStmts.push(db.prepare("SELECT id FROM rules WHERE id = ?").bind(repId));
    }
    const checkRes = await db.batch<{ id: number }>(checkStmts);
    if (!checkRes[0]?.results?.length) {
      throw new NotFoundError(`Rule id ${id} not found`);
    }
    if (repId !== null && !checkRes[1]?.results?.length) {
      throw new NotFoundError(`Replacement rule id ${repId} not found`);
    }

    const cleanReason = String(reason ?? "").trim();
    await db
      .prepare(
        "UPDATE rules SET active = 0, superseded_by = ?, superseded_reason = ?, updated_at = ? WHERE id = ?"
      )
      .bind(repId, cleanReason, now, id)
      .run();
    return {
      ok: true,
      rule: {
        id,
        active: false,
        superseded_by: repId,
        superseded_reason: cleanReason,
      },
    };
  }

  throw new ValidationError(
    `Unknown manage_rule action ${JSON.stringify(action)}; expected 'add' or 'supersede'`
  );
}

async function prepareUpsertIncident(
  db: D1DatabaseLike,
  data: IncidentInput,
  now: string
): Promise<{
  hostName: string;
  serviceName: string;
  date: string;
  title: string;
  stmt: D1PreparedLike;
}> {
  const hostRef = String(data.host_name ?? data.host ?? "").trim();
  if (!hostRef) {
    throw new ValidationError("Incident host_name is required");
  }
  const hostName = await resolveHost(db, hostRef);
  const serviceName = String(data.service_name ?? data.service ?? "").trim();
  const date = String(data.date || utcToday()).trim();
  const title = String(data.title ?? "").trim();
  if (!title) {
    throw new ValidationError("Incident title is required");
  }
  const rootCause = String(data.root_cause ?? "");
  const resolution = String(data.resolution ?? "");
  const createdAt = String(data.created_at || now);

  const stmt = db
    .prepare(
      `INSERT INTO incidents (host_name, service_name, date, title, root_cause, resolution, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(host_name, service_name, date, title) DO UPDATE SET
         root_cause = excluded.root_cause,
         resolution = excluded.resolution`
    )
    .bind(hostName, serviceName, date, title, rootCause, resolution, createdAt);

  return { hostName, serviceName, date, title, stmt };
}

export async function logEvent(
  db: D1DatabaseLike,
  {
    action,
    summary,
    host = null,
    service = "",
    actor = "agent",
    details = null,
    incident = null,
  }: LogEventInput
): Promise<{
  ok: true;
  event: {
    id: number;
    ts: string;
    host_name: string | null;
    service_name: string;
    action: string;
    summary: string;
    actor: string;
  };
  incident_id?: number;
}> {
  const payload = {
    action,
    summary,
    host,
    service,
    actor,
    details: details ?? {},
    incident,
  };
  assertNoSecrets(payload, "log_event");

  const cleanAction = String(action ?? "").trim();
  const cleanSummary = String(summary ?? "").trim();
  if (!cleanAction || !cleanSummary) {
    throw new ValidationError("action and summary are required");
  }

  const now = utcNow();
  const resolvedHost = host ? await resolveHost(db, host) : null;
  const cleanService = String(service ?? "").trim();
  const cleanActor = String(actor ?? "").trim() || "agent";

  const eventStmt = db
    .prepare(
      `INSERT INTO events (ts, host_name, service_name, action, summary, actor, details_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      now,
      resolvedHost,
      cleanService,
      cleanAction,
      cleanSummary,
      cleanActor,
      jsonDumps(details && typeof details === "object" ? details : {})
    );

  let eventId: number;
  let incidentId: number | null = null;

  if (incident && typeof incident === "object") {
    const incData: IncidentInput = { ...incident };
    if (!incData.host_name && !incData.host) {
      if (!resolvedHost) {
        throw new ValidationError("incident requires host");
      }
      incData.host_name = resolvedHost;
    }
    if (!incData.service_name && !incData.service && cleanService) {
      incData.service_name = cleanService;
    }
    const preparedInc = await prepareUpsertIncident(db, incData, now);
    const [evRes, , incRowRes] = await db.batch([
      eventStmt,
      preparedInc.stmt,
      db
        .prepare(
          "SELECT id FROM incidents WHERE host_name = ? AND service_name = ? AND date = ? AND title = ?"
        )
        .bind(
          preparedInc.hostName,
          preparedInc.serviceName,
          preparedInc.date,
          preparedInc.title
        ),
    ]);
    eventId = Number(evRes?.meta?.last_row_id ?? 0);
    incidentId = Number((incRowRes?.results?.[0] as { id?: number } | undefined)?.id ?? 0);
  } else {
    const res = await eventStmt.run();
    eventId = Number(res.meta?.last_row_id ?? 0);
  }

  const out: {
    ok: true;
    event: {
      id: number;
      ts: string;
      host_name: string | null;
      service_name: string;
      action: string;
      summary: string;
      actor: string;
    };
    incident_id?: number;
  } = {
    ok: true,
    event: {
      id: eventId,
      ts: now,
      host_name: resolvedHost,
      service_name: cleanService,
      action: cleanAction,
      summary: cleanSummary,
      actor: cleanActor,
    },
  };
  if (incidentId !== null) {
    out.incident_id = incidentId;
  }
  return out;
}

export async function saveLiveSnapshot(
  db: D1DatabaseLike,
  hostName: string,
  snapshot: LiveSnapshot
): Promise<{ ok: true; host: string }> {
  assertNoSecrets(snapshot, "save_live_snapshot");
  const now = utcNow();
  const canonical = await resolveHost(db, hostName);
  await db
    .prepare("UPDATE hosts SET last_live_json = ?, updated_at = ? WHERE canonical_name = ?")
    .bind(jsonDumps(snapshot), now, canonical)
    .run();
  return { ok: true, host: canonical };
}

export async function saveLiveSnapshotsBatch(
  db: D1DatabaseLike,
  entries: ReadonlyArray<{ canonicalName: string; snapshot: LiveSnapshot }>
): Promise<void> {
  if (entries.length === 0) return;
  const now = utcNow();
  const stmts: D1PreparedLike[] = [];
  for (const { canonicalName, snapshot } of entries) {
    assertNoSecrets(snapshot, `save_live_snapshot.${canonicalName}`);
    stmts.push(
      db
        .prepare("UPDATE hosts SET last_live_json = ?, updated_at = ? WHERE canonical_name = ?")
        .bind(jsonDumps(snapshot), now, canonicalName)
    );
  }
  await db.batch(stmts);
}

export function exportAllFromSnapshot(snapshot: OpsSnapshot): Record<string, unknown> {
  const ruleDict = (r: RuleRow, includeScope: boolean): Record<string, unknown> => {
    const d: Record<string, unknown> = {};
    if (includeScope) {
      d.scope = r.scope;
      d.host_name = r.host_name;
      d.service_name = r.service_name;
    }
    d.severity = r.severity;
    d.title = r.title;
    d.content = r.content;
    d.active = Boolean(r.active);
    if (r.superseded_reason) {
      d.superseded_reason = r.superseded_reason;
    }
    return d;
  };

  const globalRules: Record<string, unknown>[] = [];
  const scopedRules: RuleRow[] = [];
  for (const r of snapshot.rules) {
    if (r.scope === "global") globalRules.push(ruleDict(r, false));
    else scopedRules.push(r);
  }
  scopedRules.sort(
    (a, b) =>
      String(a.host_name ?? "").localeCompare(String(b.host_name ?? "")) ||
      String(a.service_name ?? "").localeCompare(String(b.service_name ?? "")) ||
      a.id - b.id
  );

  const activeServices: Record<string, unknown>[] = [];
  const tombstones: Record<string, unknown>[] = [];
  for (const parsed of snapshot.services) {
    const s = parsed.row;
    if (s.status === "active") {
      activeServices.push({
        host_name: s.host_name,
        name: s.name,
        status: s.status,
        kind: s.kind,
        deploy_path: s.deploy_path,
        compose_or_unit: s.compose_or_unit,
        listen_addr: s.listen_addr,
        public_urls: parsed.publicUrls,
        domain: s.domain,
        tls_cert_lineage: s.tls_cert_lineage,
        tls_expiry: s.tls_expiry,
        summary: s.summary,
        runbook_cmds: parsed.runbookCmds,
        notes: s.notes,
      });
    } else {
      const d: Record<string, unknown> = {
        host_name: s.host_name,
        name: s.name,
        status: s.status,
        do_not_restore: Boolean(s.do_not_restore),
        retired_date: s.retired_date,
        retired_reason: s.retired_reason,
      };
      if (s.summary) d.summary = s.summary;
      if (s.deploy_path) d.deploy_path = s.deploy_path;
      tombstones.push(d);
    }
  }

  return {
    schema_version: 1,
    global_rules: globalRules,
    hosts: snapshot.hosts.map((parsed) => {
      const h = parsed.row;
      const d: Record<string, unknown> = {
        canonical_name: h.canonical_name,
        aliases: parsed.aliases,
        status: h.status,
        env: h.env,
        risk_level: h.risk_level,
        ssh_alias: h.ssh_alias,
        ssh_user: h.ssh_user,
        ssh_key_ref: h.ssh_key_ref,
        ip: h.ip,
        provider: h.provider,
        billing_summary: h.billing_summary,
        expiry_date: h.expiry_date,
        renewal_auto: Boolean(h.renewal_auto),
        specs_note: h.specs_note,
        region: h.region,
        monitor_name: h.monitor_name,
        security_summary: h.security_summary,
      };
      if (Object.keys(parsed.lastLive).length > 0) {
        d.last_live = parsed.lastLive;
      }
      return d;
    }),
    services: activeServices,
    tombstones,
    rules: scopedRules.map((r) => ruleDict(r, true)),
    incidents: snapshot.incidents.map((i) => ({
      host_name: i.host_name,
      service_name: i.service_name,
      date: i.date,
      title: i.title,
      root_cause: i.root_cause,
      resolution: i.resolution,
    })),
    events: snapshot.events.map((e) => ({
      ts: e.ts,
      host_name: e.host_name,
      service_name: e.service_name,
      action: e.action,
      summary: e.summary,
      actor: e.actor,
      details: jsonLoadsDict(e.details_json),
    })),
  };
}

export async function exportAll(db: D1DatabaseLike): Promise<Record<string, unknown>> {
  const snapshot = await loadOpsSnapshot(db);
  return exportAllFromSnapshot(snapshot);
}

function parseIsoDateDaysLeft(dateStr: string): number | null {
  if (!dateStr) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(dateStr).trim());
  if (!match) return null;
  const targetMs = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  const now = new Date();
  const todayMs = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((targetMs - todayMs) / 86400000);
}

function scopeRank(scope: string): number {
  if (scope === "global") return 0;
  if (scope === "host") return 1;
  return 2;
}

function sevRank(sev: string): number {
  if (sev === "redline") return 0;
  if (sev === "gotcha") return 1;
  return 2;
}

export function getDashboardDataFromSnapshot(snapshot: OpsSnapshot): Record<string, unknown> {
  const allServices = snapshot.services.map((parsed) => {
    const s = parsed.row;
    return {
      host_name: s.host_name,
      name: s.name,
      status: s.status,
      kind: s.kind,
      deploy_path: s.deploy_path,
      compose_or_unit: s.compose_or_unit,
      listen_addr: s.listen_addr,
      public_urls: parsed.publicUrls,
      domain: s.domain,
      tls_cert_lineage: s.tls_cert_lineage,
      tls_expiry: s.tls_expiry,
      tls_days_left: parseIsoDateDaysLeft(s.tls_expiry),
      summary: s.summary,
      runbook_cmds: parsed.runbookCmds,
      notes: s.notes,
      do_not_restore: Boolean(s.do_not_restore),
      retired_date: s.retired_date,
      retired_reason: s.retired_reason,
      updated_at: s.updated_at,
    };
  });

  const activeServices = allServices.filter((s) => s.status === "active");
  const tombstones = allServices.filter((s) => s.status !== "active");

  const allHosts = snapshot.hosts.map((parsed) => {
    const h = parsed.row;
    return {
      canonical_name: h.canonical_name,
      aliases: parsed.aliases,
      status: h.status,
      env: h.env,
      risk_level: h.risk_level,
      ssh_alias: h.ssh_alias,
      ssh_user: h.ssh_user,
      ssh_key_ref: h.ssh_key_ref,
      ip: h.ip,
      provider: h.provider,
      billing_summary: h.billing_summary,
      expiry_date: h.expiry_date,
      expiry_days_left: parseIsoDateDaysLeft(h.expiry_date),
      renewal_auto: Boolean(h.renewal_auto),
      specs_note: h.specs_note,
      region: h.region,
      monitor_name: h.monitor_name,
      security_summary: h.security_summary,
      last_live: parsed.lastLive,
      service_count: snapshot.activeServicesByHost.get(h.canonical_name)?.length ?? 0,
      updated_at: h.updated_at,
    };
  });

  const activeHosts = allHosts.filter((h) => h.status === "active");
  const retiredHosts = allHosts.filter((h) => h.status !== "active");

  const domainsCerts = activeServices
    .filter((s) => s.domain || s.tls_expiry || s.public_urls.length > 0)
    .map((s) => ({
      host_name: s.host_name,
      service_name: s.name,
      domain: s.domain || s.public_urls[0] || "-",
      public_urls: s.public_urls,
      tls_cert_lineage: s.tls_cert_lineage,
      tls_expiry: s.tls_expiry,
      days_left: s.tls_days_left,
      listen_addr: s.listen_addr,
    }))
    .sort((a, b) => {
      const da = a.tls_expiry || "9999-99-99";
      const dbStr = b.tls_expiry || "9999-99-99";
      return da.localeCompare(dbStr) || a.domain.localeCompare(b.domain);
    });

  const certsWithExpiry = domainsCerts.filter((c) => c.tls_expiry && c.days_left !== null);
  const soonestCert = certsWithExpiry[0] ?? null;

  const rules = [...snapshot.activeRules]
    .sort(
      (a, b) =>
        scopeRank(a.scope) - scopeRank(b.scope) ||
        sevRank(a.severity) - sevRank(b.severity) ||
        a.id - b.id
    )
    .map((r) => ({
      id: Number(r.id),
      scope: r.scope,
      host_name: r.host_name,
      service_name: r.service_name,
      severity: r.severity,
      title: r.title,
      content: r.content,
      active: Boolean(r.active),
    }));

  const incidents = snapshot.incidents.map((i) => ({
    id: Number(i.id),
    host_name: i.host_name,
    service_name: i.service_name,
    date: i.date,
    title: i.title,
    root_cause: i.root_cause,
    resolution: i.resolution,
  }));

  const recentEvents = snapshot.events.slice(-50).reverse().map((e) => ({
    id: Number(e.id),
    ts: e.ts,
    host_name: e.host_name,
    service_name: e.service_name,
    action: e.action,
    summary: e.summary,
    actor: e.actor,
    details: jsonLoadsDict(e.details_json),
  }));

  return {
    generated_at: utcNow(),
    stats: {
      active_hosts: activeHosts.length,
      retired_hosts: retiredHosts.length,
      active_services: activeServices.length,
      tombstones: tombstones.length,
      active_rules: rules.length,
      soonest_cert: soonestCert,
    },
    active_hosts: activeHosts,
    retired_hosts: retiredHosts,
    active_services: activeServices,
    tombstones,
    domains_certs: domainsCerts,
    rules,
    incidents,
    events: recentEvents,
  };
}

export async function getDashboardData(db: D1DatabaseLike): Promise<Record<string, unknown>> {
  const snapshot = await loadOpsSnapshot(db);
  return getDashboardDataFromSnapshot(snapshot);
}
