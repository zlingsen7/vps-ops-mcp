export const HOST_STATUSES = ["active", "decommissioned", "destroyed"] as const;
export type HostStatus = (typeof HOST_STATUSES)[number];

export const SERVICE_STATUSES = ["active", "migrated", "deleted"] as const;
export type ServiceStatus = (typeof SERVICE_STATUSES)[number];

export const RULE_SCOPES = ["global", "host", "service"] as const;
export type RuleScope = (typeof RULE_SCOPES)[number];

export const RULE_SEVERITIES = ["redline", "gotcha", "preference"] as const;
export type RuleSeverity = (typeof RULE_SEVERITIES)[number];

export type ContextMode = "fleet" | "host" | "service" | "tombstone" | "retired_host";
export type EntityType = "host" | "service" | "tombstone" | "rule" | "incident";

export interface D1MetaLike {
  last_row_id?: number;
  changes?: number;
}

export interface D1ResultLike<T = Record<string, unknown>> {
  results?: T[];
  success?: boolean;
  meta?: D1MetaLike;
}

export interface D1PreparedLike {
  bind(...values: unknown[]): D1PreparedLike;
  all<T = Record<string, unknown>>(): Promise<D1ResultLike<T>>;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  run(): Promise<D1ResultLike<never>>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedLike;
  batch<T = Record<string, unknown>>(statements: D1PreparedLike[]): Promise<D1ResultLike<T>[]>;
}

export interface ServiceFetcherLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface WorkerEnv {
  DB: D1DatabaseLike;
  OPS_API_TOKEN?: string;
  DASHBOARD_TOKEN?: string;
  PRISM_API_URL?: string;
  PRISM_MONITOR?: ServiceFetcherLike;
}

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface AppDeps {
  fetchFn?: FetchLike;
  loginFailDelayMs?: number;
  nonceGenerator?: () => string;
  cacheTtlMs?: number;
}

export interface HostRow {
  canonical_name: string;
  aliases_json: string;
  status: HostStatus;
  env: string;
  risk_level: string;
  ssh_alias: string;
  ssh_user: string;
  ssh_key_ref: string;
  ip: string;
  provider: string;
  billing_summary: string;
  expiry_date: string;
  renewal_auto: number;
  specs_note: string;
  region: string;
  monitor_name: string;
  security_summary: string;
  last_live_json: string;
  updated_at: string;
  svc_count?: number;
}

export interface ServiceRow {
  id: number;
  host_name: string;
  name: string;
  status: ServiceStatus;
  kind: string;
  deploy_path: string;
  compose_or_unit: string;
  listen_addr: string;
  public_urls_json: string;
  domain: string;
  tls_cert_lineage: string;
  tls_expiry: string;
  summary: string;
  runbook_cmds_json: string;
  notes: string;
  do_not_restore: number;
  retired_date: string;
  retired_reason: string;
  updated_at: string;
}

export interface RuleRow {
  id: number;
  scope: RuleScope;
  host_name: string | null;
  service_name: string | null;
  severity: RuleSeverity;
  title: string;
  content: string;
  active: number;
  superseded_by: number | null;
  superseded_reason: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentRow {
  id: number;
  host_name: string;
  service_name: string;
  date: string;
  title: string;
  root_cause: string;
  resolution: string;
  created_at: string;
}

export interface EventRow {
  id: number;
  ts: string;
  host_name: string | null;
  service_name: string;
  action: string;
  summary: string;
  actor: string;
  details_json: string;
}

export interface LiveSnapshot {
  name: string;
  region: string;
  cpu_pct: number | null;
  ram_used_mib: number | null;
  ram_total_mib: number | null;
  swap_used_mib: number | null;
  swap_total_mib: number | null;
  disk_used_mib: number | null;
  disk_total_mib: number | null;
  load_avg: string;
  net_in_bps: number | null;
  net_out_bps: number | null;
  net_rx_monthly: number | null;
  net_tx_monthly: number | null;
  os: string;
  kernel: string;
  last_updated: string;
  agent_version: string;
}

export interface BudgetMeta {
  est_tokens: number;
  budget_tokens: number;
  truncated: boolean;
  omitted_sections: string[];
}

export interface ContextResult extends BudgetMeta {
  mode: ContextMode;
  host: string | null;
  service: string | null;
  text: string;
}

export interface SearchHit {
  entity_type: EntityType;
  entity_id: string;
  host_name: string | null;
  service_name: string | null;
  status: string;
  title: string;
  snippet: string;
}

export interface EventRecord {
  id: number;
  ts: string;
  host_name: string | null;
  service_name: string;
  action: string;
  summary: string;
  actor: string;
  details: Record<string, unknown>;
}

export interface UpsertHostInput {
  canonical_name: string;
  aliases?: string[];
  status?: string;
  env?: string;
  risk_level?: string;
  ssh_alias?: string;
  ssh_user?: string;
  ssh_key_ref?: string;
  ip?: string;
  provider?: string;
  billing_summary?: string;
  expiry_date?: string;
  renewal_auto?: boolean;
  specs_note?: string;
  region?: string;
  monitor_name?: string;
  security_summary?: string;
  last_live?: Record<string, unknown> | string;
  updated_at?: string;
}

export interface UpsertServiceInput {
  host?: string;
  host_name?: string;
  name: string;
  status?: string;
  kind?: string;
  deploy_path?: string;
  compose_or_unit?: string;
  listen_addr?: string;
  public_urls?: string[];
  domain?: string;
  tls_cert_lineage?: string;
  tls_expiry?: string;
  summary?: string;
  runbook_cmds?: string[];
  notes?: string;
  do_not_restore?: boolean;
  retired_date?: string;
  retired_reason?: string;
  updated_at?: string;
}

export interface RetireServiceInput {
  host: string;
  name: string;
  reason: string;
  status?: string;
  do_not_restore?: boolean;
  retired_date?: string | null;
}

export interface ManageRuleInput {
  action: string;
  scope?: string | null;
  host?: string | null;
  service?: string | null;
  severity?: string | null;
  title?: string | null;
  content?: string | null;
  rule_id?: number | null;
  superseded_by?: number | null;
  reason?: string;
}

export interface IncidentInput {
  host?: string;
  host_name?: string;
  service?: string;
  service_name?: string;
  title: string;
  root_cause?: string;
  resolution?: string;
  date?: string;
  created_at?: string;
}

export interface LogEventInput {
  action: string;
  summary: string;
  host?: string | null;
  service?: string;
  actor?: string;
  details?: Record<string, unknown> | null;
  incident?: IncidentInput | null;
}

export interface FetchLiveResult {
  ok: boolean;
  error?: string;
  source: string;
  hosts: Record<string, LiveSnapshot>;
  missing?: string[];
  cached?: Record<string, Record<string, unknown>>;
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface McpToolCallResult {
  content: Array<{ type: "text"; text: string }>;
  isError: boolean;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
}

export type JsonRpcId = string | number | null;

export interface JsonRpcSuccessResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;
