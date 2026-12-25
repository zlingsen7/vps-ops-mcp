import {
  HOST_STATUSES,
  RULE_SCOPES,
  RULE_SEVERITIES,
  SERVICE_STATUSES,
  type BudgetMeta,
  type RuleScope,
} from "./types.ts";

export { HOST_STATUSES, RULE_SCOPES, RULE_SEVERITIES, SERVICE_STATUSES };

export class OpsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OpsError";
  }
}

export class ValidationError extends OpsError {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export class NotFoundError extends OpsError {
  constructor(message: string) {
    super(message);
    this.name = "NotFoundError";
  }
}

export class SecretDetectedError extends OpsError {
  constructor(message: string) {
    super(message);
    this.name = "SecretDetectedError";
  }
}

export function parseEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  label: string
): T {
  const normalized = String(value ?? "").trim().toLowerCase();
  if (!(allowed as readonly string[]).includes(normalized)) {
    throw new ValidationError(
      `Invalid ${label} ${JSON.stringify(value)}; expected one of: ${allowed.join(", ")}`
    );
  }
  return normalized as T;
}

export function validateRuleTarget(
  scope: RuleScope,
  hostName: unknown,
  serviceName: unknown
): { hostName: string | null; serviceName: string | null } {
  const host = hostName ? String(hostName).trim() : null;
  const service = serviceName ? String(serviceName).trim() : null;
  if (scope === "global") {
    if (host || service) {
      throw new ValidationError("Global rules must not specify host_name or service_name");
    }
    return { hostName: null, serviceName: null };
  }
  if (scope === "host") {
    if (!host) {
      throw new ValidationError("Host-scoped rules require host_name");
    }
    if (service) {
      throw new ValidationError("Host-scoped rules must not specify service_name");
    }
    return { hostName: host, serviceName: null };
  }
  if (!host || !service) {
    throw new ValidationError("Service-scoped rules require both host_name and service_name");
  }
  return { hostName: host, serviceName: service };
}

const PEM_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}(?=\s|$|[",;)\]])/;
const TOKEN_PREFIX_RE =
  /(?<![A-Za-z0-9_])(sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|cf(?:ut|at)_[A-Za-z0-9_-]{20,}|sbp_[a-fA-F0-9]{24,}|npm_[A-Za-z0-9]{24,})(?![A-Za-z0-9_])/;
const INLINE_ASSIGN_RE =
  /(?<![A-Za-z0-9_])(password|passwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|bot[_-]?token|private[_-]?key|signing[_-]?key|webhook[_-]?secret|session[_-]?token|token)\s*[:=]\s*['"]?(\$\{[^}\s]+\}|\{\{[^}\s]+\}\}|<[^>\s]+>|[^\s'"`,;)\]}]{6,})['"]?/gi;
const PBKDF2_HASH_RE =
  /(?<![A-Za-z0-9_])([0-9a-fA-F]{8,}\$pbkdf2(?:[_:-][A-Za-z0-9]+)*\$[A-Za-z0-9+/=._-]{16,}|pbkdf2:[A-Za-z0-9_-]+:\d+\$[A-Za-z0-9+/=._-]{6,}\$[A-Za-z0-9+/=._-]{16,}|[0-9a-fA-F]{12,}\$pbkdf2[A-Za-z0-9_:-]*\$?[0-9a-fA-F]{24,})/;
const PROXY_URI_RE =
  /\b(?:vless|vmess|trojan|hysteria2?|hy2|tuic|ss|ssr):\/\/[^\s'"`<>]{8,}/i;
const PROXY_CONTEXT_RE =
  /\b(?:vless|vmess|trojan|xray|sing-?box|hysteria2?|tuic|shadowsocks|clash|mihomo|reality)\b|订阅|代理节点|节点密码/i;
const UUID_RE =
  /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/;
const WIREGUARD_KEY_RE =
  /(?<![A-Za-z0-9_])(?:PrivateKey|PresharedKey|wg[_-]?private[_-]?key)\s*[:=]\s*['"]?[A-Za-z0-9+/]{42,44}={0,2}['"]?/i;
const JWT_RE =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/;
const BASE64_JSON_CANDIDATE_RE =
  /(?<![A-Za-z0-9+/=_-])eyJ[A-Za-z0-9+/=_-]{36,}(?![A-Za-z0-9+/=_-])/g;
const STANDALONE_TOKEN_RE = /(?<![A-Za-z0-9/_.:-])([A-Za-z0-9+/=_-]{32,})(?![A-Za-z0-9/_.:-])/g;

const PLACEHOLDER_VALUES = new Set([
  "none",
  "null",
  "true",
  "false",
  "yes",
  "no",
  "changeme",
  "placeholder",
  "example",
  "redacted",
  "masked",
  "disabled",
  "required",
  "optional",
  "secret",
  "password",
  "token",
  "0600",
]);

function isPlaceholder(value: string): boolean {
  const stripped = value.trim();
  const lower = stripped.toLowerCase();
  if (PLACEHOLDER_VALUES.has(lower)) {
    return true;
  }
  if (
    (stripped.startsWith("<") ||
      stripped.startsWith("${") ||
      stripped.startsWith("{{") ||
      stripped.startsWith("$")) &&
    (stripped.endsWith(">") || stripped.endsWith("}") || stripped.endsWith("}}"))
  ) {
    return true;
  }
  if (
    lower.startsWith("your_") ||
    lower.startsWith("your-") ||
    lower.startsWith("example_") ||
    lower.startsWith("replace_") ||
    lower.startsWith("xxx") ||
    lower.startsWith("***") ||
    lower.startsWith("...")
  ) {
    return true;
  }
  if (stripped.length > 0 && /^[*xX.]+$/.test(stripped)) {
    return true;
  }
  if (stripped.startsWith("/") || stripped.startsWith("~/") || stripped.startsWith("./")) {
    return true;
  }
  return false;
}

export function shannonEntropy(text: string): number {
  const len = text.length;
  if (len === 0) return 0;
  const asciiCounts = new Uint16Array(128);
  let extraCounts: Map<number, number> | null = null;
  for (let i = 0; i < len; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 128) {
      asciiCounts[code] = (asciiCounts[code] ?? 0) + 1;
    } else {
      if (!extraCounts) extraCounts = new Map();
      extraCounts.set(code, (extraCounts.get(code) ?? 0) + 1);
    }
  }
  let entropy = 0;
  const invLen = 1 / len;
  for (let i = 0; i < 128; i += 1) {
    const c = asciiCounts[i] ?? 0;
    if (c > 0) {
      const p = c * invLen;
      entropy -= p * Math.log2(p);
    }
  }
  if (extraCounts) {
    for (const c of extraCounts.values()) {
      const p = c * invLen;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

function isCloudflareTunnelToken(candidate: string): boolean {
  try {
    const normalized = candidate.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const decoded = atob(padded);
    const parsed: unknown = JSON.parse(decoded);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return false;
    }
    const obj = parsed as Record<string, unknown>;
    return (
      typeof obj.a === "string" &&
      typeof obj.t === "string" &&
      typeof obj.s === "string" &&
      obj.a.length >= 8 &&
      obj.t.length >= 8 &&
      obj.s.length >= 16
    );
  } catch {
    return false;
  }
}

function isLikelyRandomSecretToken(token: string): boolean {
  const len = token.length;
  if (len < 32 || len > 256) return false;
  if (isPlaceholder(token)) return false;

  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let isHex = true;
  let hasHyphen = false;

  for (let i = 0; i < len; i += 1) {
    const c = token.charCodeAt(i);
    if (c >= 97 && c <= 122) {
      hasLower = true;
      if (c > 102) isHex = false;
    } else if (c >= 65 && c <= 90) {
      hasUpper = true;
      if (c > 70) isHex = false;
    } else if (c >= 48 && c <= 57) {
      hasDigit = true;
    } else {
      isHex = false;
      if (c === 45) hasHyphen = true;
    }
  }

  if (isHex && len <= 64) return false;
  if (!(hasLower && hasUpper && hasDigit)) return false;

  if (hasHyphen && /^[A-Za-z0-9-]+$/.test(token)) {
    const parts = token.split("-").filter(Boolean);
    if (parts.length >= 3 && parts.every((p) => p.length <= 16)) {
      return false;
    }
  }
  return shannonEntropy(token) >= 4.6;
}

function scanString(value: string, path: string): void {
  const len = value.length;
  if (len < 12) return;

  if (len >= 27 && value.includes("BEGIN ") && PEM_KEY_RE.test(value)) {
    throw new SecretDetectedError(`Private key material detected at ${path}`);
  }
  if (len >= 23 && value.includes("Bearer") && BEARER_RE.test(value)) {
    throw new SecretDetectedError(`Bearer token detected at ${path}`);
  }
  if (len >= 15 && TOKEN_PREFIX_RE.test(value)) {
    throw new SecretDetectedError(`API token prefix detected at ${path}`);
  }
  if (len >= 30 && value.includes("pbkdf2") && PBKDF2_HASH_RE.test(value)) {
    throw new SecretDetectedError(`Raw PBKDF2 hash detected at ${path}`);
  }
  if (len >= 13 && value.includes("://") && PROXY_URI_RE.test(value)) {
    throw new SecretDetectedError(`Proxy URI credentials detected at ${path}`);
  }
  if (len >= 36 && value.includes("eyJ")) {
    if (JWT_RE.test(value)) {
      throw new SecretDetectedError(`JWT token detected at ${path}`);
    }
    BASE64_JSON_CANDIDATE_RE.lastIndex = 0;
    let b64Match: RegExpExecArray | null;
    while ((b64Match = BASE64_JSON_CANDIDATE_RE.exec(value)) !== null) {
      if (isCloudflareTunnelToken(b64Match[0])) {
        throw new SecretDetectedError(`Cloudflare Tunnel token detected at ${path}`);
      }
    }
  }
  if (len >= 36 && value.includes("-") && UUID_RE.test(value) && PROXY_CONTEXT_RE.test(value)) {
    throw new SecretDetectedError(`Proxy UUID detected at ${path}`);
  }

  const hasAssignChar = value.includes("=") || value.includes(":");
  if (hasAssignChar) {
    if (len >= 50 && WIREGUARD_KEY_RE.test(value)) {
      throw new SecretDetectedError(`WireGuard key material detected at ${path}`);
    }
    INLINE_ASSIGN_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = INLINE_ASSIGN_RE.exec(value)) !== null) {
      const assigned = match[2] ?? "";
      if (!isPlaceholder(assigned)) {
        throw new SecretDetectedError(`Inline secret assignment (${match[1]}) detected at ${path}`);
      }
    }
  }

  if (len >= 32) {
    STANDALONE_TOKEN_RE.lastIndex = 0;
    let tokMatch: RegExpExecArray | null;
    while ((tokMatch = STANDALONE_TOKEN_RE.exec(value)) !== null) {
      const candidate = tokMatch[1] ?? "";
      if (isLikelyRandomSecretToken(candidate)) {
        throw new SecretDetectedError(`High-entropy secret token detected at ${path}`);
      }
    }
  }
}

export function assertNoSecrets(obj: unknown, path = "root"): void {
  if (
    obj === null ||
    obj === undefined ||
    typeof obj === "boolean" ||
    typeof obj === "number"
  ) {
    return;
  }
  if (typeof obj === "string") {
    scanString(obj, path);
    return;
  }
  if (obj instanceof Uint8Array) {
    scanString(new TextDecoder().decode(obj), path);
    return;
  }
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      assertNoSecrets(obj[i], `${path}[${i}]`);
    }
    return;
  }
  if (typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      scanString(k, `${path}.<key:${k}>`);
      assertNoSecrets(v, `${path}.${k}`);
    }
  }
}

function isAsciiPunctOrWs(code: number): boolean {
  return (
    code <= 47 ||
    (code >= 58 && code <= 64) ||
    (code >= 91 && code <= 96) ||
    (code >= 123 && code <= 126)
  );
}

export function estimateTokens(text: string): number {
  const len = text.length;
  if (len === 0) return 0;

  let cjk = 0;
  let asciiNonWs = 0;
  let wsAndPunct = 0;

  for (let i = 0; i < len; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 128) {
      if (isAsciiPunctOrWs(code)) {
        wsAndPunct += 1;
      } else {
        asciiNonWs += 1;
      }
    } else {
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
        i += 1;
      }
      cjk += 1;
    }
  }

  return Math.ceil(cjk * 1.3 + asciiNonWs / 3.8 + wsAndPunct * 0.35);
}

function trimTextToBudget(
  text: string,
  maxTokens: number,
  suffix = "\n...(truncated)"
): string {
  if (maxTokens <= 0) {
    return "";
  }
  if (estimateTokens(text) <= maxTokens) {
    return text;
  }
  const effectiveSuffix = estimateTokens(suffix) < maxTokens ? suffix : "";

  const lines = text.split(/\r?\n/);
  if (lines.length > 1) {
    let lo = 0;
    let hi = lines.length;
    let best = "";
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const candidate = lines.slice(0, mid).join("\n");
      const full = candidate
        ? candidate + effectiveSuffix
        : effectiveSuffix.replace(/^\n+/, "");
      if (estimateTokens(full) <= maxTokens) {
        best = full;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best && best.trim() !== effectiveSuffix.trim()) {
      return best;
    }
  }

  let lo = 0;
  let hi = text.length;
  let best = "";
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidate = text.slice(0, mid).trimEnd() + effectiveSuffix;
    if (estimateTokens(candidate) <= maxTokens) {
      best = candidate;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}

export type BudgetSection = readonly [priority: number, title: string, body: string];

export function fitBudget(
  sections: readonly BudgetSection[],
  maxTokens: number
): { text: string; meta: BudgetMeta } {
  if (!Number.isFinite(maxTokens) || maxTokens < 1) {
    throw new ValidationError("max_tokens must be >= 1");
  }

  const rendered: Array<{ idx: number; priority: number; title: string; block: string }> = [];
  for (let idx = 0; idx < sections.length; idx += 1) {
    const sec = sections[idx];
    if (!sec) continue;
    const [priority, title, body] = sec;
    const content = String(body ?? "").trim();
    if (!content) {
      continue;
    }
    const block = title ? `## ${title}\n${content}` : content;
    rendered.push({ idx, priority, title, block });
  }

  const fullText = rendered.map((item) => item.block).join("\n\n");
  const fullTokens = estimateTokens(fullText);
  if (fullTokens <= maxTokens) {
    return {
      text: fullText,
      meta: {
        est_tokens: fullTokens,
        budget_tokens: maxTokens,
        truncated: false,
        omitted_sections: [],
      },
    };
  }

  const ordered = [...rendered].sort((a, b) => a.priority - b.priority || a.idx - b.idx);
  const selected = new Map<number, string>();
  const omitted: string[] = [];
  let truncated = false;

  const assemble = (map: Map<number, string>): string =>
    Array.from(map.keys())
      .sort((a, b) => a - b)
      .map((i) => map.get(i) ?? "")
      .join("\n\n");

  for (const { idx, priority, title, block } of ordered) {
    const trial = new Map(selected);
    trial.set(idx, block);
    if (estimateTokens(assemble(trial)) <= maxTokens) {
      selected.set(idx, block);
      continue;
    }

    truncated = true;
    const currentText = assemble(selected);
    const sepOverhead = currentText ? estimateTokens("\n\n") : 0;
    const remaining = maxTokens - estimateTokens(currentText) - sepOverhead;
    if (remaining >= 24 || (priority === 0 && remaining > 0)) {
      const trimmed = trimTextToBudget(block, remaining);
      if (trimmed) {
        trial.set(idx, trimmed);
        if (estimateTokens(assemble(trial)) <= maxTokens) {
          selected.set(idx, trimmed);
          continue;
        }
      }
    }
    if (title) {
      omitted.push(title);
    }
  }

  let finalText = assemble(selected);
  if (estimateTokens(finalText) > maxTokens) {
    finalText = trimTextToBudget(finalText, maxTokens);
    truncated = true;
  }

  return {
    text: finalText,
    meta: {
      est_tokens: estimateTokens(finalText),
      budget_tokens: maxTokens,
      truncated,
      omitted_sections: omitted,
    },
  };
}
