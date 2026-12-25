import {
  buildContext,
  exportAllFromSnapshot,
  getDashboardDataFromSnapshot,
  search,
} from "./db.ts";
import { SecretDetectedError, assertNoSecrets, estimateTokens, shannonEntropy } from "./guard.ts";
import { fetchLive } from "./live.ts";
import { handleMcpRequest } from "./mcp.ts";
import { SnapshotCache } from "./snapshot.ts";
import type { AppDeps, WorkerEnv } from "./types.ts";
import { renderDashboardHtml } from "./ui.ts";

const SESSION_COOKIE_NAME = "vps_ops_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const ENCODER = new TextEncoder();

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function generateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean;
  };
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

const secretDigestCache = new Map<string, Uint8Array>();
const hmacKeyCache = new Map<string, CryptoKey>();

async function sha256Cached(secret: string): Promise<Uint8Array> {
  const cached = secretDigestCache.get(secret);
  if (cached) return cached;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ENCODER.encode(secret)));
  if (secretDigestCache.size > 8) secretDigestCache.clear();
  secretDigestCache.set(secret, digest);
  return digest;
}

async function constantTimeSecretEqual(provided: unknown, expectedSecret: string): Promise<boolean> {
  if (typeof provided !== "string") return false;
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", ENCODER.encode(provided)),
    sha256Cached(expectedSecret),
  ]);
  return constantTimeBytesEqual(new Uint8Array(ha), hb);
}

async function computeWeakEtag(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", ENCODER.encode(input));
  const tag = base64UrlEncode(new Uint8Array(digest).subarray(0, 16));
  return `W/"${tag}"`;
}

function ifNoneMatchMatches(headerValue: string | null, etag: string): boolean {
  if (!headerValue) return false;
  const stripWeak = (v: string): string => v.trim().replace(/^W\//i, "");
  const target = stripWeak(etag);
  for (const part of headerValue.split(",")) {
    const trimmed = part.trim();
    if (trimmed === "*" || stripWeak(trimmed) === target) {
      return true;
    }
  }
  return false;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  const cached = hmacKeyCache.get(secret);
  if (cached) return cached;
  const key = await crypto.subtle.importKey(
    "raw",
    ENCODER.encode(`vps-ops-session:${secret}`),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  if (hmacKeyCache.size > 8) hmacKeyCache.clear();
  hmacKeyCache.set(secret, key);
  return key;
}

async function createSessionToken(
  secret: string,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<string> {
  const payload = JSON.stringify({ exp: nowSec + SESSION_TTL_SECONDS });
  const payloadB64 = base64UrlEncode(ENCODER.encode(payload));
  const key = await importHmacKey(secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, ENCODER.encode(payloadB64));
  const sigB64 = base64UrlEncode(new Uint8Array(sigBuf));
  return `${payloadB64}.${sigB64}`;
}

async function verifySessionToken(
  token: string,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<boolean> {
  if (!token || !secret) return false;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) return false;
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  if (!payloadB64 || !sigB64) return false;

  let sigBytes: Uint8Array;
  try {
    sigBytes = base64UrlDecode(sigB64);
  } catch {
    return false;
  }

  const key = await importHmacKey(secret);
  const expectedBuf = await crypto.subtle.sign("HMAC", key, ENCODER.encode(payloadB64));
  const expectedBytes = new Uint8Array(expectedBuf);
  if (!constantTimeBytesEqual(sigBytes, expectedBytes)) {
    return false;
  }

  try {
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(payloadB64))) as {
      exp?: unknown;
    };
    return typeof payload?.exp === "number" && payload.exp > nowSec;
  } catch {
    return false;
  }
}

function parseCookies(headerValue: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!headerValue) return map;
  for (const part of headerValue.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (name) map.set(name, val);
  }
  return map;
}

function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get("Authorization") ?? "";
  const match = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  return match?.[1] ?? null;
}

async function hasValidBearer(request: Request, env: WorkerEnv): Promise<boolean> {
  const expected = env.OPS_API_TOKEN;
  if (!expected) return false;
  const provided = extractBearerToken(request);
  if (!provided) return false;
  return constantTimeSecretEqual(provided, expected);
}

async function hasValidSessionCookie(request: Request, env: WorkerEnv): Promise<boolean> {
  const expected = env.DASHBOARD_TOKEN || env.OPS_API_TOKEN;
  if (!expected) return false;
  const cookies = parseCookies(request.headers.get("Cookie"));
  const token = cookies.get(SESSION_COOKIE_NAME);
  if (!token) return false;
  return verifySessionToken(token, expected);
}

function withSecurityHeaders(
  response: Response,
  {
    cspNonce,
    serverTiming,
  }: { cspNonce?: string; serverTiming?: string } = {}
): Response {
  const headers = new Headers(response.headers);
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  if (serverTiming) {
    headers.set("Server-Timing", serverTiming);
  }
  if (cspNonce) {
    headers.set(
      "Content-Security-Policy",
      `default-src 'self'; script-src 'nonce-${cspNonce}'; style-src 'nonce-${cspNonce}'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
    );
  } else if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function formatServerTiming(startMs: number, cacheDesc: string): string {
  const dur = Math.max(0, performance.now() - startMs).toFixed(2);
  return `app;dur=${dur}, cache;desc="${cacheDesc}"`;
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
  serverTiming?: string
): Response {
  return withSecurityHeaders(
    new Response(JSON.stringify(data), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...extraHeaders,
      },
    }),
    { serverTiming }
  );
}

function unauthorizedResponse(): Response {
  return jsonResponse({ error: "Unauthorized", message: "Valid authentication is required" }, 401, {
    "WWW-Authenticate": 'Bearer realm="vps-ops-mcp"',
  });
}

export function createApp(deps: AppDeps = {}) {
  const snapshotCache = new SnapshotCache(deps.cacheTtlMs ?? 30_000);

  return {
    async fetch(request: Request, env: WorkerEnv): Promise<Response> {
      const startedAt = performance.now();
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method.toUpperCase();
      const forceFresh = url.searchParams.get("fresh") === "1";

      if (path === "/health" && method === "GET") {
        return jsonResponse({ ok: true }, 200, {}, formatServerTiming(startedAt, "none"));
      }

      if (path === "/" && method === "GET") {
        const nonce = (deps.nonceGenerator ?? generateNonce)();
        return withSecurityHeaders(
          new Response(renderDashboardHtml(nonce), {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Cache-Control": "no-store",
            },
          }),
          { cspNonce: nonce, serverTiming: formatServerTiming(startedAt, "none") }
        );
      }

      if (path === "/api/auth/login" && method === "POST") {
        const dashSecret = env.DASHBOARD_TOKEN || env.OPS_API_TOKEN;
        if (!dashSecret) {
          return jsonResponse(
            { error: "ServerMisconfigured", message: "Dashboard auth token is not set" },
            500
          );
        }
        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "ValidationError", message: "Invalid JSON body" }, 400);
        }
        const rawToken =
          body && typeof body === "object" && !Array.isArray(body)
            ? (body as { token?: unknown }).token
            : "";
        const token = typeof rawToken === "string" ? rawToken.trim() : "";
        const valid = await constantTimeSecretEqual(token, dashSecret);
        if (!valid) {
          const failDelay = deps.loginFailDelayMs ?? 250;
          if (failDelay > 0) {
            await new Promise((resolve) => setTimeout(resolve, failDelay));
          }
          return unauthorizedResponse();
        }
        const signed = await createSessionToken(dashSecret);
        const cookie = `${SESSION_COOKIE_NAME}=${signed}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SECONDS}`;
        return jsonResponse({ ok: true }, 200, { "Set-Cookie": cookie });
      }

      if (path === "/api/auth/logout" && method === "POST") {
        const clearCookie = `${SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
        return jsonResponse({ ok: true }, 200, { "Set-Cookie": clearCookie });
      }

      if (path === "/mcp") {
        if (method !== "OPTIONS") {
          const ok = await hasValidBearer(request, env);
          if (!ok) {
            return unauthorizedResponse();
          }
        }
        const { response, cacheStatus } = await handleMcpRequest(request, env, deps, snapshotCache);
        return withSecurityHeaders(response, {
          serverTiming: formatServerTiming(startedAt, cacheStatus),
        });
      }

      if (path === "/api/dashboard" && method === "GET") {
        const authed = (await hasValidBearer(request, env)) || (await hasValidSessionCookie(request, env));
        if (!authed) {
          return unauthorizedResponse();
        }
        const { snapshot, cacheStatus } = await snapshotCache.get(env.DB, { forceFresh });
        const todayUtc = new Date().toISOString().slice(0, 10);
        let memo = snapshot.dashboardMemo.get(todayUtc);
        if (!memo) {
          const etag = await computeWeakEtag(`dashboard:${todayUtc}:${snapshot.revision}`);
          const body = JSON.stringify(getDashboardDataFromSnapshot(snapshot));
          memo = { etag, body };
          snapshot.dashboardMemo.set(todayUtc, memo);
        }
        if (ifNoneMatchMatches(request.headers.get("If-None-Match"), memo.etag)) {
          return withSecurityHeaders(
            new Response(null, {
              status: 304,
              headers: {
                ETag: memo.etag,
                "Cache-Control": "private, no-cache",
              },
            }),
            { serverTiming: formatServerTiming(startedAt, cacheStatus) }
          );
        }
        return withSecurityHeaders(
          new Response(memo.body, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              ETag: memo.etag,
              "Cache-Control": "private, no-cache",
            },
          }),
          { serverTiming: formatServerTiming(startedAt, cacheStatus) }
        );
      }

      if (path === "/api/live" && method === "POST") {
        const authed = (await hasValidBearer(request, env)) || (await hasValidSessionCookie(request, env));
        if (!authed) {
          return unauthorizedResponse();
        }
        let host: string | null = null;
        const ct = request.headers.get("Content-Type") ?? "";
        if (ct.includes("application/json")) {
          try {
            const body: unknown = await request.json();
            if (body && typeof body === "object" && !Array.isArray(body)) {
              const rawHost = (body as { host?: unknown }).host;
              if (typeof rawHost === "string" && rawHost.trim()) {
                host = rawHost.trim();
              }
            }
          } catch {
            // Optional body on POST /api/live
          }
        }
        const res = await fetchLive(env.DB, {
          host,
          url: env.PRISM_API_URL ?? "",
          fetchFn: deps.fetchFn ?? fetch,
          serviceBinding: deps.fetchFn ? null : env.PRISM_MONITOR ?? null,
        });
        snapshotCache.invalidate();
        return jsonResponse(res, res.ok ? 200 : 502, {}, formatServerTiming(startedAt, "write"));
      }

      if (path === "/api/export" && method === "GET") {
        const authed = (await hasValidBearer(request, env)) || (await hasValidSessionCookie(request, env));
        if (!authed) {
          return unauthorizedResponse();
        }
        const { snapshot, cacheStatus } = await snapshotCache.get(env.DB, { forceFresh });
        let memo = snapshot.exportMemo;
        if (!memo) {
          const etag = await computeWeakEtag(`export:${snapshot.revision}`);
          const body = JSON.stringify(exportAllFromSnapshot(snapshot), null, 2) + "\n";
          memo = { etag, body };
          snapshot.exportMemo = memo;
        }
        if (ifNoneMatchMatches(request.headers.get("If-None-Match"), memo.etag)) {
          return withSecurityHeaders(
            new Response(null, {
              status: 304,
              headers: {
                ETag: memo.etag,
                "Cache-Control": "private, no-cache",
              },
            }),
            { serverTiming: formatServerTiming(startedAt, cacheStatus) }
          );
        }
        return withSecurityHeaders(
          new Response(memo.body, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Disposition": 'attachment; filename="vps-ops-export.json"',
              ETag: memo.etag,
              "Cache-Control": "private, no-cache",
            },
          }),
          { serverTiming: formatServerTiming(startedAt, cacheStatus) }
        );
      }

      return jsonResponse({ error: "NotFound", message: `Route not found: ${method} ${path}` }, 404);
    },
  };
}

export {
  SecretDetectedError,
  assertNoSecrets,
  buildContext,
  estimateTokens,
  search,
  shannonEntropy,
};

export default createApp();
