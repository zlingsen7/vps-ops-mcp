import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

import {
  SecretDetectedError,
  assertNoSecrets,
  buildContext,
  createApp,
  estimateTokens,
  search,
} from "../dist/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_ROOT = path.resolve(__dirname, "..");
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, "schema.sql"), "utf8");
const SEED_EXPORT = JSON.parse(
  fs.readFileSync(path.join(WORKER_ROOT, "examples", "seed.example.json"), "utf8")
);

class D1PreparedAdapter {
  constructor(sqlite, sql, params = []) {
    this.sqlite = sqlite;
    this.sql = sql;
    this.params = params;
  }

  bind(...params) {
    return new D1PreparedAdapter(this.sqlite, this.sql, params);
  }

  _executeSync() {
    const trimmed = this.sql.trim().toUpperCase();
    const isRead = trimmed.startsWith("SELECT") || trimmed.startsWith("PRAGMA") || trimmed.startsWith("WITH");
    const stmt = this.sqlite.prepare(this.sql);
    if (isRead) {
      const rows = stmt.all(...this.params);
      return { results: rows.map((r) => ({ ...r })), success: true };
    }
    const info = stmt.run(...this.params);
    return {
      results: [],
      success: true,
      meta: {
        last_row_id: Number(info.lastInsertRowid ?? 0),
        changes: Number(info.changes ?? 0),
      },
    };
  }

  async all() {
    const stmt = this.sqlite.prepare(this.sql);
    const rows = stmt.all(...this.params);
    return { results: rows.map((r) => ({ ...r })), success: true };
  }

  async first(colName) {
    const stmt = this.sqlite.prepare(this.sql);
    const row = stmt.get(...this.params);
    if (!row) return null;
    if (colName) return row[colName];
    return { ...row };
  }

  async run() {
    const stmt = this.sqlite.prepare(this.sql);
    const info = stmt.run(...this.params);
    return {
      success: true,
      meta: {
        last_row_id: Number(info.lastInsertRowid ?? 0),
        changes: Number(info.changes ?? 0),
      },
    };
  }
}

function createMockD1() {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");
  sqlite.exec(SCHEMA_SQL);
  const stats = { batchCalls: 0 };
  return {
    sqlite,
    stats,
    prepare(sql) {
      return new D1PreparedAdapter(sqlite, sql);
    },
    async batch(statements) {
      stats.batchCalls += 1;
      sqlite.exec("BEGIN");
      try {
        const results = [];
        for (const stmt of statements) {
          results.push(stmt._executeSync());
        }
        sqlite.exec("COMMIT");
        return results;
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
    },
  };
}

function seedExportIntoSqlite(sqlite, payload) {
  const now = "2026-12-07T00:00:00Z";
  const hostStmt = sqlite.prepare(`
    INSERT INTO hosts (
      canonical_name, aliases_json, status, env, risk_level,
      ssh_alias, ssh_user, ssh_key_ref, ip, provider,
      billing_summary, expiry_date, renewal_auto, specs_note,
      region, monitor_name, security_summary, last_live_json, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const h of payload.hosts || []) {
    hostStmt.run(
      h.canonical_name,
      JSON.stringify(h.aliases || []),
      h.status || "active",
      h.env || "",
      h.risk_level || "medium",
      h.ssh_alias || "",
      h.ssh_user || "",
      h.ssh_key_ref || "",
      h.ip || "",
      h.provider || "",
      h.billing_summary || "",
      h.expiry_date || "",
      h.renewal_auto ? 1 : 0,
      h.specs_note || "",
      h.region || "",
      h.monitor_name || "",
      h.security_summary || "",
      h.last_live ? JSON.stringify(h.last_live) : "",
      now
    );
  }

  const svcStmt = sqlite.prepare(`
    INSERT INTO services (
      host_name, name, status, kind, deploy_path, compose_or_unit,
      listen_addr, public_urls_json, domain, tls_cert_lineage, tls_expiry,
      summary, runbook_cmds_json, notes, do_not_restore,
      retired_date, retired_reason, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const s of payload.services || []) {
    svcStmt.run(
      s.host_name,
      s.name,
      s.status || "active",
      s.kind || "",
      s.deploy_path || "",
      s.compose_or_unit || "",
      s.listen_addr || "",
      JSON.stringify(s.public_urls || []),
      s.domain || "",
      s.tls_cert_lineage || "",
      s.tls_expiry || "",
      s.summary || "",
      JSON.stringify(s.runbook_cmds || []),
      s.notes || "",
      s.do_not_restore ? 1 : 0,
      s.retired_date || "",
      s.retired_reason || "",
      now
    );
  }
  for (const t of payload.tombstones || []) {
    svcStmt.run(
      t.host_name,
      t.name,
      t.status || "deleted",
      t.kind || "",
      t.deploy_path || "",
      t.compose_or_unit || "",
      t.listen_addr || "",
      JSON.stringify(t.public_urls || []),
      t.domain || "",
      t.tls_cert_lineage || "",
      t.tls_expiry || "",
      t.summary || "",
      JSON.stringify(t.runbook_cmds || []),
      t.notes || "",
      t.do_not_restore === false ? 0 : 1,
      t.retired_date || "",
      t.retired_reason || "",
      now
    );
  }

  const ruleStmt = sqlite.prepare(`
    INSERT INTO rules (
      scope, host_name, service_name, severity, title, content,
      active, superseded_by, superseded_reason, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const r of payload.global_rules || []) {
    ruleStmt.run(
      "global",
      null,
      null,
      r.severity,
      r.title,
      r.content,
      r.active === false ? 0 : 1,
      null,
      r.superseded_reason || "",
      now,
      now
    );
  }
  for (const r of payload.rules || []) {
    ruleStmt.run(
      r.scope,
      r.host_name ?? null,
      r.service_name ?? null,
      r.severity,
      r.title,
      r.content,
      r.active === false ? 0 : 1,
      null,
      r.superseded_reason || "",
      now,
      now
    );
  }

  const incStmt = sqlite.prepare(`
    INSERT INTO incidents (host_name, service_name, date, title, root_cause, resolution, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  for (const inc of payload.incidents || []) {
    incStmt.run(
      inc.host_name,
      inc.service_name || "",
      inc.date,
      inc.title,
      inc.root_cause || "",
      inc.resolution || "",
      now
    );
  }

  const evStmt = sqlite.prepare(`
    INSERT INTO events (ts, host_name, service_name, action, summary, actor, details_json)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  for (const ev of payload.events || []) {
    evStmt.run(
      ev.ts || now,
      ev.host_name ?? null,
      ev.service_name || "",
      ev.action,
      ev.summary,
      ev.actor || "agent",
      JSON.stringify(ev.details || {})
    );
  }
}

const TEST_TOKEN = "test_ops_token_0123456789abcdef0123456789abcdef";
const TEST_DASHBOARD_TOKEN = "test_dash_token_fedcba9876543210fedcba9876543210";
const BASE_URL = "https://ops.example.com";

function createTestEnv(deps = {}, envExtra = {}) {
  const db = createMockD1();
  seedExportIntoSqlite(db.sqlite, SEED_EXPORT);
  const env = {
    DB: db,
    OPS_API_TOKEN: TEST_TOKEN,
    DASHBOARD_TOKEN: TEST_DASHBOARD_TOKEN,
    PRISM_API_URL: "https://monitor.example.com/api/servers",
    ...envExtra,
  };
  const app = createApp({ loginFailDelayMs: 0, ...deps });
  return { db, env, app };
}

test("1. Secret guard rejects baseline secret patterns and has zero false positives on example seed", () => {
  assert.doesNotThrow(() => assertNoSecrets(SEED_EXPORT, "seed.example.json"));

  assert.throws(
    () => assertNoSecrets({ note: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc" }),
    SecretDetectedError
  );
  assert.throws(
    () => assertNoSecrets({ header: "Authorization: Bearer abcdefghijklmnop123456" }),
    SecretDetectedError
  );
  assert.throws(
    () => assertNoSecrets({ key: "sk-proj-1234567890abcdefghijklmnop" }),
    SecretDetectedError
  );
  assert.throws(
    () => assertNoSecrets({ cfg: "password=realpass123" }),
    SecretDetectedError
  );
  assert.throws(
    () =>
      assertNoSecrets({
        hash: "pbkdf2:sha256:600000$saltsalt123$abcdef0123456789abcdef0123456789",
      }),
    SecretDetectedError
  );

  assert.doesNotThrow(() =>
    assertNoSecrets({
      cfg: "password=${DB_PASS} token=<redacted> api_key=/etc/secrets/key",
    })
  );
});

test("2. ops_context supports fleet, host, service, tombstone, and strict token budget", async () => {
  const { db } = createTestEnv();

  const fleet = await buildContext(db, {});
  assert.equal(fleet.mode, "fleet");
  assert.match(fleet.text, /# Fleet Index/);
  assert.match(fleet.text, /hk-demo-01/);
  assert.match(fleet.text, /jp-demo-01/);

  const hkHost = await buildContext(db, { host: "香港机" });
  assert.equal(hkHost.mode, "host");
  assert.equal(hkHost.host, "hk-demo-01");
  assert.match(hkHost.text, /# Host: hk-demo-01 \(香港机, hk\)/);

  const svc = await buildContext(db, { host: "香港机", service: "nginx" });
  assert.equal(svc.mode, "service");
  assert.match(svc.text, /# hk-demo-01\/nginx/);

  const tombstone = await buildContext(db, { host: "hk-demo-01", service: "legacy-bot" });
  assert.equal(tombstone.mode, "tombstone");
  assert.match(tombstone.text, /TOMBSTONE \/ DO_NOT_RESTORE: hk-demo-01\/legacy-bot/);

  const budgeted = await buildContext(db, { host: "香港机", max_tokens: 200 });
  assert.ok(budgeted.est_tokens <= 200);
  assert.ok(estimateTokens(budgeted.text) <= 200);
});

test("3. Auth gate enforces public /health, Bearer on /mcp, dual-token isolation, and signed cookie", async () => {
  const { env, app } = createTestEnv();

  const healthResp = await app.fetch(new Request(`${BASE_URL}/health`), env);
  assert.equal(healthResp.status, 200);
  assert.deepEqual(await healthResp.json(), { ok: true });

  for (const [method, p] of [
    ["POST", "/mcp"],
    ["GET", "/api/dashboard"],
    ["GET", "/api/export"],
  ]) {
    const r = await app.fetch(new Request(`${BASE_URL}${p}`, { method }), env);
    assert.equal(r.status, 401);
  }

  const dashOnMcp = await app.fetch(
    new Request(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TEST_DASHBOARD_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
    env
  );
  assert.equal(dashOnMcp.status, 401);

  const opsOnLogin = await app.fetch(
    new Request(`${BASE_URL}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: TEST_TOKEN }),
    }),
    env
  );
  assert.equal(opsOnLogin.status, 401);

  const loginResp = await app.fetch(
    new Request(`${BASE_URL}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: TEST_DASHBOARD_TOKEN }),
    }),
    env
  );
  assert.equal(loginResp.status, 200);
  const setCookie = loginResp.headers.get("Set-Cookie") || "";
  assert.match(setCookie, /vps_ops_session=/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Strict/);
  const cookiePair = setCookie.split(";")[0];

  const dashResp = await app.fetch(
    new Request(`${BASE_URL}/api/dashboard`, { headers: { Cookie: cookiePair } }),
    env
  );
  assert.equal(dashResp.status, 200);
  const dashData = await dashResp.json();
  assert.equal(dashData.stats.active_hosts, 2);

  const tamperedDash = await app.fetch(
    new Request(`${BASE_URL}/api/dashboard`, { headers: { Cookie: `${cookiePair}tampered` } }),
    env
  );
  assert.equal(tamperedDash.status, 401);
});

test("4. Full MCP Streamable HTTP JSON-RPC lifecycle and secret blocking", async () => {
  const { env, app } = createTestEnv();
  const mcpPost = (payload) =>
    app.fetch(
      new Request(`${BASE_URL}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env
    );

  const initResp = await mcpPost({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
  });
  assert.equal(initResp.status, 200);
  const initJson = await initResp.json();
  assert.equal(initJson.result.serverInfo.name, "vps-ops-mcp");

  const listResp = await mcpPost({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const listJson = await listResp.json();
  assert.equal(listJson.result.tools.length, 9);

  const secretResp = await mcpPost({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "ops_upsert_service",
      arguments: {
        host: "hk-demo-01",
        name: "nginx",
        notes: "api_key=sk-proj-1234567890abcdefghijklmnop",
      },
    },
  });
  const secretJson = await secretResp.json();
  assert.equal(secretJson.result.isError, true);
  assert.equal(JSON.parse(secretJson.result.content[0].text).error, "SecretDetectedError");
});

test("5. ops_live parses Prism telemetry when configured and fails gracefully when unconfigured", async () => {
  const { env: unconfEnv, app: unconfApp } = createTestEnv({}, { PRISM_API_URL: "" });
  const unconfResp = await unconfApp.fetch(
    new Request(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TEST_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ops_live", arguments: {} },
      }),
    }),
    unconfEnv
  );
  const unconfData = JSON.parse((await unconfResp.json()).result.content[0].text);
  assert.equal(unconfData.ok, false);
  assert.match(unconfData.error, /not configured/i);

  const mockFetch = async () =>
    new Response(
      JSON.stringify({
        servers: [
          {
            name: "hk-demo-01",
            region: "HK",
            cpu: 23.456,
            ram_used: 512.0,
            ram_total: 2048.0,
            disk_used: 10240.0,
            disk_total: 40960.0,
            load_avg: "0.21 0.18 0.15",
            last_updated: 1796650000,
          },
        ],
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );

  const { db, env, app } = createTestEnv({ fetchFn: mockFetch });
  const liveResp = await app.fetch(
    new Request(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TEST_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "ops_live", arguments: { host: "香港机" } },
      }),
    }),
    env
  );
  const liveData = JSON.parse((await liveResp.json()).result.content[0].text);
  assert.equal(liveData.ok, true);
  assert.equal(liveData.hosts["hk-demo-01"].cpu_pct, 23.46);

  const ctxAfter = await buildContext(db, { host: "hk-demo-01" });
  assert.match(ctxAfter.text, /CPU 23\.46%/);
});

test("6. Web UI '/' renders HTML with strict Nonce CSP, zero unsafe-inline, zero inline styles, and zero leaks", async () => {
  const { env, app } = createTestEnv();
  const resp1 = await app.fetch(new Request(`${BASE_URL}/`), env);
  const resp2 = await app.fetch(new Request(`${BASE_URL}/`), env);
  const csp1 = resp1.headers.get("Content-Security-Policy") || "";
  const csp2 = resp2.headers.get("Content-Security-Policy") || "";

  assert.ok(!csp1.includes("unsafe-inline"));
  const m1 = csp1.match(/script-src 'nonce-([A-Za-z0-9_-]+)'/);
  const m2 = csp2.match(/script-src 'nonce-([A-Za-z0-9_-]+)'/);
  assert.ok(m1 && m2 && m1[1] !== m2[1]);

  const html = await resp1.text();
  assert.ok(html.includes(`<style nonce="${m1[1]}">`));
  assert.ok(html.includes(`<script nonce="${m1[1]}">`));
  assert.ok(!/\sstyle="/i.test(html));
  assert.ok(!html.includes("203.0.113.10"));
  assert.ok(!html.includes("hk-demo-01"));

  const scriptMatch = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);
  assert.doesNotThrow(() => new Function(scriptMatch[1]));
});

test("7. Hardened secret guard blocks proxy URIs, proxy UUIDs, WireGuard keys, CF Tunnel tokens, JWTs, and high-entropy secrets", () => {
  const cfTunnelToken = btoa(
    JSON.stringify({
      a: "0123456789abcdef0123456789abcdef",
      t: "11111111-2222-3333-4444-555555555555",
      s: "SuperSecretTunnelPayloadValue1234567890",
    })
  );
  const fakeJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

  const badInputs = [
    { uri: "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality#hk" },
    { uri: "trojan://mypassword@example.com:443#jp" },
    { uri: "hysteria2://secretpass@example.com:443#in" },
    { note: "xray config uuid 11111111-2222-3333-4444-555555555555 on hk" },
    { wg: "PrivateKey = cO9b2eF7kL3mN8pQ1rS4tU6vW0xY2zA5bC8dE1fG4hI=" },
    { tunnel: `cloudflared service install ${cfTunnelToken}` },
    { auth: fakeJwt },
    { raw: "aB9kL2mN7pQ4rS1tU8vW3xY6zA0cD5eF9gH2jK4mP7qR" },
  ];

  for (const input of badInputs) {
    assert.throws(() => assertNoSecrets(input), SecretDetectedError);
  }
});

test("8. FTS5 trigram search syncs via triggers and falls back for short CJK queries and missing FTS table", async () => {
  const { db } = createTestEnv();

  const cjk3 = await search(db, { query: "知识库" });
  assert.ok(cjk3.some((h) => h.service_name === "knowledge-mcp"));

  const cjk2 = await search(db, { query: "香港" });
  assert.ok(cjk2.some((h) => h.entity_type === "host" && h.host_name === "hk-demo-01"));

  db.sqlite.exec("DROP TABLE search_fts;");
  const fallback = await search(db, { query: "知识库" });
  assert.ok(fallback.some((h) => h.service_name === "knowledge-mcp"));
});

test("9. Isolate SnapshotCache hits with 0 D1 round trips, invalidates on write, and supports ETag 304", async () => {
  const { db, env, app } = createTestEnv();
  const auth = { Authorization: `Bearer ${TEST_TOKEN}`, "Content-Type": "application/json" };

  const beforeCold = db.stats.batchCalls;
  const r1 = await app.fetch(
    new Request(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ops_context", arguments: { host: "香港机", service: "nginx" } },
      }),
    }),
    env
  );
  assert.equal(r1.status, 200);
  assert.match(r1.headers.get("Server-Timing") || "", /cache;desc="miss"/);
  assert.equal(db.stats.batchCalls - beforeCold, 1);

  const beforeWarm = db.stats.batchCalls;
  const r2 = await app.fetch(
    new Request(`${BASE_URL}/api/dashboard`, { headers: { Authorization: `Bearer ${TEST_TOKEN}` } }),
    env
  );
  const etag = r2.headers.get("ETag");
  assert.ok(etag);
  assert.match(r2.headers.get("Server-Timing") || "", /cache;desc="hit"/);
  assert.equal(db.stats.batchCalls, beforeWarm);

  const r304 = await app.fetch(
    new Request(`${BASE_URL}/api/dashboard`, {
      headers: { Authorization: `Bearer ${TEST_TOKEN}`, "If-None-Match": etag },
    }),
    env
  );
  assert.equal(r304.status, 304);
  assert.equal(db.stats.batchCalls, beforeWarm);

  await app.fetch(
    new Request(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "ops_upsert_service",
          arguments: {
            host: "hk-demo-01",
            name: "new-svc",
            kind: "docker",
            summary: "Added after cache warm",
          },
        },
      }),
    }),
    env
  );

  const rAfter = await app.fetch(
    new Request(`${BASE_URL}/api/dashboard`, {
      headers: { Authorization: `Bearer ${TEST_TOKEN}`, "If-None-Match": etag },
    }),
    env
  );
  assert.equal(rAfter.status, 200);
  assert.notEqual(rAfter.headers.get("ETag"), etag);
});
