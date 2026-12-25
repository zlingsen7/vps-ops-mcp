# vps-ops-mcp

Cloudflare Workers + D1 based structured VPS operational memory server for AI Agents, with Streamable HTTP MCP, a built-in read-only Web Console, write-side secret scanning, and Isolate-level snapshot caching.

## What It Does

- **Token-budgeted MCP context (`ops_context`)**: returns a compact Fleet Index, Host Card, or Service Card (with `TOMBSTONE / DO_NOT_RESTORE` protection for retired services) within a strict token budget.
- **9 MCP tools**: `ops_context`, `ops_live`, `ops_search`, `ops_events`, `ops_upsert_host`, `ops_upsert_service`, `ops_retire_service`, `ops_manage_rule`, `ops_log_event`.
- **Fast read path**: Isolate-level snapshot caching with single-flight D1 batch loading, immediate invalidation on write, FTS5 trigram search (with short-query fallback), and `ETag` / `304` support.
- **Hardened security boundaries**:
  - Dual-token isolation (`OPS_API_TOKEN` for `/mcp` read/write; `DASHBOARD_TOKEN` for Web Console read-only login with HMAC `HttpOnly; Secure; SameSite=Strict` cookies).
  - Per-request Nonce CSP (`script-src 'nonce-...'`, `style-src 'nonce-...'`, zero `'unsafe-inline'`).
  - Write-side secret guard blocking private keys, Bearer tokens, API key prefixes, PBKDF2 hashes, proxy URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `tuic://`), proxy UUIDs, WireGuard keys, Cloudflare Tunnel tokens, JWTs, and high-entropy secret strings.

## Quick Start (Deploy Your Own in ~3 Minutes)

Prerequisites: Node.js 20+ (Node 22/24 recommended for running local tests) and a free Cloudflare account.

### 1. Clone and install dev dependencies

```bash
git clone https://github.com/zlingsen7/vps-ops-mcp.git
cd vps-ops-mcp
npm install
```

### 2. Log in to Cloudflare and create your D1 database

```bash
npx wrangler login
npx wrangler d1 create vps-ops-db
```

Copy `wrangler.toml.example` to `wrangler.toml` and replace `YOUR_D1_DATABASE_ID` with the `database_id` printed by Wrangler:

```bash
cp wrangler.toml.example wrangler.toml
```

### 3. Initialize the D1 schema (tables + FTS5 triggers)

```bash
npm run db:init
```

### 4. Set your two isolated secrets

Generate two independent random 32-byte hex tokens (for example with `openssl rand -hex 32`) and set them as Worker Secrets:

```bash
npx wrangler secret put OPS_API_TOKEN
npx wrangler secret put DASHBOARD_TOKEN
```

### 5. Build and deploy

```bash
npm run deploy
```

Wrangler prints your live Worker URL, for example `https://vps-ops-mcp.<your-subdomain>.workers.dev`.

- **MCP Endpoint**: `https://<your-worker-url>/mcp`
- **Web Dashboard**: `https://<your-worker-url>/` (sign in with `DASHBOARD_TOKEN`)

## Optional Hardening and Monitoring

- **Custom domain & disable `workers.dev`**: uncomment `workers_dev = false` and `[[routes]]` in `wrangler.toml`, then put Cloudflare Zero Trust Access (Service Token for `/mcp`, email/OTP for `/`) in front of the domain.
- **Prism Monitor live metrics (`ops_live`)**: set `PRISM_API_URL` in `[vars]` (or add a `[[services]]` binding named `PRISM_MONITOR`) in `wrangler.toml`. If left empty, all other 8 tools work normally.

## Connect an MCP Client

Example Streamable HTTP MCP configuration (Claude Code / Cursor / Antigravity):

```json
{
  "mcpServers": {
    "vps-ops": {
      "url": "https://<your-worker-url>/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_OPS_API_TOKEN>"
      }
    }
  }
}
```

Once connected, ask your agent to register your first host via `ops_upsert_host` and services via `ops_upsert_service`. See `examples/seed.example.json` for the data shape.

## Local Development and Testing

```bash
npm run typecheck
npm run build
npm test
```

Tests run against the real bundled `dist/index.mjs` artifact using Node's built-in `node:sqlite` and `node:test` with zero external runtime dependencies.
