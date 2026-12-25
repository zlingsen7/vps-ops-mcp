function escapeAttr(value: string): string {
  return value.replace(/[^A-Za-z0-9+/=_-]/g, "");
}

export function renderDashboardHtml(nonce: string): string {
  const safeNonce = escapeAttr(nonce);
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VPS Ops Console</title>
<style nonce="${safeNonce}">
  :root {
    --bg: #f6f8fa;
    --surface: #ffffff;
    --surface-2: #f0f3f6;
    --border: #d8dee4;
    --text: #1f2328;
    --muted: #636c76;
    --accent: #0969da;
    --accent-soft: rgba(9, 105, 218, 0.12);
    --green: #1a7f37;
    --green-soft: rgba(26, 127, 55, 0.13);
    --amber: #9a6700;
    --amber-soft: rgba(154, 103, 0, 0.15);
    --red: #cf222e;
    --red-soft: rgba(207, 34, 46, 0.13);
    --purple: #8250df;
    --purple-soft: rgba(130, 80, 223, 0.13);
    --shadow: 0 1px 3px rgba(31, 35, 40, 0.06);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  }
  [data-theme="dark"] {
    --bg: #0d1117;
    --surface: #161b22;
    --surface-2: #1c2128;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --accent-soft: rgba(88, 166, 255, 0.16);
    --green: #3fb950;
    --green-soft: rgba(63, 185, 80, 0.16);
    --amber: #d29922;
    --amber-soft: rgba(210, 153, 34, 0.18);
    --red: #f85149;
    --red-soft: rgba(248, 81, 73, 0.16);
    --purple: #bc8cff;
    --purple-soft: rgba(188, 140, 255, 0.16);
    --shadow: 0 1px 4px rgba(0, 0, 0, 0.35);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    font-size: 14px;
  }
  .hidden { display: none !important; }
  .text-amber { color: var(--amber); }
  .my-10 { margin: 10px 0; }
  .mt-12 { margin-top: 12px; }
  .mb-20 { margin-bottom: 20px; }
  .sec-title { margin: 0 0 10px; }
  .pill-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px; }
  .container { max-width: 1280px; margin: 0 auto; padding: 20px 16px 48px; }
  .login-wrap {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }
  .login-card {
    width: 100%;
    max-width: 400px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 28px;
    box-shadow: var(--shadow);
  }
  .login-card h1 { margin: 0 0 6px; font-size: 20px; }
  .login-card p { margin: 0 0 18px; color: var(--muted); font-size: 13px; }
  label { display: block; font-weight: 600; margin-bottom: 6px; font-size: 13px; }
  input[type="password"], input[type="text"], select {
    width: 100%;
    padding: 9px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    outline: none;
  }
  input:focus, select:focus { border-color: var(--accent); }
  .btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 8px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s, border-color 0.15s;
  }
  .btn:hover { background: var(--surface-2); border-color: var(--accent); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-primary {
    background: var(--accent);
    border-color: var(--accent);
    color: #ffffff;
  }
  .btn-primary:hover { filter: brightness(1.08); background: var(--accent); }
  .btn-full { width: 100%; justify-content: center; margin-top: 14px; padding: 10px 14px; }
  .err-msg { color: var(--red); font-size: 13px; margin-top: 10px; min-height: 18px; }

  .topbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 18px;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
  .brand-tag {
    font-family: var(--mono);
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }

  .stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .stat-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: var(--shadow);
  }
  .stat-label { color: var(--muted); font-size: 12px; font-weight: 600; }
  .stat-val { font-size: 24px; font-weight: 700; margin-top: 4px; line-height: 1.2; }
  .stat-sub { color: var(--muted); font-size: 12px; margin-top: 4px; }

  .tabs {
    display: flex;
    gap: 6px;
    overflow-x: auto;
    border-bottom: 1px solid var(--border);
    margin-bottom: 18px;
    padding-bottom: 8px;
  }
  .tab-btn {
    padding: 7px 14px;
    border-radius: 8px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .tab-btn:hover { background: var(--surface-2); color: var(--text); }
  .tab-btn.active {
    background: var(--accent-soft);
    color: var(--accent);
    border-color: var(--accent-soft);
  }

  .cards-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 14px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    box-shadow: var(--shadow);
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 8px;
    margin-bottom: 10px;
  }
  .card-title { font-size: 16px; font-weight: 700; margin: 0; }
  .card-sub { color: var(--muted); font-size: 12px; margin-top: 2px; }

  .pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    white-space: nowrap;
  }
  .pill-ok { background: var(--green-soft); color: var(--green); }
  .pill-warn { background: var(--amber-soft); color: var(--amber); }
  .pill-danger { background: var(--red-soft); color: var(--red); }
  .pill-info { background: var(--accent-soft); color: var(--accent); }
  .pill-pref { background: var(--purple-soft); color: var(--purple); }
  .pill-muted { background: var(--surface-2); color: var(--muted); }

  .copy-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 12px;
    padding: 4px 10px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    cursor: pointer;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .copy-pill:hover { border-color: var(--accent); color: var(--accent); }

  .metrics { margin: 12px 0; display: grid; gap: 8px; }
  .metric-row { display: grid; gap: 3px; }
  .metric-head { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); }
  .metric-head strong { color: var(--text); font-family: var(--mono); }
  .bar { height: 7px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--accent); border-radius: 999px; width: 0%; }
  .bar-fill.warn { background: var(--amber); }
  .bar-fill.danger { background: var(--red); }

  .meta-list { display: grid; gap: 5px; font-size: 12.5px; color: var(--muted); }
  .meta-list strong { color: var(--text); }
  .mono { font-family: var(--mono); font-size: 12px; }

  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
    align-items: center;
  }
  .toolbar input, .toolbar select { width: auto; min-width: 180px; }

  .table-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow-x: auto;
    box-shadow: var(--shadow);
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td {
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { background: var(--surface-2); font-weight: 600; color: var(--muted); font-size: 12px; white-space: nowrap; }
  tr:last-child td { border-bottom: none; }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }

  .runbook-list { display: grid; gap: 6px; margin-top: 8px; }
  .cmd-box {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 11.5px;
    word-break: break-all;
  }
  .cmd-copy {
    flex-shrink: 0;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 11px;
    cursor: pointer;
  }
  .cmd-copy:hover { border-color: var(--accent); color: var(--accent); }

  .rule-item {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 10px;
  }
  .rule-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
  .rule-title { font-weight: 700; }
  .rule-body { color: var(--muted); font-size: 13px; }

  details.ref-box {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 12px;
  }
  details.ref-box summary {
    cursor: pointer;
    font-weight: 700;
    font-size: 14px;
  }
  .toast {
    position: fixed;
    right: 16px;
    bottom: 16px;
    background: var(--text);
    color: var(--bg);
    padding: 9px 14px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 600;
    z-index: 999;
    box-shadow: var(--shadow);
  }
</style>
</head>
<body>
<div id="login-view" class="login-wrap hidden">
  <div class="login-card">
    <h1>VPS Ops Console</h1>
    <p>只读运维仪表盘。请输入 <code>DASHBOARD_TOKEN</code> 登录。</p>
    <form id="login-form">
      <label for="token-input">Dashboard Token</label>
      <input id="token-input" type="password" autocomplete="current-password" placeholder="输入 DASHBOARD_TOKEN" required>
      <button id="login-btn" class="btn btn-primary btn-full" type="submit">登录控制台</button>
      <div id="login-err" class="err-msg"></div>
    </form>
  </div>
</div>

<div id="app-view" class="container hidden">
  <div class="topbar">
    <div class="brand">
      <h1>VPS Ops Console</h1>
      <span class="brand-tag">D1 + Streamable MCP</span>
      <span id="gen-time" class="card-sub"></span>
    </div>
    <div class="actions">
      <button id="btn-live" class="btn btn-primary" type="button">刷新实时监控 (Prism)</button>
      <button id="btn-export" class="btn" type="button">导出 JSON 备份</button>
      <button id="btn-theme" class="btn" type="button">切换主题</button>
      <button id="btn-logout" class="btn" type="button">退出登录</button>
    </div>
  </div>

  <div id="stats-bar" class="stats-grid"></div>

  <div class="tabs" id="tabs-nav">
    <button class="tab-btn active" data-tab="fleet" type="button">舰队总览</button>
    <button class="tab-btn" data-tab="services" type="button">活跃服务</button>
    <button class="tab-btn" data-tab="certs" type="button">域名与证书</button>
    <button class="tab-btn" data-tab="rules" type="button">规则红线</button>
    <button class="tab-btn" data-tab="audit" type="button">故障与审计</button>
    <button class="tab-btn" data-tab="retired" type="button">墓碑与退役机</button>
  </div>

  <div id="tab-content"></div>
</div>

<div id="toast" class="toast hidden"></div>

<script nonce="${safeNonce}">
(function() {
  "use strict";
  let state = { data: null, activeTab: "fleet", svcHost: "", svcQuery: "", ruleScope: "", ruleSev: "" };

  function escapeHtml(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(u) {
    const s = String(u || "").trim();
    if (/^https?:\\/\\//i.test(s)) return s;
    return "";
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2200);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      showToast("已复制: " + text);
    } catch {
      showToast("复制失败，请手动复制");
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("vps_ops_theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const theme = saved || (prefersDark ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("vps_ops_theme", next);
  }

  function barClass(pct) {
    if (pct >= 85) return "bar-fill danger";
    if (pct >= 70) return "bar-fill warn";
    return "bar-fill";
  }

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined) return "-";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let val = Number(bytes);
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) { val /= 1024; idx += 1; }
    return val.toFixed(idx === 0 ? 0 : 1) + " " + units[idx];
  }

  function applyBarWidths(root) {
    root.querySelectorAll("[data-width]").forEach((el) => {
      const pct = Number(el.getAttribute("data-width"));
      if (Number.isFinite(pct)) {
        el.style.width = Math.min(100, Math.max(0, pct)) + "%";
      }
    });
  }

  function renderStats(stats) {
    const cert = stats.soonest_cert;
    let certVal = "-";
    let certSub = "无到期记录";
    if (cert) {
      certVal = cert.days_left !== null ? (cert.days_left + " 天") : cert.tls_expiry;
      certSub = cert.domain + " (" + cert.tls_expiry + ")";
    }
    const certClass = cert && cert.days_left !== null && cert.days_left < 30 ? "stat-val text-amber" : "stat-val";
    document.getElementById("stats-bar").innerHTML =
      '<div class="stat-card"><div class="stat-label">活跃主机</div><div class="stat-val">' + escapeHtml(stats.active_hosts) + '</div><div class="stat-sub">退役机 ' + escapeHtml(stats.retired_hosts) + ' 台（已隔离）</div></div>' +
      '<div class="stat-card"><div class="stat-label">活跃服务</div><div class="stat-val">' + escapeHtml(stats.active_services) + '</div><div class="stat-sub">墓碑记录 ' + escapeHtml(stats.tombstones) + ' 条</div></div>' +
      '<div class="stat-card"><div class="stat-label">生效规则</div><div class="stat-val">' + escapeHtml(stats.active_rules) + '</div><div class="stat-sub">全局 / 主机 / 服务红线</div></div>' +
      '<div class="stat-card"><div class="stat-label">最近证书到期</div><div class="' + certClass + '">' + escapeHtml(certVal) + '</div><div class="stat-sub">' + escapeHtml(certSub) + '</div></div>';
  }

  function renderFleet(data) {
    if (!data.active_hosts.length) return '<div class="card">暂无活跃主机。</div>';
    return '<div class="cards-grid">' + data.active_hosts.map((h) => {
      const live = h.last_live || {};
      const cpuPct = live.cpu_pct !== null && live.cpu_pct !== undefined ? Math.min(100, Math.max(0, Number(live.cpu_pct))) : null;
      const ramPct = (live.ram_used_mib != null && live.ram_total_mib) ? Math.min(100, Math.round((live.ram_used_mib / live.ram_total_mib) * 100)) : null;
      const diskPct = (live.disk_used_mib != null && live.disk_total_mib) ? Math.min(100, Math.round((live.disk_used_mib / live.disk_total_mib) * 100)) : null;
      const aliases = (h.aliases || []).join(" / ");
      const sshCmd = "ssh " + (h.ssh_alias || h.canonical_name);
      let metricsHtml = "";
      if (cpuPct !== null || ramPct !== null || diskPct !== null) {
        metricsHtml = '<div class="metrics">' +
          (cpuPct !== null ? '<div class="metric-row"><div class="metric-head"><span>CPU</span><strong>' + escapeHtml(live.cpu_pct) + '%</strong></div><div class="bar"><div class="' + barClass(cpuPct) + '" data-width="' + cpuPct + '"></div></div></div>' : '') +
          (ramPct !== null ? '<div class="metric-row"><div class="metric-head"><span>RAM</span><strong>' + escapeHtml(Math.round(live.ram_used_mib)) + ' / ' + escapeHtml(Math.round(live.ram_total_mib)) + ' MiB (' + ramPct + '%)</strong></div><div class="bar"><div class="' + barClass(ramPct) + '" data-width="' + ramPct + '"></div></div></div>' : '') +
          (diskPct !== null ? '<div class="metric-row"><div class="metric-head"><span>Disk</span><strong>' + escapeHtml(Math.round(live.disk_used_mib)) + ' / ' + escapeHtml(Math.round(live.disk_total_mib)) + ' MiB (' + diskPct + '%)</strong></div><div class="bar"><div class="' + barClass(diskPct) + '" data-width="' + diskPct + '"></div></div></div>' : '') +
          '<div class="card-sub">Load: ' + escapeHtml(live.load_avg || "-") + ' · 月流量 ↓' + escapeHtml(fmtBytes(live.net_rx_monthly)) + ' / ↑' + escapeHtml(fmtBytes(live.net_tx_monthly)) + ' · ' + escapeHtml(live.last_updated || "-") + '</div>' +
        '</div>';
      } else {
        metricsHtml = '<div class="card-sub my-10">暂无实时监控快照，点击右上角刷新。</div>';
      }
      const riskPill = h.risk_level === "high" ? "pill-danger" : (h.risk_level === "medium" ? "pill-warn" : "pill-ok");
      return '<div class="card">' +
        '<div class="card-head">' +
          '<div><h3 class="card-title">' + escapeHtml(h.canonical_name) + (aliases ? ' <span class="card-sub">(' + escapeHtml(aliases) + ')</span>' : '') + '</h3>' +
          '<div class="card-sub">' + escapeHtml(h.region || "-") + ' · ' + escapeHtml(h.provider || "-") + ' · 服务 ' + escapeHtml(h.service_count) + ' 个</div></div>' +
          '<span class="pill ' + riskPill + '">' + escapeHtml((h.risk_level || "medium").toUpperCase()) + '</span>' +
        '</div>' +
        '<div class="pill-row">' +
          '<button class="copy-pill" data-copy="' + escapeHtml(sshCmd) + '" type="button">SSH ' + escapeHtml(sshCmd) + '</button>' +
          '<span class="pill pill-muted">' + escapeHtml(h.ip || "-") + '</span>' +
        '</div>' +
        metricsHtml +
        '<div class="meta-list">' +
          '<div><strong>到期与计费:</strong> ' + escapeHtml(h.expiry_date || "-") + (h.expiry_days_left !== null ? ' (' + escapeHtml(h.expiry_days_left) + '天)' : '') + ' · ' + escapeHtml(h.billing_summary || "-") + '</div>' +
          '<div><strong>规格:</strong> ' + escapeHtml(h.specs_note || "-") + '</div>' +
          '<div><strong>安全基线:</strong> ' + escapeHtml(h.security_summary || "-") + '</div>' +
        '</div>' +
      '</div>';
    }).join("") + '</div>';
  }

  function renderServices(data) {
    const hosts = data.active_hosts.map((h) => h.canonical_name);
    const q = state.svcQuery.trim().toLowerCase();
    const filtered = data.active_services.filter((s) => {
      if (state.svcHost && s.host_name !== state.svcHost) return false;
      if (!q) return true;
      const hay = [s.host_name, s.name, s.kind, s.domain, s.listen_addr, s.deploy_path, s.summary, s.notes, (s.public_urls || []).join(" ")].join(" ").toLowerCase();
      return hay.includes(q);
    });

    const toolbar = '<div class="toolbar">' +
      '<select id="svc-host-filter"><option value="">全部活跃主机 (' + data.active_services.length + ')</option>' +
      hosts.map((h) => '<option value="' + escapeHtml(h) + '"' + (state.svcHost === h ? ' selected' : '') + '>' + escapeHtml(h) + '</option>').join("") +
      '</select>' +
      '<input id="svc-search-input" type="text" placeholder="搜索服务名 / 域名 / 端口 / 描述..." value="' + escapeHtml(state.svcQuery) + '">' +
      '<span class="card-sub">匹配 ' + filtered.length + ' 项</span>' +
    '</div>';

    if (!filtered.length) return toolbar + '<div class="card">没有匹配的活跃服务。</div>';
    const cards = '<div class="cards-grid">' + filtered.map((s) => {
      const urlsHtml = (s.public_urls || []).map((u) => {
        const href = safeUrl(u);
        return href ? '<a href="' + escapeHtml(href) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(u) + '</a>' : escapeHtml(u);
      }).join(" · ");
      const cmdsHtml = (s.runbook_cmds || []).length
        ? '<div class="runbook-list">' + s.runbook_cmds.map((c) => '<div class="cmd-box"><span>' + escapeHtml(c) + '</span><button class="cmd-copy" data-copy="' + escapeHtml(c) + '" type="button">复制</button></div>').join("") + '</div>'
        : "";
      return '<div class="card">' +
        '<div class="card-head">' +
          '<div><h3 class="card-title">' + escapeHtml(s.host_name) + '/' + escapeHtml(s.name) + '</h3>' +
          '<div class="card-sub">' + escapeHtml(s.deploy_path || "-") + ' · ' + escapeHtml(s.compose_or_unit || "-") + '</div></div>' +
          '<span class="pill pill-info">' + escapeHtml(s.kind || "service") + '</span>' +
        '</div>' +
        '<div class="meta-list">' +
          '<div><strong>监听:</strong> <span class="mono">' + escapeHtml(s.listen_addr || "-") + '</span></div>' +
          (urlsHtml ? '<div><strong>入口:</strong> ' + urlsHtml + '</div>' : (s.domain ? '<div><strong>域名:</strong> <span class="mono">' + escapeHtml(s.domain) + '</span></div>' : '')) +
          '<div><strong>摘要:</strong> ' + escapeHtml(s.summary || "-") + '</div>' +
          (s.notes ? '<div><strong>备注:</strong> ' + escapeHtml(s.notes) + '</div>' : '') +
        '</div>' +
        cmdsHtml +
      '</div>';
    }).join("") + '</div>';
    return toolbar + cards;
  }

  function renderCerts(data) {
    if (!data.domains_certs.length) return '<div class="card">暂无域名与证书记录。</div>';
    const rows = data.domains_certs.map((c) => {
      let badge = '<span class="pill pill-muted">未记录</span>';
      if (c.tls_expiry) {
        if (c.days_left !== null && c.days_left < 0) badge = '<span class="pill pill-danger">已过期 (' + escapeHtml(c.days_left) + 'd)</span>';
        else if (c.days_left !== null && c.days_left < 30) badge = '<span class="pill pill-warn">即将到期 (' + escapeHtml(c.days_left) + 'd)</span>';
        else badge = '<span class="pill pill-ok">' + escapeHtml(c.days_left !== null ? c.days_left + " 天" : "正常") + '</span>';
      }
      const urls = (c.public_urls || []).map((u) => {
        const href = safeUrl(u);
        return href ? '<div><a href="' + escapeHtml(href) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(u) + '</a></div>' : '<div>' + escapeHtml(u) + '</div>';
      }).join("");
      return '<tr>' +
        '<td class="mono">' + escapeHtml(c.domain) + '</td>' +
        '<td>' + escapeHtml(c.host_name) + '/' + escapeHtml(c.service_name) + '</td>' +
        '<td class="mono">' + escapeHtml(c.tls_cert_lineage || "-") + '</td>' +
        '<td class="mono">' + escapeHtml(c.tls_expiry || "-") + '</td>' +
        '<td>' + badge + '</td>' +
        '<td>' + (urls || "-") + '</td>' +
      '</tr>';
    }).join("");
    return '<div class="table-wrap"><table><thead><tr><th>域名</th><th>归属服务</th><th>证书 Lineage</th><th>到期日</th><th>状态</th><th>公开入口</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  function renderRules(data) {
    const filtered = data.rules.filter((r) => {
      if (state.ruleScope && r.scope !== state.ruleScope) return false;
      if (state.ruleSev && r.severity !== state.ruleSev) return false;
      return true;
    });
    const toolbar = '<div class="toolbar">' +
      '<select id="rule-scope-filter">' +
        '<option value="">全部作用域</option>' +
        '<option value="global"' + (state.ruleScope === "global" ? " selected" : "") + '>global</option>' +
        '<option value="host"' + (state.ruleScope === "host" ? " selected" : "") + '>host</option>' +
        '<option value="service"' + (state.ruleScope === "service" ? " selected" : "") + '>service</option>' +
      '</select>' +
      '<select id="rule-sev-filter">' +
        '<option value="">全部级别</option>' +
        '<option value="redline"' + (state.ruleSev === "redline" ? " selected" : "") + '>REDLINE</option>' +
        '<option value="gotcha"' + (state.ruleSev === "gotcha" ? " selected" : "") + '>GOTCHA</option>' +
        '<option value="preference"' + (state.ruleSev === "preference" ? " selected" : "") + '>PREFERENCE</option>' +
      '</select>' +
      '<span class="card-sub">共 ' + filtered.length + ' 条生效规则</span>' +
    '</div>';
    if (!filtered.length) return toolbar + '<div class="card">没有匹配的规则。</div>';
    const items = filtered.map((r) => {
      const sevClass = r.severity === "redline" ? "pill-danger" : (r.severity === "gotcha" ? "pill-warn" : "pill-pref");
      const target = r.scope === "global" ? "global" : (r.service_name ? r.host_name + "/" + r.service_name : r.host_name);
      return '<div class="rule-item">' +
        '<div class="rule-head">' +
          '<span class="pill ' + sevClass + '">' + escapeHtml(r.severity.toUpperCase()) + '</span>' +
          '<span class="pill pill-muted">' + escapeHtml(target) + '</span>' +
          '<span class="rule-title">#' + escapeHtml(r.id) + ' ' + escapeHtml(r.title) + '</span>' +
        '</div>' +
        '<div class="rule-body">' + escapeHtml(r.content) + '</div>' +
      '</div>';
    }).join("");
    return toolbar + items;
  }

  function renderAudit(data) {
    const incRows = data.incidents.map((i) =>
      '<tr><td class="mono">' + escapeHtml(i.date) + '</td><td>' + escapeHtml(i.host_name) + (i.service_name ? '/' + escapeHtml(i.service_name) : '') + '</td><td><strong>' + escapeHtml(i.title) + '</strong></td><td>' + escapeHtml(i.root_cause || "-") + '</td><td>' + escapeHtml(i.resolution || "-") + '</td></tr>'
    ).join("");
    const evRows = data.events.map((e) =>
      '<tr><td class="mono">' + escapeHtml(e.ts) + '</td><td>' + escapeHtml(e.host_name || "global") + (e.service_name ? '/' + escapeHtml(e.service_name) : '') + '</td><td><span class="pill pill-info">' + escapeHtml(e.action) + '</span></td><td>' + escapeHtml(e.summary) + '</td><td class="mono">' + escapeHtml(e.actor) + '</td></tr>'
    ).join("");
    return '<h3 class="sec-title">历史故障复盘 (' + data.incidents.length + ')</h3>' +
      '<div class="table-wrap mb-20"><table><thead><tr><th>日期</th><th>目标</th><th>故障</th><th>根因</th><th>处置</th></tr></thead><tbody>' + (incRows || '<tr><td colspan="5">暂无故障记录</td></tr>') + '</tbody></table></div>' +
      '<h3 class="sec-title">近期审计日志 (' + data.events.length + ')</h3>' +
      '<div class="table-wrap"><table><thead><tr><th>时间 (UTC)</th><th>目标</th><th>动作</th><th>摘要</th><th>执行者</th></tr></thead><tbody>' + (evRows || '<tr><td colspan="5">暂无审计事件</td></tr>') + '</tbody></table></div>';
  }

  function renderRetired(data) {
    const tombRows = data.tombstones.map((t) =>
      '<tr><td class="mono">' + escapeHtml(t.host_name) + '/' + escapeHtml(t.name) + '</td><td><span class="pill ' + (t.do_not_restore ? 'pill-danger' : 'pill-warn') + '">' + escapeHtml(t.do_not_restore ? 'DO_NOT_RESTORE' : t.status.toUpperCase()) + '</span></td><td class="mono">' + escapeHtml(t.retired_date || "-") + '</td><td>' + escapeHtml(t.retired_reason || "-") + '</td></tr>'
    ).join("");
    const hostRows = data.retired_hosts.map((h) =>
      '<tr><td class="mono">' + escapeHtml(h.canonical_name) + '</td><td><span class="pill pill-danger">' + escapeHtml(h.status) + '</span></td><td>' + escapeHtml(h.region || "-") + ' / ' + escapeHtml(h.provider || "-") + '</td><td class="mono">' + escapeHtml(h.expiry_date || "-") + '</td><td>' + escapeHtml(h.specs_note || h.billing_summary || "-") + '</td></tr>'
    ).join("");
    return '<details class="ref-box" open><summary>服务墓碑 / 禁止恢复清单 (' + data.tombstones.length + ')</summary><div class="table-wrap mt-12"><table><thead><tr><th>服务</th><th>标记</th><th>下线日期</th><th>原因</th></tr></thead><tbody>' + (tombRows || '<tr><td colspan="4">无记录</td></tr>') + '</tbody></table></div></details>' +
      '<details class="ref-box"><summary>已退役 / 销毁主机清单 (' + data.retired_hosts.length + ')</summary><div class="table-wrap mt-12"><table><thead><tr><th>主机</th><th>状态</th><th>地域/商家</th><th>结束日期</th><th>历史说明</th></tr></thead><tbody>' + (hostRows || '<tr><td colspan="5">无记录</td></tr>') + '</tbody></table></div></details>';
  }

  function renderCurrentTab() {
    if (!state.data) return;
    const container = document.getElementById("tab-content");
    if (state.activeTab === "fleet") container.innerHTML = renderFleet(state.data);
    else if (state.activeTab === "services") container.innerHTML = renderServices(state.data);
    else if (state.activeTab === "certs") container.innerHTML = renderCerts(state.data);
    else if (state.activeTab === "rules") container.innerHTML = renderRules(state.data);
    else if (state.activeTab === "audit") container.innerHTML = renderAudit(state.data);
    else if (state.activeTab === "retired") container.innerHTML = renderRetired(state.data);

    applyBarWidths(container);

    const svcHostEl = document.getElementById("svc-host-filter");
    if (svcHostEl) svcHostEl.onchange = (e) => { state.svcHost = e.target.value; renderCurrentTab(); };
    const svcSearchEl = document.getElementById("svc-search-input");
    if (svcSearchEl) svcSearchEl.oninput = (e) => {
      const pos = e.target.selectionStart;
      state.svcQuery = e.target.value;
      renderCurrentTab();
      const nextEl = document.getElementById("svc-search-input");
      if (nextEl) { nextEl.focus(); nextEl.setSelectionRange(pos, pos); }
    };
    const ruleScopeEl = document.getElementById("rule-scope-filter");
    if (ruleScopeEl) ruleScopeEl.onchange = (e) => { state.ruleScope = e.target.value; renderCurrentTab(); };
    const ruleSevEl = document.getElementById("rule-sev-filter");
    if (ruleSevEl) ruleSevEl.onchange = (e) => { state.ruleSev = e.target.value; renderCurrentTab(); };
  }

  async function loadDashboard() {
    const resp = await fetch("/api/dashboard", { credentials: "same-origin", cache: "no-cache" });
    if (resp.status === 401) {
      document.getElementById("app-view").classList.add("hidden");
      document.getElementById("login-view").classList.remove("hidden");
      return;
    }
    if (!resp.ok) {
      showToast("加载失败: HTTP " + resp.status);
      return;
    }
    state.data = await resp.json();
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    document.getElementById("gen-time").textContent = "更新于 " + state.data.generated_at;
    renderStats(state.data.stats);
    renderCurrentTab();
  }

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-err");
    const btn = document.getElementById("login-btn");
    const token = document.getElementById("token-input").value.trim();
    errEl.textContent = "";
    btn.disabled = true;
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      if (!resp.ok) {
        errEl.textContent = "Token 无效或鉴权失败";
        return;
      }
      document.getElementById("token-input").value = "";
      await loadDashboard();
    } catch {
      errEl.textContent = "网络请求失败";
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("tabs-nav").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-tab]");
    if (!btn) return;
    state.activeTab = btn.getAttribute("data-tab");
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
    renderCurrentTab();
  });

  document.getElementById("tab-content").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    copyText(btn.getAttribute("data-copy"));
  });

  document.getElementById("btn-live").addEventListener("click", async () => {
    const btn = document.getElementById("btn-live");
    btn.disabled = true;
    btn.textContent = "正在拉取 Prism...";
    try {
      const resp = await fetch("/api/live", { method: "POST", credentials: "same-origin" });
      const res = await resp.json();
      if (!resp.ok || !res.ok) {
        showToast("拉取失败: " + (res.error || resp.status));
      } else {
        showToast("已刷新 " + Object.keys(res.hosts || {}).length + " 台主机监控");
        await loadDashboard();
      }
    } catch {
      showToast("刷新 Prism 监控失败");
    } finally {
      btn.disabled = false;
      btn.textContent = "刷新实时监控 (Prism)";
    }
  });

  document.getElementById("btn-export").addEventListener("click", async () => {
    try {
      const resp = await fetch("/api/export", { credentials: "same-origin", cache: "no-cache" });
      if (!resp.ok) { showToast("导出失败: HTTP " + resp.status); return; }
      const text = await resp.text();
      const blob = new Blob([text], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "vps-ops-export.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("已导出 JSON 备份");
    } catch {
      showToast("导出失败");
    }
  });

  document.getElementById("btn-theme").addEventListener("click", toggleTheme);

  document.getElementById("btn-logout").addEventListener("click", async () => {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    state.data = null;
    document.getElementById("app-view").classList.add("hidden");
    document.getElementById("login-view").classList.remove("hidden");
  });

  initTheme();
  loadDashboard();
})();
</script>
</body>
</html>`;
}
