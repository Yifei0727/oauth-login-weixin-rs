pub const ADMIN_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>微信统一登录管理控制台</title>
<style>
  :root {
    --bg: #f4f6f9;
    --surface: #ffffff;
    --surface-subtle: #f8fafc;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #0f172a;
    --text-muted: #475569;
    --accent: #07c160;
    --accent-dark: #059669;
    --accent-soft: #ecfdf3;
    --danger: #dc2626;
    --danger-soft: #fef2f2;
    --warn: #b45309;
    --warn-soft: #fffbeb;
    --info: #1d4ed8;
    --info-soft: #eff6ff;
    --radius: 12px;
    --shadow: 0 6px 24px rgba(15, 23, 42, 0.06);
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    min-height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }
  .inclusively-hidden {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  [hidden] { display: none !important; }
  button, input, textarea, select {
    font: inherit;
    color: inherit;
  }
  button {
    cursor: pointer;
    border-radius: 8px;
    border: 1px solid var(--border-strong);
    background: var(--surface);
    padding: 8px 14px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    transition: background-color 0.15s ease, border-color 0.15s ease, opacity 0.15s ease;
  }
  button:hover:not(:disabled) { background: var(--surface-subtle); }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  button:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible, .table-wrapper:focus-visible {
    outline: 3px solid #0b57d0;
    outline-offset: 2px;
  }
  .btn-primary {
    background: var(--accent);
    border-color: var(--accent);
    color: #fff;
    font-weight: 600;
  }
  .btn-primary:hover:not(:disabled) { background: var(--accent-dark); border-color: var(--accent-dark); }
  .btn-danger {
    background: var(--danger);
    border-color: var(--danger);
    color: #fff;
  }
  .btn-danger:hover:not(:disabled) { background: #b91c1c; }
  .btn-sm { padding: 5px 10px; font-size: 12px; }
  .btn-icon { padding: 6px 8px; border: none; background: transparent; color: var(--text-muted); }
  .btn-icon:hover { background: var(--surface-subtle); color: var(--text); }

  input[type="text"], input[type="password"], input[type="url"], input[type="number"], textarea, select {
    width: 100%;
    padding: 9px 12px;
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    background: var(--surface);
    color: var(--text);
  }
  textarea { resize: vertical; min-height: 74px; }
  label {
    display: block;
    font-size: 13px;
    font-weight: 600;
    color: #334155;
    margin-bottom: 6px;
  }
  .field { margin-bottom: 16px; }
  .field-hint { margin: 4px 0 0; font-size: 12px; color: var(--text-muted); }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 16px; }
  .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; }

  .pw-wrap { position: relative; display: flex; align-items: center; }
  .pw-wrap input { padding-right: 42px; }
  .pw-wrap .pw-toggle { position: absolute; right: 4px; top: 50%; transform: translateY(-50%); }

  /* Login screen */
  .login-shell {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
  }
  .login-card {
    width: 100%;
    max-width: 400px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 32px 28px;
    box-shadow: var(--shadow);
  }
  .brand-emblem {
    width: 52px;
    height: 52px;
    margin: 0 auto 14px;
    border-radius: 14px;
    background: var(--accent-soft);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .login-card h1 {
    margin: 0 0 6px;
    font-size: 20px;
    text-align: center;
  }
  .login-sub {
    margin: 0 0 22px;
    text-align: center;
    font-size: 13px;
    color: var(--text-muted);
  }

  /* App shell */
  .topbar {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 12px 20px;
  }
  .topbar-inner {
    max-width: 1200px;
    margin: 0 auto;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .brand-row {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 16px;
  }
  .brand-badge {
    width: 34px;
    height: 34px;
    border-radius: 9px;
    background: var(--accent-soft);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .user-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid transparent;
  }
  .pill-ok { background: var(--accent-soft); color: var(--accent-dark); border-color: #bbf7d0; }
  .pill-warn { background: var(--warn-soft); color: var(--warn); border-color: #fde68a; }
  .pill-danger { background: var(--danger-soft); color: var(--danger); border-color: #fecaca; }
  .pill-muted { background: #f1f5f9; color: #475569; border-color: #e2e8f0; }
  .pill-info { background: var(--info-soft); color: var(--info); border-color: #bfdbfe; }

  /* Section navigation */
  .nav-bar {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .section-nav {
    max-width: 1200px;
    margin: 0 auto;
    padding: 0 20px;
    display: flex;
    gap: 4px;
    overflow-x: auto;
  }
  .nav-btn {
    position: relative;
    border: none;
    border-radius: 0;
    background: transparent;
    padding: 13px 16px;
    color: var(--text-muted);
    font-weight: 600;
    flex: none;
  }
  .nav-btn:hover { background: var(--surface-subtle); color: var(--text); }
  .nav-btn[aria-current="page"] { color: var(--accent-dark); }
  .nav-btn[aria-current="page"]::after {
    content: "";
    position: absolute;
    inset: auto 0 0;
    border-block-end: 3px solid var(--accent);
  }

  .main-container {
    max-width: 1200px;
    margin: 20px auto 48px;
    padding: 0 20px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px;
    box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03);
    margin-bottom: 20px;
  }
  .card-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 16px;
  }
  .card-title { margin: 0; font-size: 16px; font-weight: 600; display: flex; align-items: center; gap: 8px; }
  .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .checkbox-inline { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-muted); margin: 0; font-weight: 500; cursor: pointer; }
  .checkbox-inline input { width: auto; }

  .alert {
    padding: 10px 14px;
    border-radius: 8px;
    font-size: 13px;
    margin-bottom: 14px;
    border: 1px solid transparent;
    display: flex;
    align-items: flex-start;
    gap: 8px;
  }
  .alert-danger { background: var(--danger-soft); color: var(--danger); border-color: #fecaca; }
  .alert-ok { background: var(--accent-soft); color: var(--accent-dark); border-color: #bbf7d0; }
  .alert-warn { background: var(--warn-soft); color: var(--warn); border-color: #fde68a; }
  .alert-info { background: var(--info-soft); color: var(--info); border-color: #bfdbfe; }

  /* Responsive table */
  .table-wrapper {
    overflow: auto;
    max-inline-size: 100%;
    max-block-size: min(560px, 72vh);
    container-type: inline-size;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--surface);
  }
  table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    text-align: left;
  }
  caption {
    text-align: left;
    padding: 10px 14px;
    font-size: 12px;
    color: var(--text-muted);
    background: var(--surface-subtle);
    border-bottom: 1px solid var(--border);
  }
  thead th {
    position: sticky;
    inset-block-start: 0;
    z-index: 2;
    background: var(--surface-subtle);
    font-size: 12px;
    font-weight: 600;
    color: var(--text-muted);
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  tbody th, tbody td {
    padding: 11px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    font-size: 13px;
  }
  tbody tr:last-child th, tbody tr:last-child td { border-bottom: none; }
  tbody th { font-weight: 600; background: var(--surface); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; word-break: break-all; }
  .row-actions { display: flex; flex-wrap: wrap; gap: 6px; }
  .secret-tag {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 8px;
    border-radius: 6px;
    background: #f8fafc;
    border: 1px solid var(--border);
    margin: 2px 4px 2px 0;
    font-size: 12px;
  }
  .scope-list { display: flex; flex-wrap: wrap; gap: 12px; }
  .scope-item { display: inline-flex; align-items: center; gap: 6px; font-weight: 500; margin: 0; cursor: pointer; }
  .scope-item input { width: auto; }

  @container (width < 680px) {
    .clients-table, .clients-table thead, .clients-table tbody, .clients-table tr, .clients-table th, .clients-table td {
      display: block;
    }
    .clients-table thead { display: none; }
    .clients-table tbody tr {
      margin: 10px;
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
    }
    .clients-table tbody th {
      background: var(--surface-subtle);
      border-bottom: 1px solid var(--border);
    }
    .clients-table td { border-bottom: 1px solid #f1f5f9; }
    .clients-table td::before {
      display: block;
      font-size: 11px;
      font-weight: 600;
      color: var(--text-muted);
      margin-bottom: 2px;
    }
    .clients-table td:nth-child(2)::before { content: "SecretID"; }
    .clients-table td:nth-child(3)::before { content: "状态"; }
    .clients-table td:nth-child(4)::before { content: "接口权限"; }
    .clients-table td:nth-child(5)::before { content: "密钥指纹"; }
    .clients-table td:nth-child(6)::before { content: "操作"; }
  }

  /* Native modal dialog */
  dialog {
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 0;
    width: min(520px, calc(100vw - 24px));
    box-shadow: 0 20px 50px rgba(15, 23, 42, 0.22);
    background: var(--surface);
    color: var(--text);
  }
  dialog[open] {
    display: flex;
    flex-direction: column;
    max-block-size: min(88vh, 720px);
  }
  dialog:modal { overscroll-behavior: contain; }
  dialog::backdrop {
    background: rgba(15, 23, 42, 0.45);
    overflow: hidden;
    overscroll-behavior: contain;
  }
  .dlg-head {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .dlg-head h1 { margin: 0; font-size: 16px; font-weight: 600; }
  .dlg-body { padding: 18px 20px; overflow-y: auto; }
  .dlg-foot {
    padding: 12px 20px;
    border-top: 1px solid var(--border);
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    background: var(--surface-subtle);
  }
  .secret-box {
    background: #0f172a;
    color: #f8fafc;
    border-radius: 10px;
    padding: 14px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 13px;
    word-break: break-all;
    margin-bottom: 12px;
  }
  .diff-pre {
    background: #f8fafc;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12px;
    overflow: auto;
    max-height: 240px;
    white-space: pre-wrap;
    word-break: break-word;
  }

  /* Toast popover */
  #toast-region { position: fixed; bottom: 20px; right: 20px; z-index: 9999; pointer-events: none; }
  .toast-card {
    pointer-events: auto;
    position: fixed;
    inset: auto 20px 20px auto;
    margin: 0;
    border: 1px solid var(--border-strong);
    border-radius: 10px;
    background: var(--surface);
    color: var(--text);
    padding: 12px 14px;
    box-shadow: 0 10px 30px rgba(15, 23, 42, 0.16);
    max-width: min(380px, calc(100vw - 32px));
    display: flex;
    align-items: center;
    gap: 10px;
  }
  [popover]:not(:popover-open):not(.\:popover-open) { display: none; }
  @supports not selector(:popover-open) {
    [popover]:not(.\:popover-open) { display: none; }
  }
  .toast-card[data-kind="ok"] { border-left: 4px solid var(--accent); }
  .toast-card[data-kind="error"] { border-left: 4px solid var(--danger); }
</style>
</head>
<body>

<p class="inclusively-hidden">操作结果播报</p>
<div id="sr-announce" aria-live="polite" class="inclusively-hidden"></div>

<!-- Login Screen -->
<main id="login-view" class="login-shell">
  <section class="login-card" aria-labelledby="login-heading">
    <div class="brand-emblem" aria-hidden="true">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="m9 12 2 2 4-4"></path></svg>
    </div>
    <h1 id="login-heading">微信统一登录管理控制台</h1>
    <p class="login-sub">请使用管理员账号和密码登录</p>

    <div id="login-error" class="alert alert-danger" role="alert" hidden></div>

    <form id="login-form">
      <div class="field">
        <label for="login-username">管理员账号</label>
        <input id="login-username" name="username" type="text" autocomplete="username" spellcheck="false" autocapitalize="none" autocorrect="off" enterkeyhint="next" required>
      </div>
      <div class="field">
        <label for="login-password">密码</label>
        <div class="pw-wrap">
          <input id="login-password" name="password" type="password" autocomplete="current-password" enterkeyhint="done" required>
          <button type="button" id="toggle-login-pw" class="btn-icon pw-toggle" aria-label="显示密码" aria-pressed="false">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path><circle cx="12" cy="12" r="3"></circle></svg>
          </button>
        </div>
      </div>
      <button type="submit" id="login-submit" class="btn-primary" style="width:100%;">登录</button>
    </form>
  </section>
</main>

<!-- Authenticated Console -->
<div id="app-view" hidden>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand-row">
        <span class="brand-badge" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="m9 12 2 2 4-4"></path></svg>
        </span>
        <span>微信统一登录管理控制台</span>
      </div>
      <div class="user-actions">
        <span id="header-version-pill" class="pill pill-info">配置版本 v-</span>
        <span id="header-user-pill" class="pill pill-muted">管理员</span>
        <button type="button" id="logout-btn" class="btn-sm">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path><polyline points="16 17 21 12 16 7"></polyline><line x1="21" y1="12" x2="9" y2="12"></line></svg>
          退出登录
        </button>
      </div>
    </div>
  </header>

  <div class="nav-bar">
    <nav aria-label="管理模块" class="section-nav">
      <button type="button" class="nav-btn" data-section="clients" aria-current="page">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect></svg>
        业务配置（接入管理）
      </button>
      <button type="button" class="nav-btn" data-section="system">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>
        公众号配置（系统配置）
      </button>
      <button type="button" class="nav-btn" data-section="audit">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line></svg>
        审计日志与同步
      </button>
      <button type="button" class="nav-btn" data-section="security">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
        账号安全
      </button>
    </nav>
  </div>

  <main class="main-container">
    <div id="must-change-banner" class="alert alert-warn" role="alert" hidden>
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink:0;margin-top:2px;"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
      <span>当前账号为初始密码状态，建议前往「账号安全」修改密码。</span>
    </div>

    <!-- Section 1: Clients -->
    <section id="sec-clients" class="card">
      <div class="card-header">
        <h2 class="card-title">业务接入方列表</h2>
        <div class="toolbar">
          <label class="checkbox-inline">
            <input type="checkbox" id="toggle-deleted-clients">
            显示已删除
          </label>
          <button type="button" id="refresh-clients-btn" class="btn-sm">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"></polyline><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path></svg>
            刷新
          </button>
          <button type="button" id="open-create-client-btn" class="btn-primary btn-sm">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"></line><line x1="5" y1="12" x2="19" y2="12"></line></svg>
            新增接入方
          </button>
        </div>
      </div>

      <div id="clients-alert" class="alert alert-danger" role="alert" hidden></div>

      <div tabindex="0" role="region" aria-labelledby="clients-caption" class="table-wrapper">
        <table class="clients-table">
          <caption id="clients-caption">已注册接入方及其密钥状态（secretKey 使用 auth 公钥信封加密保存）</caption>
          <thead>
            <tr>
              <th scope="col">应用名称</th>
              <th scope="col">SecretID</th>
              <th scope="col">状态</th>
              <th scope="col">接口权限</th>
              <th scope="col">密钥指纹</th>
              <th scope="col">操作</th>
            </tr>
          </thead>
          <tbody id="clients-tbody"></tbody>
        </table>
      </div>
    </section>

    <!-- Section 2: System / WeChat Official Account Config -->
    <section id="sec-system" class="card" hidden>
      <div class="card-header">
        <h2 class="card-title">公众号配置（系统配置）</h2>
        <span id="sys-status-pill" class="pill pill-muted">未配置</span>
      </div>
      <div id="sys-alert" class="alert" role="alert" hidden></div>
      <form id="system-config-form">
        <input type="hidden" id="sys-row-version">
        <div class="grid-2">
          <div class="field">
            <label for="sys-hostname">认证服务对外域名 (hostname)</label>
            <input id="sys-hostname" name="hostname" type="url" placeholder="https://auth.example.com" required>
            <p class="field-hint">需与微信公众号后台“网页授权域名”保持一致，用于拼接回调和域名白名单校验。</p>
          </div>
          <div class="field">
            <label for="sys-appid">微信公众号 AppID</label>
            <input id="sys-appid" name="weixinAppid" type="text" placeholder="wx0000000000000000" required>
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label for="sys-secret">公众号 AppSecret <span id="sys-secret-badge" class="pill pill-muted" style="margin-left:6px;">未设置</span></label>
            <div class="pw-wrap">
              <input id="sys-secret" name="weixinSecret" type="password" autocomplete="off" placeholder="留空则保留当前加密密钥；输入新值将覆盖">
              <button type="button" class="btn-icon pw-toggle" data-toggle-input="sys-secret" aria-label="显示或隐藏密钥" aria-pressed="false">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
            </div>
            <p class="field-hint">提交后立即用 auth 公钥加密入库，管理端无法反向解密。</p>
          </div>
          <div class="field">
            <label for="sys-token">服务器配置 Token（可选） <span id="sys-token-badge" class="pill pill-muted" style="margin-left:6px;">未设置</span></label>
            <div class="pw-wrap">
              <input id="sys-token" name="weixinToken" type="password" autocomplete="off" placeholder="不使用 /weixin/callback 可留空">
              <button type="button" class="btn-icon pw-toggle" data-toggle-input="sys-token" aria-label="显示或隐藏 Token" aria-pressed="false">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
            </div>
            <label class="checkbox-inline" style="margin-top:6px;">
              <input type="checkbox" id="sys-clear-token">
              保存时清空已配置的回调 Token
            </label>
          </div>
        </div>

        <div class="grid-3">
          <div class="field">
            <label for="sys-qr-expire">二维码有效期（秒）</label>
            <input id="sys-qr-expire" type="number" min="60" max="1800" required>
          </div>
          <div class="field">
            <label for="sys-qr-confirm-min">扫码后最短确认时间（秒）</label>
            <input id="sys-qr-confirm-min" type="number" min="30" max="600" required>
          </div>
          <div class="field">
            <label for="sys-qr-keep">完成后状态保留时间（秒）</label>
            <input id="sys-qr-keep" type="number" min="30" max="1800" required>
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label for="sys-qr-reply">事件推送回复文本</label>
            <input id="sys-qr-reply" type="text" required>
          </div>
          <div class="field">
            <label for="sys-reason">变更原因（审计必填）</label>
            <input id="sys-reason" type="text" placeholder="例如：更新公众号 AppSecret / 切换认证域名" required>
          </div>
        </div>

        <div class="toolbar" style="justify-content:space-between;">
          <label class="checkbox-inline">
            <input type="checkbox" id="sys-wait-sync" checked>
            保存后等待在线认证节点同步确认（waitSync=5s）
          </label>
          <button type="submit" id="sys-save-btn" class="btn-primary">保存公众号配置</button>
        </div>
      </form>
    </section>

    <!-- Section 3: Audit & Sync Status -->
    <section id="sec-audit" hidden>
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">认证节点同步状态</h2>
          <div class="toolbar">
            <span id="sync-overall-pill" class="pill pill-muted">检测中</span>
            <button type="button" id="refresh-sync-btn" class="btn-sm">刷新状态</button>
          </div>
        </div>
        <div tabindex="0" role="region" aria-labelledby="sync-caption" class="table-wrapper">
          <table>
            <caption id="sync-caption">所有已连接数据底座的 weixin-auth 认证实例版本与心跳状态</caption>
            <thead>
              <tr>
                <th scope="col">实例 ID</th>
                <th scope="col">同步状态</th>
                <th scope="col">已加载版本</th>
                <th scope="col">最近同步时间</th>
                <th scope="col">最近心跳</th>
              </tr>
            </thead>
            <tbody id="sync-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h2 class="card-title">操作审计日志（防篡改哈希链）</h2>
          <div class="toolbar">
            <select id="audit-action-filter" aria-label="按操作类型筛选" style="width:auto;">
              <option value="">全部操作类型</option>
              <option value="SYSTEM_CONFIG_UPDATE">SYSTEM_CONFIG_UPDATE</option>
              <option value="CLIENT_CREATE">CLIENT_CREATE</option>
              <option value="CLIENT_UPDATE">CLIENT_UPDATE</option>
              <option value="CLIENT_DISABLE">CLIENT_DISABLE</option>
              <option value="CLIENT_ENABLE">CLIENT_ENABLE</option>
              <option value="CLIENT_DELETE">CLIENT_DELETE</option>
              <option value="SECRET_ROTATE">SECRET_ROTATE</option>
              <option value="SECRET_REVOKE">SECRET_REVOKE</option>
              <option value="ADMIN_LOGIN">ADMIN_LOGIN</option>
              <option value="ADMIN_AUTH_FAILED">ADMIN_AUTH_FAILED</option>
              <option value="ADMIN_PASSWORD_CHANGE">ADMIN_PASSWORD_CHANGE</option>
              <option value="BOOTSTRAP_IMPORT">BOOTSTRAP_IMPORT</option>
            </select>
            <input id="audit-target-filter" type="text" placeholder="按 targetSecretId 筛选" aria-label="按目标筛选" style="width:180px;">
            <button type="button" id="audit-filter-btn" class="btn-sm">查询</button>
            <button type="button" id="verify-audit-btn" class="btn-primary btn-sm">校验哈希链</button>
          </div>
        </div>
        <div id="audit-verify-alert" class="alert" role="status" hidden></div>
        <div tabindex="0" role="region" aria-labelledby="audit-caption" class="table-wrapper">
          <table>
            <caption id="audit-caption">只追加写审计流水：每条记录包含前序哈希和配置版本号</caption>
            <thead>
              <tr>
                <th scope="col">序号</th>
                <th scope="col">时间</th>
                <th scope="col">操作人 / IP</th>
                <th scope="col">动作</th>
                <th scope="col">目标</th>
                <th scope="col">原因</th>
                <th scope="col">版本</th>
                <th scope="col">详情</th>
              </tr>
            </thead>
            <tbody id="audit-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- Section 4: Account Security -->
    <section id="sec-security" class="card" hidden>
      <div class="card-header">
        <h2 class="card-title">管理员账号安全</h2>
      </div>
      <div id="pw-alert" class="alert" role="alert" hidden></div>
      <form id="password-form" style="max-width:440px;">
        <div class="field">
          <label for="pw-current">当前密码</label>
          <input id="pw-current" name="currentPassword" type="password" autocomplete="current-password" required>
        </div>
        <div class="field">
          <label for="pw-new">新密码（至少 12 个字符）</label>
          <input id="pw-new" name="newPassword" type="password" autocomplete="new-password" minlength="12" required>
          <p class="field-hint">修改密码后将自动注销其他设备的登录会话。</p>
        </div>
        <button type="submit" id="pw-save-btn" class="btn-primary">更新密码</button>
      </form>
    </section>
  </main>
</div>

<!-- Dialogs -->
<dialog id="dlg-create-client" aria-labelledby="dlg-create-title" closedby="closerequest">
  <div class="dlg-head">
    <h1 id="dlg-create-title">新增接入方</h1>
    <button type="button" class="btn-icon" data-close-dialog="dlg-create-client" aria-label="关闭弹窗">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
    </button>
  </div>
  <form id="create-client-form" class="dlg-body">
    <div id="create-client-error" class="alert alert-danger" role="alert" hidden></div>
    <div class="field">
      <label for="create-name">应用名称</label>
      <input id="create-name" type="text" placeholder="例如：企业内部门户" autofocus required>
      <p class="field-hint">将在微信扫码确认页面直接展示给终端用户。</p>
    </div>
    <div class="field">
      <label for="create-desc">应用说明</label>
      <textarea id="create-desc" placeholder="例如：用于统一身份认证与账号绑定"></textarea>
    </div>
    <div class="field">
      <label for="create-secret-id">自定义 SecretID（可选）</label>
      <input id="create-secret-id" type="text" placeholder="留空则自动生成 ak_ 开头的随机标识">
    </div>
    <div class="field">
      <label>接口权限范围</label>
      <div class="scope-list">
        <label class="scope-item"><input type="checkbox" name="create-scope" value="qrcode" checked> qrcode（扫码登录）</label>
        <label class="scope-item"><input type="checkbox" name="create-scope" value="redirection" checked> redirection（静默跳转）</label>
        <label class="scope-item"><input type="checkbox" name="create-scope" value="jsconfig" checked> jsconfig（JS-SDK 签名）</label>
      </div>
    </div>
    <div class="field" style="margin-bottom:0;">
      <label for="create-reason">申请 / 创建原因</label>
      <input id="create-reason" type="text" value="新增业务系统接入" required>
    </div>
  </form>
  <div class="dlg-foot">
    <button type="button" data-close-dialog="dlg-create-client">取消</button>
    <button type="submit" form="create-client-form" class="btn-primary">创建并生成密钥</button>
  </div>
</dialog>

<dialog id="dlg-secret-once" aria-labelledby="dlg-secret-title" closedby="none">
  <div class="dlg-head">
    <h1 id="dlg-secret-title">一次性密钥凭证</h1>
  </div>
  <div class="dlg-body">
    <div class="alert alert-warn">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink:0;margin-top:2px;"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
      <span>请立即复制并妥善保存 `secretKey`。服务端仅存储密文且管理端无解密私钥，关闭本窗口后将无法再次查看明文。</span>
    </div>
    <div class="field">
      <label>SecretID</label>
      <div id="once-secret-id" class="secret-box"></div>
    </div>
    <div class="field" style="margin-bottom:0;">
      <label>SecretKey（仅展示一次）</label>
      <div id="once-secret-key" class="secret-box"></div>
    </div>
  </div>
  <div class="dlg-foot">
    <button type="button" id="copy-secret-once-btn">复制 SecretID 和 SecretKey</button>
    <button type="button" class="btn-primary" data-close-dialog="dlg-secret-once">我已妥善保存，关闭</button>
  </div>
</dialog>

<dialog id="dlg-edit-client" aria-labelledby="dlg-edit-title" closedby="closerequest">
  <div class="dlg-head">
    <h1 id="dlg-edit-title">编辑接入方信息</h1>
    <button type="button" class="btn-icon" data-close-dialog="dlg-edit-client" aria-label="关闭弹窗">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
    </button>
  </div>
  <form id="edit-client-form" class="dlg-body">
    <div id="edit-client-error" class="alert alert-danger" role="alert" hidden></div>
    <input type="hidden" id="edit-secret-id">
    <input type="hidden" id="edit-row-version">
    <div class="field">
      <label for="edit-name">应用名称</label>
      <input id="edit-name" type="text" autofocus required>
    </div>
    <div class="field">
      <label for="edit-desc">应用说明</label>
      <textarea id="edit-desc"></textarea>
    </div>
    <div class="field">
      <label>接口权限范围</label>
      <div class="scope-list">
        <label class="scope-item"><input type="checkbox" name="edit-scope" value="qrcode"> qrcode</label>
        <label class="scope-item"><input type="checkbox" name="edit-scope" value="redirection"> redirection</label>
        <label class="scope-item"><input type="checkbox" name="edit-scope" value="jsconfig"> jsconfig</label>
      </div>
    </div>
    <div class="field" style="margin-bottom:0;">
      <label for="edit-reason">变更原因</label>
      <input id="edit-reason" type="text" placeholder="例如：调整展示名称或接口授权范围" required>
    </div>
  </form>
  <div class="dlg-foot">
    <button type="button" data-close-dialog="dlg-edit-client">取消</button>
    <button type="submit" form="edit-client-form" class="btn-primary">保存修改</button>
  </div>
</dialog>

<dialog id="dlg-rotate-client" aria-labelledby="dlg-rotate-title" closedby="closerequest">
  <div class="dlg-head">
    <h1 id="dlg-rotate-title">轮换接入方密钥</h1>
    <button type="button" class="btn-icon" data-close-dialog="dlg-rotate-client" aria-label="关闭弹窗">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
    </button>
  </div>
  <form id="rotate-client-form" class="dlg-body">
    <div id="rotate-client-error" class="alert alert-danger" role="alert" hidden></div>
    <input type="hidden" id="rotate-secret-id">
    <div class="field">
      <label for="rotate-grace">旧密钥宽限期</label>
      <select id="rotate-grace" autofocus>
        <option value="86400">24 小时（推荐：平滑切换）</option>
        <option value="3600">1 小时</option>
        <option value="300">5 分钟</option>
        <option value="0">0 秒（立即吊销旧密钥）</option>
      </select>
    </div>
    <div class="field" style="margin-bottom:0;">
      <label for="rotate-reason">轮换原因</label>
      <input id="rotate-reason" type="text" value="定期安全轮换" required>
    </div>
  </form>
  <div class="dlg-foot">
    <button type="button" data-close-dialog="dlg-rotate-client">取消</button>
    <button type="submit" form="rotate-client-form" class="btn-primary">生成新密钥</button>
  </div>
</dialog>

<dialog id="dlg-status-client" aria-labelledby="dlg-status-title" closedby="closerequest">
  <div class="dlg-head">
    <h1 id="dlg-status-title">确认变更接入方状态</h1>
    <button type="button" class="btn-icon" data-close-dialog="dlg-status-client" aria-label="关闭弹窗">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
    </button>
  </div>
  <form id="status-client-form" class="dlg-body">
    <div id="status-client-error" class="alert alert-danger" role="alert" hidden></div>
    <p id="status-client-prompt" style="margin:0 0 14px;"></p>
    <input type="hidden" id="status-secret-id">
    <input type="hidden" id="status-row-version">
    <input type="hidden" id="status-action">
    <div class="field" style="margin-bottom:0;">
      <label for="status-reason">操作原因（写入审计日志）</label>
      <input id="status-reason" type="text" required>
    </div>
  </form>
  <div class="dlg-foot">
    <button type="button" autofocus data-close-dialog="dlg-status-client">取消</button>
    <button type="submit" form="status-client-form" id="status-confirm-btn" class="btn-danger">确认执行</button>
  </div>
</dialog>

<dialog id="dlg-revoke-secret" aria-labelledby="dlg-revoke-title" closedby="closerequest">
  <div class="dlg-head">
    <h1 id="dlg-revoke-title">立即吊销密钥</h1>
    <button type="button" class="btn-icon" data-close-dialog="dlg-revoke-secret" aria-label="关闭弹窗">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
    </button>
  </div>
  <form id="revoke-secret-form" class="dlg-body">
    <div id="revoke-secret-error" class="alert alert-danger" role="alert" hidden></div>
    <p id="revoke-secret-prompt" style="margin:0 0 14px;"></p>
    <input type="hidden" id="revoke-secret-id">
    <input type="hidden" id="revoke-fingerprint">
    <div class="field" style="margin-bottom:0;">
      <label for="revoke-reason">吊销原因</label>
      <input id="revoke-reason" type="text" value="紧急吊销疑似泄露密钥" required>
    </div>
  </form>
  <div class="dlg-foot">
    <button type="button" autofocus data-close-dialog="dlg-revoke-secret">取消</button>
    <button type="submit" form="revoke-secret-form" class="btn-danger">确认立即吊销</button>
  </div>
</dialog>

<dialog id="dlg-audit-detail" aria-labelledby="dlg-audit-title" closedby="any">
  <div class="dlg-head">
    <h1 id="dlg-audit-title">审计变更详情</h1>
    <button type="button" class="btn-icon" data-close-dialog="dlg-audit-detail" aria-label="关闭弹窗">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
    </button>
  </div>
  <div class="dlg-body">
    <div class="field">
      <label>Hash 摘要</label>
      <div id="audit-detail-hash" class="mono" style="background:#f8fafc;padding:8px;border-radius:8px;border:1px solid var(--border);"></div>
    </div>
    <div class="field">
      <label>变更前 (beforeJson)</label>
      <pre id="audit-detail-before" class="diff-pre"></pre>
    </div>
    <div class="field" style="margin-bottom:0;">
      <label>变更后 (afterJson)</label>
      <pre id="audit-detail-after" class="diff-pre"></pre>
    </div>
  </div>
  <div class="dlg-foot">
    <button type="button" class="btn-primary" data-close-dialog="dlg-audit-detail">关闭</button>
  </div>
</dialog>

<!-- Toast Notification Region -->
<div id="toast-region" role="region" aria-label="操作通知">
  <div id="toast-popover" popover="manual" class="toast-card" data-kind="ok">
    <span id="toast-message"></span>
    <button type="button" id="toast-close" class="btn-sm" aria-label="关闭通知">关闭</button>
  </div>
</div>

<script>
(function() {
  "use strict";

  const state = {
    user: null,
    csrfToken: "",
    clients: [],
    auditLogs: [],
    toastTimer: null,
    prevFocusBeforeToast: null
  };

  function el(id) { return document.getElementById(id); }

  function showAlert(id, msg, kind) {
    const node = el(id);
    if (!node) return;
    if (!msg) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.className = "alert alert-" + (kind || "danger");
    node.textContent = msg;
    node.hidden = false;
  }

  function announce(text) {
    if (typeof document.ariaNotify === "function") {
      try { document.ariaNotify(text); } catch (_) {}
    }
    const sr = el("sr-announce");
    if (sr) sr.textContent = text;
  }

  function showToast(msg, kind) {
    if (document.querySelector("dialog[open]")) return;
    const pop = el("toast-popover");
    const msgNode = el("toast-message");
    if (!pop || !msgNode) return;
    msgNode.textContent = msg;
    pop.setAttribute("data-kind", kind || "ok");
    if (state.toastTimer) clearTimeout(state.toastTimer);
    try {
      if (typeof pop.showPopover === "function") pop.showPopover();
      else pop.classList.add(":popover-open");
    } catch (_) {
      pop.classList.add(":popover-open");
    }
    announce(msg);
    state.toastTimer = setTimeout(hideToast, 4500);
  }

  function hideToast() {
    const pop = el("toast-popover");
    if (!pop) return;
    if (state.toastTimer) { clearTimeout(state.toastTimer); state.toastTimer = null; }
    try {
      if (typeof pop.hidePopover === "function") pop.hidePopover();
      else pop.classList.remove(":popover-open");
    } catch (_) {
      pop.classList.remove(":popover-open");
    }
  }

  el("toast-close").addEventListener("click", hideToast);

  // Polyfill dialog[closedby] outside click for browsers without HTMLDialogElement.prototype.closedBy
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = function(e, dialog) {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    document.querySelectorAll('dialog[closedby="any"]').forEach(function(dialog) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", function(e) { pressedOutside = outside(e, dialog); });
      dialog.addEventListener("pointerup", function(e) { if (pressedOutside && outside(e, dialog)) dialog.close(); });
    });
  }

  document.querySelectorAll("dialog").forEach(function(dlg) {
    dlg.addEventListener("close", function() { dlg.returnValue = ""; });
  });
  document.querySelectorAll("[data-close-dialog]").forEach(function(btn) {
    btn.addEventListener("click", function() {
      const d = el(btn.getAttribute("data-close-dialog"));
      if (d && d.open) d.close();
    });
  });

  // Password visibility toggles
  document.querySelectorAll(".pw-toggle").forEach(function(btn) {
    btn.addEventListener("click", function() {
      const targetId = btn.getAttribute("data-toggle-input") || "login-password";
      const input = el(targetId);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", show ? "true" : "false");
    });
  });

  async function api(url, opts) {
    const headers = Object.assign({}, (opts && opts.headers) || {});
    if (opts && opts.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (state.csrfToken && opts && opts.method && opts.method !== "GET") {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    const resp = await fetch(url, Object.assign({ credentials: "same-origin" }, opts, { headers: headers }));
    const data = await resp.json().catch(function() { return { errno: -resp.status, message: "响应解析失败" }; });
    if (resp.status === 401 && url !== "/admin/api/login") {
      enterLoggedOut();
      throw new Error(data.message || "会话已失效，请重新登录");
    }
    if (!resp.ok || data.errno !== 0) {
      throw new Error(data.message || ("请求失败 (" + resp.status + ")"));
    }
    return data.data;
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    try { return new Date(iso).toLocaleString("zh-CN", { hour12: false }); }
    catch (_) { return iso; }
  }

  function enterLoggedOut() {
    state.user = null;
    state.csrfToken = "";
    el("app-view").hidden = true;
    el("login-view").hidden = false;
    el("login-password").value = "";
  }

  async function enterAuthenticated(meData) {
    state.user = meData.user;
    state.csrfToken = meData.csrfToken;
    el("header-user-pill").textContent = (meData.user.displayName || meData.user.username) + " (" + meData.user.username + ")";
    el("must-change-banner").hidden = !meData.user.mustChangePassword;
    el("login-view").hidden = true;
    el("app-view").hidden = false;
    await Promise.all([loadClients(), loadSystemConfig(), loadSyncStatus()]);
  }

  // Navigation switching
  const sections = ["clients", "system", "audit", "security"];
  document.querySelectorAll(".nav-btn").forEach(function(btn) {
    btn.addEventListener("click", function() {
      const target = btn.getAttribute("data-section");
      document.querySelectorAll(".nav-btn").forEach(function(b) {
        if (b === btn) b.setAttribute("aria-current", "page");
        else b.removeAttribute("aria-current");
      });
      sections.forEach(function(s) { el("sec-" + s).hidden = (s !== target); });
      if (target === "clients") loadClients();
      if (target === "system") loadSystemConfig();
      if (target === "audit") { loadSyncStatus(); loadAuditLogs(); }
    });
  });

  // Login & Logout
  el("login-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("login-error", "");
    const btn = el("login-submit");
    btn.disabled = true;
    try {
      const data = await api("/admin/api/login", {
        method: "POST",
        body: JSON.stringify({
          username: el("login-username").value.trim(),
          password: el("login-password").value
        })
      });
      await enterAuthenticated(data);
    } catch (err) {
      showAlert("login-error", err.message, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  el("logout-btn").addEventListener("click", async function() {
    try { await api("/admin/api/logout", { method: "POST" }); } catch (_) {}
    enterLoggedOut();
  });

  // Clients Management
  async function loadClients() {
    showAlert("clients-alert", "");
    const includeDeleted = el("toggle-deleted-clients").checked;
    try {
      const data = await api("/admin/api/clients?includeDeleted=" + (includeDeleted ? "true" : "false"), { method: "GET" });
      state.clients = data.clients || [];
      el("header-version-pill").textContent = "配置版本 v" + (data.configVersion || "-");
      renderClients();
    } catch (err) {
      showAlert("clients-alert", err.message, "danger");
    }
  }

  function statusPill(status) {
    const span = document.createElement("span");
    span.textContent = status;
    if (status === "ACTIVE") span.className = "pill pill-ok";
    else if (status === "DISABLED" || status === "RETIRING") span.className = "pill pill-warn";
    else span.className = "pill pill-danger";
    return span;
  }

  function renderClients() {
    const tbody = el("clients-tbody");
    tbody.innerHTML = "";
    if (!state.clients.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.textContent = "暂无接入方，请点击右上角「新增接入方」创建。";
      td.style.textAlign = "center";
      td.style.color = "var(--text-muted)";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    state.clients.forEach(function(c) {
      const tr = document.createElement("tr");

      // Row header: app name + description
      const th = document.createElement("th");
      th.scope = "row";
      const nameDiv = document.createElement("div");
      nameDiv.textContent = c.name;
      const descDiv = document.createElement("div");
      descDiv.textContent = c.description || "";
      descDiv.style.fontSize = "12px";
      descDiv.style.fontWeight = "400";
      descDiv.style.color = "var(--text-muted)";
      th.appendChild(nameDiv);
      th.appendChild(descDiv);
      tr.appendChild(th);

      // SecretID
      const tdId = document.createElement("td");
      tdId.className = "mono";
      tdId.textContent = c.secretId;
      tr.appendChild(tdId);

      // Status
      const tdStatus = document.createElement("td");
      tdStatus.appendChild(statusPill(c.status));
      tr.appendChild(tdStatus);

      // Scopes
      const tdScopes = document.createElement("td");
      tdScopes.textContent = c.scopes;
      tr.appendChild(tdScopes);

      // Secrets
      const tdSecs = document.createElement("td");
      (c.secrets || []).forEach(function(s) {
        const tag = document.createElement("span");
        tag.className = "secret-tag";
        const fp = document.createElement("span");
        fp.className = "mono";
        fp.textContent = s.fingerprint + " (" + s.status + ")";
        tag.appendChild(fp);
        if (s.status !== "REVOKED" && c.status !== "DELETED") {
          const revBtn = document.createElement("button");
          revBtn.type = "button";
          revBtn.className = "btn-sm btn-danger";
          revBtn.style.padding = "1px 6px";
          revBtn.textContent = "吊销";
          revBtn.addEventListener("click", function() { openRevokeModal(c.secretId, s.fingerprint); });
          tag.appendChild(revBtn);
        }
        tdSecs.appendChild(tag);
      });
      tr.appendChild(tdSecs);

      // Actions
      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";
      if (c.status !== "DELETED") {
        const editBtn = document.createElement("button");
        editBtn.type = "button";
        editBtn.className = "btn-sm";
        editBtn.textContent = "编辑";
        editBtn.addEventListener("click", function() { openEditModal(c); });
        wrap.appendChild(editBtn);

        const rotBtn = document.createElement("button");
        rotBtn.type = "button";
        rotBtn.className = "btn-sm";
        rotBtn.textContent = "轮换密钥";
        rotBtn.addEventListener("click", function() { openRotateModal(c.secretId); });
        wrap.appendChild(rotBtn);

        if (c.status === "ACTIVE") {
          const disBtn = document.createElement("button");
          disBtn.type = "button";
          disBtn.className = "btn-sm";
          disBtn.textContent = "停用";
          disBtn.addEventListener("click", function() { openStatusModal(c, "disable"); });
          wrap.appendChild(disBtn);
        } else if (c.status === "DISABLED") {
          const enBtn = document.createElement("button");
          enBtn.type = "button";
          enBtn.className = "btn-sm btn-primary";
          enBtn.textContent = "启用";
          enBtn.addEventListener("click", function() { openStatusModal(c, "enable"); });
          wrap.appendChild(enBtn);
        }

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn-sm btn-danger";
        delBtn.textContent = "删除";
        delBtn.addEventListener("click", function() { openStatusModal(c, "delete"); });
        wrap.appendChild(delBtn);
      }
      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  el("refresh-clients-btn").addEventListener("click", loadClients);
  el("toggle-deleted-clients").addEventListener("change", loadClients);

  // Create Client
  el("open-create-client-btn").addEventListener("click", function() {
    showAlert("create-client-error", "");
    el("create-client-form").reset();
    el("create-reason").value = "新增业务系统接入";
    el("dlg-create-client").showModal();
  });

  el("create-client-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("create-client-error", "");
    const scopes = Array.from(document.querySelectorAll('input[name="create-scope"]:checked')).map(function(n) { return n.value; });
    try {
      const data = await api("/admin/api/clients?waitSync=5s", {
        method: "POST",
        body: JSON.stringify({
          name: el("create-name").value.trim(),
          description: el("create-desc").value.trim(),
          secretId: el("create-secret-id").value.trim() || null,
          scopes: scopes.join(","),
          reason: el("create-reason").value.trim()
        })
      });
      el("dlg-create-client").close();
      el("once-secret-id").textContent = data.client.secretId;
      el("once-secret-key").textContent = data.secretKey;
      el("dlg-secret-once").showModal();
      await loadClients();
    } catch (err) {
      showAlert("create-client-error", err.message, "danger");
    }
  });

  el("copy-secret-once-btn").addEventListener("click", async function() {
    const sid = el("once-secret-id").textContent;
    const skey = el("once-secret-key").textContent;
    try {
      await navigator.clipboard.writeText("secretId: " + sid + "\nsecretKey: " + skey);
      el("copy-secret-once-btn").textContent = "已复制到剪贴板";
      setTimeout(function() { el("copy-secret-once-btn").textContent = "复制 SecretID 和 SecretKey"; }, 2000);
    } catch (_) {}
  });

  // Edit Client
  function openEditModal(c) {
    showAlert("edit-client-error", "");
    el("edit-secret-id").value = c.secretId;
    el("edit-row-version").value = c.rowVersion;
    el("edit-name").value = c.name;
    el("edit-desc").value = c.description || "";
    el("edit-reason").value = "";
    const active = (c.scopes || "").split(",").map(function(s) { return s.trim(); });
    document.querySelectorAll('input[name="edit-scope"]').forEach(function(cb) {
      cb.checked = active.includes(cb.value);
    });
    el("dlg-edit-client").showModal();
  }

  el("edit-client-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("edit-client-error", "");
    const sid = el("edit-secret-id").value;
    const scopes = Array.from(document.querySelectorAll('input[name="edit-scope"]:checked')).map(function(n) { return n.value; });
    try {
      await api("/admin/api/clients/" + encodeURIComponent(sid) + "?waitSync=5s", {
        method: "PATCH",
        body: JSON.stringify({
          name: el("edit-name").value.trim(),
          description: el("edit-desc").value.trim(),
          scopes: scopes.join(","),
          rowVersion: Number(el("edit-row-version").value),
          reason: el("edit-reason").value.trim()
        })
      });
      el("dlg-edit-client").close();
      showToast("已更新接入方 " + sid, "ok");
      await loadClients();
    } catch (err) {
      showAlert("edit-client-error", err.message, "danger");
    }
  });

  // Rotate Secret
  function openRotateModal(secretId) {
    showAlert("rotate-client-error", "");
    el("rotate-secret-id").value = secretId;
    el("rotate-reason").value = "定期安全轮换";
    el("dlg-rotate-client").showModal();
  }

  el("rotate-client-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("rotate-client-error", "");
    const sid = el("rotate-secret-id").value;
    try {
      const data = await api("/admin/api/clients/" + encodeURIComponent(sid) + "/rotate-secret?waitSync=5s", {
        method: "POST",
        body: JSON.stringify({
          graceSeconds: Number(el("rotate-grace").value),
          reason: el("rotate-reason").value.trim()
        })
      });
      el("dlg-rotate-client").close();
      el("once-secret-id").textContent = data.client.secretId;
      el("once-secret-key").textContent = data.secretKey;
      el("dlg-secret-once").showModal();
      await loadClients();
    } catch (err) {
      showAlert("rotate-client-error", err.message, "danger");
    }
  });

  // Enable / Disable / Delete
  function openStatusModal(c, action) {
    showAlert("status-client-error", "");
    el("status-secret-id").value = c.secretId;
    el("status-row-version").value = c.rowVersion;
    el("status-action").value = action;
    el("status-reason").value = action === "enable" ? "恢复接入方访问" : "";
    const btn = el("status-confirm-btn");
    if (action === "disable") {
      el("status-client-prompt").textContent = "确定停用接入方「" + c.name + " (" + c.secretId + ")」？停用后该应用的所有接口调用将立即被拒绝。";
      btn.className = "btn-danger";
      btn.textContent = "确认停用";
    } else if (action === "enable") {
      el("status-client-prompt").textContent = "确定重新启用接入方「" + c.name + " (" + c.secretId + ")」？";
      btn.className = "btn-primary";
      btn.textContent = "确认启用";
    } else {
      el("status-client-prompt").textContent = "确定逻辑删除接入方「" + c.name + " (" + c.secretId + ")」？所有现存密钥将被立即吊销且不可恢复。";
      btn.className = "btn-danger";
      btn.textContent = "确认删除";
    }
    el("dlg-status-client").showModal();
  }

  el("status-client-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("status-client-error", "");
    const sid = el("status-secret-id").value;
    const action = el("status-action").value;
    const rowVersion = Number(el("status-row-version").value);
    const reason = el("status-reason").value.trim();
    try {
      if (action === "delete") {
        await api("/admin/api/clients/" + encodeURIComponent(sid) + "?waitSync=5s", {
          method: "DELETE",
          body: JSON.stringify({ rowVersion: rowVersion, reason: reason })
        });
      } else {
        await api("/admin/api/clients/" + encodeURIComponent(sid) + "/" + action + "?waitSync=5s", {
          method: "POST",
          body: JSON.stringify({ rowVersion: rowVersion, reason: reason })
        });
      }
      el("dlg-status-client").close();
      showToast("接入方状态已更新 (" + sid + ")", "ok");
      await loadClients();
    } catch (err) {
      showAlert("status-client-error", err.message, "danger");
    }
  });

  // Revoke Secret
  function openRevokeModal(secretId, fingerprint) {
    showAlert("revoke-secret-error", "");
    el("revoke-secret-id").value = secretId;
    el("revoke-fingerprint").value = fingerprint;
    el("revoke-secret-prompt").textContent = "确定立即吊销接入方 " + secretId + " 指纹为 " + fingerprint + " 的密钥？使用该密钥的签名将立即失效。";
    el("dlg-revoke-secret").showModal();
  }

  el("revoke-secret-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("revoke-secret-error", "");
    const sid = el("revoke-secret-id").value;
    const fp = el("revoke-fingerprint").value;
    try {
      await api("/admin/api/clients/" + encodeURIComponent(sid) + "/secrets/" + encodeURIComponent(fp) + "/revoke?waitSync=5s", {
        method: "POST",
        body: JSON.stringify({ reason: el("revoke-reason").value.trim() })
      });
      el("dlg-revoke-secret").close();
      showToast("已吊销密钥 " + fp, "ok");
      await loadClients();
    } catch (err) {
      showAlert("revoke-secret-error", err.message, "danger");
    }
  });

  // System / Official Account Config
  async function loadSystemConfig() {
    showAlert("sys-alert", "");
    try {
      const data = await api("/admin/api/system-config", { method: "GET" });
      const s = data.systemConfig;
      el("header-version-pill").textContent = "配置版本 v" + data.configVersion;
      el("sys-row-version").value = s.rowVersion;
      el("sys-hostname").value = s.hostname || "";
      el("sys-appid").value = s.weixinAppid || "";
      el("sys-secret").value = "";
      el("sys-token").value = "";
      el("sys-clear-token").checked = false;
      el("sys-qr-expire").value = s.qrExpireSeconds;
      el("sys-qr-confirm-min").value = s.qrConfirmMinSeconds;
      el("sys-qr-keep").value = s.qrCompletedKeepSeconds;
      el("sys-qr-reply").value = s.qrLoginReply || "";

      const configured = Boolean(s.hostname && s.weixinAppid && s.weixinSecretConfigured);
      const pill = el("sys-status-pill");
      pill.textContent = configured ? "已生效配置 (row v" + s.rowVersion + ")" : "尚不完整，请完善保存";
      pill.className = configured ? "pill pill-ok" : "pill pill-warn";

      const secBadge = el("sys-secret-badge");
      secBadge.textContent = s.weixinSecretConfigured ? ("已加密 指纹:" + s.weixinSecretFingerprint) : "未设置";
      secBadge.className = s.weixinSecretConfigured ? "pill pill-ok" : "pill pill-warn";

      const tokBadge = el("sys-token-badge");
      tokBadge.textContent = s.weixinTokenConfigured ? ("已加密 指纹:" + s.weixinTokenFingerprint) : "未设置";
      tokBadge.className = s.weixinTokenConfigured ? "pill pill-info" : "pill pill-muted";
    } catch (err) {
      showAlert("sys-alert", err.message, "danger");
    }
  }

  el("system-config-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("sys-alert", "");
    const btn = el("sys-save-btn");
    btn.disabled = true;
    const wait = el("sys-wait-sync").checked ? "?waitSync=5s" : "";
    try {
      const data = await api("/admin/api/system-config" + wait, {
        method: "PUT",
        body: JSON.stringify({
          hostname: el("sys-hostname").value.trim(),
          weixinAppid: el("sys-appid").value.trim(),
          weixinSecret: el("sys-secret").value.trim() || null,
          weixinToken: el("sys-token").value.trim() || null,
          clearWeixinToken: el("sys-clear-token").checked,
          qrExpireSeconds: Number(el("sys-qr-expire").value),
          qrConfirmMinSeconds: Number(el("sys-qr-confirm-min").value),
          qrCompletedKeepSeconds: Number(el("sys-qr-keep").value),
          qrLoginReply: el("sys-qr-reply").value.trim(),
          rowVersion: Number(el("sys-row-version").value),
          reason: el("sys-reason").value.trim()
        })
      });
      el("sys-reason").value = "";
      await loadSystemConfig();
      const syncMsg = data.syncStatus && data.syncStatus.allOnlineSynced ? "全部在线节点已同步" : "变更已提交";
      showAlert("sys-alert", "公众号配置已保存（配置版本 v" + data.configVersion + "，" + syncMsg + "）。", "ok");
      showToast("公众号配置已更新至 v" + data.configVersion, "ok");
    } catch (err) {
      showAlert("sys-alert", err.message, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  // Sync Status & Audit
  async function loadSyncStatus() {
    try {
      const data = await api("/admin/api/sync-status", { method: "GET" });
      el("header-version-pill").textContent = "配置版本 v" + data.configVersion;
      const overall = el("sync-overall-pill");
      if (!data.instances.length) {
        overall.textContent = "暂无在线 auth 实例";
        overall.className = "pill pill-warn";
      } else if (data.allOnlineSynced) {
        overall.textContent = "全部在线实例已同步";
        overall.className = "pill pill-ok";
      } else {
        overall.textContent = "存在未同步实例";
        overall.className = "pill pill-warn";
      }

      const tbody = el("sync-tbody");
      tbody.innerHTML = "";
      if (!data.instances.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.textContent = "尚无认证实例上报心跳。";
        td.style.textAlign = "center";
        td.style.color = "var(--text-muted)";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      data.instances.forEach(function(inst) {
        const tr = document.createElement("tr");
        const th = document.createElement("th");
        th.scope = "row";
        th.className = "mono";
        th.textContent = inst.instanceId;
        tr.appendChild(th);

        const tdSt = document.createElement("td");
        const stPill = document.createElement("span");
        stPill.textContent = inst.status;
        stPill.className = inst.status === "SYNCED" ? "pill pill-ok" : (inst.status === "SYNCING" ? "pill pill-warn" : "pill pill-danger");
        tdSt.appendChild(stPill);
        tr.appendChild(tdSt);

        const tdVer = document.createElement("td");
        tdVer.textContent = "v" + inst.loadedVersion;
        tr.appendChild(tdVer);

        const tdSync = document.createElement("td");
        tdSync.textContent = fmtTime(inst.lastSyncAt);
        tr.appendChild(tdSync);

        const tdHb = document.createElement("td");
        tdHb.textContent = fmtTime(inst.heartbeatAt);
        tr.appendChild(tdHb);

        tbody.appendChild(tr);
      });
    } catch (_) {}
  }

  async function loadAuditLogs() {
    const action = encodeURIComponent(el("audit-action-filter").value);
    const target = encodeURIComponent(el("audit-target-filter").value.trim());
    try {
      const data = await api("/admin/api/audit?limit=100&action=" + action + "&target=" + target, { method: "GET" });
      state.auditLogs = data.records || [];
      const tbody = el("audit-tbody");
      tbody.innerHTML = "";
      if (!state.auditLogs.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 8;
        td.textContent = "暂无匹配的审计记录。";
        td.style.textAlign = "center";
        td.style.color = "var(--text-muted)";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      state.auditLogs.forEach(function(rec) {
        const tr = document.createElement("tr");
        const c1 = document.createElement("th"); c1.scope = "row"; c1.textContent = String(rec.seq); tr.appendChild(c1);
        const c2 = document.createElement("td"); c2.textContent = fmtTime(rec.ts); tr.appendChild(c2);
        const c3 = document.createElement("td"); c3.textContent = rec.actor + " / " + (rec.actorIp || "-"); tr.appendChild(c3);
        const c4 = document.createElement("td"); c4.className = "mono"; c4.textContent = rec.action; tr.appendChild(c4);
        const c5 = document.createElement("td"); c5.className = "mono"; c5.textContent = rec.targetSecretId || "-"; tr.appendChild(c5);
        const c6 = document.createElement("td"); c6.textContent = rec.reason || "-"; tr.appendChild(c6);
        const c7 = document.createElement("td"); c7.textContent = "v" + rec.configVersion; tr.appendChild(c7);
        const c8 = document.createElement("td");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-sm";
        btn.textContent = "查看";
        btn.addEventListener("click", function() {
          el("audit-detail-hash").textContent = "prev=" + rec.prevHash + "\nhash=" + rec.hash;
          el("audit-detail-before").textContent = rec.beforeJson ? JSON.stringify(rec.beforeJson, null, 2) : "(无)";
          el("audit-detail-after").textContent = rec.afterJson ? JSON.stringify(rec.afterJson, null, 2) : "(无)";
          el("dlg-audit-detail").showModal();
        });
        c8.appendChild(btn);
        tr.appendChild(c8);
        tbody.appendChild(tr);
      });
    } catch (err) {
      showAlert("audit-verify-alert", err.message, "danger");
    }
  }

  el("refresh-sync-btn").addEventListener("click", loadSyncStatus);
  el("audit-filter-btn").addEventListener("click", loadAuditLogs);
  el("verify-audit-btn").addEventListener("click", async function() {
    try {
      const res = await api("/admin/api/audit/verify", { method: "GET" });
      showAlert("audit-verify-alert", res.message, res.valid ? "ok" : "danger");
    } catch (err) {
      showAlert("audit-verify-alert", err.message, "danger");
    }
  });

  // Password Change
  el("password-form").addEventListener("submit", async function(e) {
    e.preventDefault();
    showAlert("pw-alert", "");
    const btn = el("pw-save-btn");
    btn.disabled = true;
    try {
      await api("/admin/api/password", {
        method: "POST",
        body: JSON.stringify({
          currentPassword: el("pw-current").value,
          newPassword: el("pw-new").value
        })
      });
      el("password-form").reset();
      el("must-change-banner").hidden = true;
      showAlert("pw-alert", "密码修改成功，其他设备会话已自动注销。", "ok");
      showToast("密码已更新", "ok");
    } catch (err) {
      showAlert("pw-alert", err.message, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  // Bootstrap check existing session on page load
  (async function init() {
    try {
      const me = await api("/admin/api/me", { method: "GET" });
      await enterAuthenticated(me);
    } catch (_) {
      enterLoggedOut();
    }
  })();
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    fn is_forbidden_emoji(c: char) -> bool {
        let code = c as u32;
        (0x2600..=0x27BF).contains(&code) || (0x1F000..=0x1FAFF).contains(&code) || code == 0xFE0F
    }

    #[test]
    fn test_ui_contains_no_emoji_and_uses_semantic_patterns() {
        assert!(!ADMIN_HTML.chars().any(is_forbidden_emoji));
        assert!(ADMIN_HTML.contains("<svg "));
        assert!(ADMIN_HTML.contains(r#"autocomplete="username""#));
        assert!(ADMIN_HTML.contains(r#"autocomplete="current-password""#));
        assert!(ADMIN_HTML.contains("<dialog "));
        assert!(ADMIN_HTML.contains("popover=\"manual\""));
        assert!(!ADMIN_HTML.contains(r#"role="dialog""#));
        assert!(!ADMIN_HTML.contains(r#"aria-modal"#));
    }
}
