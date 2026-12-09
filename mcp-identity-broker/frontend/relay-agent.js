/*
 * relay-agent.js: runs inside the LibreChat page. Load it once:
 *   <script src="https://broker.example.com/agent/relay-agent.js" data-broker="wss://broker.example.com/relay" defer></script>
 *
 * It keeps a WebSocket to the identity broker. When a tool call needs an app that only trusts
 * the person's browser (client certificate, SSO cookie, Windows login), the broker sends the
 * request here and this page makes it, so the browser presents the person's own credentials.
 *
 * It also:
 *   - shows the connector approval dialog (the only place consent can be given)
 *   - shows Connect buttons for apps the person signs in to once (OAuth, their own app password)
 *   - hands requests to the broker browser extension when it's installed (no CORS, no mixed-content limits)
 *   - explains failures precisely: mixed content, CORS, sign-in needed, unreachable, too large
 *
 * Token: it uses window.__LIBRECHAT_TOKEN__ if set, otherwise asks LibreChat for one the same
 * way LibreChat's own client does (POST /api/auth/refresh with the session cookie).
 */
(function () {
  "use strict";
  if (window.__mcpBrokerAgent) return;
  const VERSION = "2.3.1";
  const script = document.currentScript;
  const BROKER_WS = window.__BROKER_WS__ || (script && script.dataset.broker) || "";
  // Connect links are only ever opened on the broker's own origin.
  const BROKER_ORIGIN = (() => { try { const u = new URL(BROKER_WS); return `${u.protocol === "wss:" ? "https:" : "http:"}//${u.host}`; } catch (_) { return ""; } })();
  const TEXTUAL = /^(text\/|application\/([\w.+-]*\+)?(json|xml|javascript)|application\/(problem\+json|soap\+xml))/i;

  let ws = null;
  let backoff = 1000;
  let extension = null;           // { version, hosts } once the extension announces itself
  const extPending = new Map();   // id -> resolve
  let lastConsentState = [];

  // ---- token ------------------------------------------------------------------------------
  async function sessionToken() {
    if (window.__LIBRECHAT_TOKEN__) return window.__LIBRECHAT_TOKEN__;
    try {
      const r = await fetch("/api/auth/refresh", { method: "POST", credentials: "include", headers: { "Content-Type": "application/json" }, body: "{}" });
      if (r.ok) {
        const j = await r.json();
        if (j && j.token) return j.token;
      }
    } catch (_) { /* not signed in yet */ }
    return "";
  }

  // ---- socket -----------------------------------------------------------------------------
  async function connect() {
    if (!BROKER_WS) { console.warn("[mcp-broker] no broker address (data-broker or __BROKER_WS__)"); return; }
    const token = await sessionToken();
    if (!token) { retry(); return; }   // signed out: try again later
    // The token goes in the first message, never in the URL (proxy logs keep URLs).
    ws = new WebSocket(BROKER_WS);
    ws.onopen = () => { backoff = 1000; send({ type: "auth", token }); hello(); send({ type: "consent-list" }); };
    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === "fetch") handleFetch(msg.id, msg.request);
      else if (msg.type === "consent-request") showConsent(msg.apps);
      else if (msg.type === "consent-state") { lastConsentState = msg.apps || []; renderPanel(); }
      else if (msg.type === "connect-request") showConnect(msg.apps || []);
      else if (msg.type === "approve-request") showApproval(msg);
      else if (msg.type === "approve-done") closeApproval(msg.id);
      else if (msg.type === "approve-phone") showPhoneNotice(msg);
      else if (msg.type === "connected") { markConnected(String(msg.app || "")); send({ type: "consent-list" }); }
    };
    ws.onclose = (ev) => { ws = null; if (ev.code === 4401) backoff = Math.max(backoff, 5000); retry(); };
    ws.onerror = () => { try { ws && ws.close(); } catch (_) {} };
  }
  function retry() { setTimeout(connect, backoff); backoff = Math.min(backoff * 2, 30000); }
  function send(obj) { if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj)); }
  function hello() { send({ type: "hello", agent: VERSION, extension }); }

  // ---- extension bridge ---------------------------------------------------------------------
  window.addEventListener("message", (ev) => {
    if (ev.source !== window || ev.origin !== location.origin) return;
    const d = ev.data;
    if (!d || d.source !== "mcp-broker-ext") return;
    if (d.type === "ready") { extension = { version: String(d.version || "?"), hosts: Array.isArray(d.hosts) ? d.hosts : [] }; hello(); }
    if (d.type === "result" && extPending.has(d.id)) { extPending.get(d.id)(d.result); extPending.delete(d.id); }
  });
  window.postMessage({ source: "mcp-broker-page", type: "ping" }, location.origin);

  function viaExtension(id, request) {
    return new Promise((resolve) => {
      const t = setTimeout(() => { extPending.delete(id); resolve({ error: { kind: "timeout", message: "The browser extension didn't answer in time." } }); }, clampMs(request.timeoutMs, 15000) + 25000);
      extPending.set(id, (r) => { clearTimeout(t); resolve(r); });
      window.postMessage({ source: "mcp-broker-page", type: "fetch", id, request }, location.origin);
    });
  }

  // ---- fetch ------------------------------------------------------------------------------
  async function handleFetch(id, request) {
    let result;
    const useExt = extension && (request.via === "extension" || request.via === "auto");
    if (useExt) result = await viaExtension(id, request);
    else if (request.via === "extension") result = { error: { kind: "extension_missing", message: "The broker browser extension isn't installed or active." } };
    else result = await pageFetch(request);
    send(Object.assign({ type: "result", id }, result));
  }

  async function pageFetch(request) {
    let url;
    try { url = new URL(request.url); } catch (_) { return err("network", "Bad URL"); }
    if (!/^https?:$/.test(url.protocol)) return err("blocked_host", "Only http(s) addresses are allowed");
    if (location.protocol === "https:" && url.protocol === "http:")
      return err("mixed_content", "Plain http:// app from an https:// page");
    if (request.method !== "GET" && request.method !== "POST") return err("blocked_host", "Only GET and declared read-only POST");

    // A Headers object validates names and can't be steered into prototype properties.
    const headers = new Headers();
    for (const [k, v] of Object.entries(request.headers || {})) { try { headers.set(k, String(v)); } catch (_) { /* invalid header name */ } }
    let auditDropped = false;
    if (request.auditHeader) {
      const i = request.auditHeader.indexOf(":");
      try { headers.set(request.auditHeader.slice(0, i).trim(), request.auditHeader.slice(i + 1).trim()); } catch (_) { /* invalid */ }
    }
    const attempt = () => timedFetch(request.url, {
      method: request.method, headers, body: request.method === "POST" ? request.body : undefined,
      credentials: "include", redirect: "manual", cache: "no-store", mode: "cors",
    }, request.timeoutMs);

    let res;
    try {
      res = await attempt();
    } catch (e) {
      if (e && e.name === "AbortError") return err("timeout", "The app didn't answer in time");
      // A custom header forces a CORS preflight many legacy apps don't answer. Retry plain.
      if (request.auditHeader) {
        const name = request.auditHeader.split(":")[0].trim();
        headers.delete(name);
        auditDropped = true;
        try { res = await attempt(); } catch (_) { res = null; }
      }
      if (!res) return explainFailure(request);
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400))
      return err("login_required", "The app redirected (usually to sign-in)");
    const out = await readBody(res, request.maxBytes);
    out.auditHeaderDropped = auditDropped;
    out.via = "page";
    return out;
  }

  /** fetch threw: tell "the app answered but CORS hid it" apart from "the app never answered". */
  async function explainFailure(request) {
    try {
      await timedFetch(request.url, { method: "GET", mode: "no-cors", credentials: "include", cache: "no-store" }, request.timeoutMs);
      return err("cors", "The app answered, but doesn't allow this page to read it (CORS)");
    } catch (e) {
      if (e && e.name === "AbortError") return err("timeout", "The app didn't answer in time");
      return err("network", "No answer: wrong or missing certificate, cancelled PIN prompt, or the app is down");
    }
  }

  // Timeouts come from the broker; keep them within what the broker itself allows (120 s).
  function clampMs(ms, fallback) { const n = Number(ms); return Number.isFinite(n) && n > 0 ? Math.min(n, 120000) : fallback; }

  function timedFetch(url, init, ms) {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), clampMs(ms, 15000));
    return fetch(url, Object.assign({}, init, { signal: c.signal })).finally(() => clearTimeout(t));
  }

  async function readBody(res, maxBytes) {
    const headers = Object.create(null); // app-chosen names can't touch the prototype
    res.headers.forEach((v, k) => { headers[k] = v; });
    const ct = headers["content-type"] || "";
    const declared = Number(headers["content-length"]);
    if (declared > maxBytes) return { status: res.status, headers, bytes: declared, truncated: true, finalUrl: res.url };
    const chunks = [];
    let bytes = 0;
    const reader = res.body && res.body.getReader();
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) { try { await reader.cancel(); } catch (_) {} return { status: res.status, headers, bytes, truncated: true, finalUrl: res.url }; }
      chunks.push(value);
    }
    const buf = new Uint8Array(bytes);
    let o = 0;
    for (const c of chunks) { buf.set(c, o); o += c.byteLength; }
    const base = { status: res.status, headers, bytes, finalUrl: res.url };
    if (!ct || TEXTUAL.test(ct)) return Object.assign(base, { text: new TextDecoder().decode(buf) });
    let bin = "";
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    return Object.assign(base, { base64: btoa(bin) });
  }

  const err = (kind, message, detail) => ({ error: { kind, message, detail } });

  // ---- consent dialog + connectors panel ------------------------------------------------------
  let host = null, root = null;
  function ensureRoot() {
    if (root) return root;
    host = document.createElement("div");
    host.id = "mcp-broker-ui";
    document.documentElement.appendChild(host);
    root = host.attachShadow({ mode: "open" });
    root.innerHTML = `<style>
      :host{all:initial}
      .scrim{position:fixed;inset:0;background:rgba(15,18,25,.45);display:flex;align-items:center;justify-content:center;z-index:2147483646;font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
      .card{background:#fff;color:#1b1f27;border-radius:14px;box-shadow:0 20px 60px rgba(0,0,0,.25);width:min(460px,92vw);padding:22px 22px 18px}
      h2{font-size:17px;margin:0 0 4px}
      p{margin:0 0 14px;color:#4a5161}
      ul{list-style:none;margin:0 0 14px;padding:0;max-height:46vh;overflow:auto}
      li{display:flex;gap:10px;align-items:flex-start;padding:10px 0;border-top:1px solid #eceef2}
      li:first-child{border-top:0}
      .t{font-weight:600}.u{color:#6b7280;font-size:12px;word-break:break-all}.a{color:#4a5161;font-size:12.5px}
      .row{display:flex;gap:8px;justify-content:flex-end;align-items:center}
      select{font:inherit;padding:6px;border-radius:8px;border:1px solid #d5d9e0;margin-right:auto}
      button{font:inherit;border-radius:9px;padding:8px 14px;border:1px solid #d5d9e0;background:#fff;cursor:pointer}
      button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}
      .pill{position:fixed;right:14px;bottom:14px;z-index:2147483645;font:12.5px system-ui,sans-serif;background:#fff;border:1px solid #d5d9e0;border-radius:999px;padding:6px 11px;cursor:pointer;box-shadow:0 2px 10px rgba(0,0,0,.08);color:#1b1f27}
      .st{font-size:12px;border-radius:999px;padding:2px 8px;background:#eef1f5;white-space:nowrap}
      .st.allowed{background:#e3f6e8;color:#14632b}.st.denied{background:#fde8e8;color:#8a1c1c}
      .toast{position:fixed;right:14px;bottom:52px;z-index:2147483645;background:#fff;color:#1b1f27;border:1px solid #d5d9e0;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.14);width:min(360px,92vw);padding:14px 14px 10px;font:13.5px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
      .toast h3{font-size:14.5px;margin:0 0 6px}.toast li{align-items:center}.toast .why{color:#6b7280;font-size:12px}
      .ok{color:#14632b;font-weight:600}
      .code{font:600 15px ui-monospace,monospace;letter-spacing:2px;color:#1b1f27}
    </style><div class="pill" part="pill" title="Connected systems">Connectors</div><div id="slot"></div><div id="approve"></div><div id="toast"></div>`;
    root.querySelector(".pill").addEventListener("click", openPanel);
    return root;
  }

  function showConsent(apps) {
    if (!apps || !apps.length) return;
    const r = ensureRoot();
    const slot = r.getElementById("slot");
    slot.innerHTML = "";
    const scrim = el("div", "scrim");
    const card = el("div", "card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");
    card.append(el("h2", "", "Allow the assistant to use these systems as you?"),
      el("p", "", "It will search and read only what you can already see, and never change anything. You can revoke access at any time from Connectors."));
    const list = el("ul");
    for (const a of apps) {
      const li = el("li");
      const cb = document.createElement("input");
      cb.type = "checkbox"; cb.checked = true; cb.value = a.name; cb.setAttribute("aria-label", a.title);
      const info = el("div");
      info.append(el("div", "t", a.title), el("div", "u", a.baseUrl), el("div", "a", a.access || ""));
      li.append(cb, info);
      list.append(li);
    }
    const days = document.createElement("select");
    for (const [v, l] of [["1", "For 1 day"], ["30", "For 30 days"], ["90", "For 90 days"]]) { const o = new Option(l, v); if (v === "30") o.selected = true; days.append(o); }
    const deny = el("button", "", "Not now");
    const allow = el("button", "primary", "Allow");
    const row = el("div", "row");
    row.append(days, deny, allow);
    card.append(list, row);
    scrim.append(card);
    slot.append(scrim);
    allow.focus();
    const done = (ok) => {
      for (const cb of list.querySelectorAll("input")) send({ type: "consent", app: cb.value, decision: ok && cb.checked ? "allow" : "deny", days: Number(days.value) });
      slot.innerHTML = "";
    };
    allow.addEventListener("click", () => done(true));
    deny.addEventListener("click", () => done(false));
    card.addEventListener("keydown", (e) => { if (e.key === "Escape") slot.innerHTML = ""; });
  }

  // ---- per-request approval: "Allow the assistant to search X for 'Q3 sales'?" ---------------------
  let approvalId = null;
  function showApproval(m) {
    if (!m || !Array.isArray(m.apps) || !m.apps.length) return;
    const r = ensureRoot();
    const slot = r.getElementById("approve");
    slot.innerHTML = "";
    approvalId = String(m.id);
    const scrim = el("div", "scrim");
    const card = el("div", "card approve");
    card.setAttribute("role", "alertdialog");
    card.setAttribute("aria-modal", "true");
    card.append(el("h2", "", `${m.agent ? m.agent : "The assistant"} wants to ${m.action}`),
      el("p", "", "As you, read-only, just this once. Approve only if you asked for this."),
      el("p", "code", `Code ${m.code}`));
    const list = el("ul");
    for (const a of m.apps) {
      const li = el("li");
      const cb = document.createElement("input");
      cb.type = "checkbox"; cb.checked = true; cb.value = a.name; cb.setAttribute("aria-label", a.title);
      li.append(cb, el("div", "t", a.title));
      list.append(li);
    }
    const deny = el("button", "deny", "Deny");
    const allow = el("button", "primary", "Approve");
    const row = el("div", "row");
    row.append(deny, allow);
    card.append(list, row);
    scrim.append(card);
    slot.append(scrim);
    allow.focus();
    const id = approvalId;
    const done = (ok) => {
      const apps = {};
      for (const cb of list.querySelectorAll("input")) apps[cb.value] = ok && cb.checked;
      send({ type: "approve-decision", id, apps });
      slot.innerHTML = "";
    };
    allow.addEventListener("click", () => done(true));
    deny.addEventListener("click", () => done(false));
  }
  function closeApproval(id) {
    if (approvalId !== String(id)) return;
    approvalId = null;
    const s = ensureRoot().getElementById("approve");
    if (s) s.innerHTML = "";
  }
  function showPhoneNotice(m) {
    const t = ensureRoot().getElementById("toast");
    const card = el("div", "toast phone");
    card.style.bottom = "auto"; card.style.top = "14px";
    card.setAttribute("role", "status");
    card.append(el("h3", "", "Check your phone"), el("p", "", `Approve "${m.action}" in ${(m.apps || []).join(", ")}. It should show code ${m.code}.`));
    t.append(card);
    setTimeout(() => card.remove(), 60000);
  }

  // ---- connect cards: sign in to an app once (OAuth), or save your own password for it ------------
  const connectRows = new Map(); // app name -> li
  function showConnect(apps) {
    const safe = apps.filter((a) => typeof a.url === "string" && BROKER_ORIGIN && a.url.startsWith(BROKER_ORIGIN + "/"));
    if (!safe.length) return;
    const t = ensureRoot().getElementById("toast");
    let card = t.querySelector(".toast.connect");
    if (!card) {
      card = el("div", "toast connect");
      card.setAttribute("role", "status");
      const close = el("button", "", "Dismiss");
      close.addEventListener("click", () => { card.remove(); connectRows.clear(); });
      const row = el("div", "row"); row.append(close);
      card.append(el("h3", "", "Sign in to finish your request"), el("ul"), row);
      t.append(card);
    }
    const list = card.querySelector("ul");
    for (const a of safe) {
      const li = connectRows.get(a.name) || el("li");
      li.innerHTML = "";
      const info = el("div"); info.style.flex = "1";
      info.append(el("div", "t", a.title || a.name), el("div", "why", a.kind === "step_up_required" ? `Needs a stronger sign-in${a.acr ? ` (${a.acr})` : ""}` : "Not connected yet"));
      const btn = el("button", "primary", a.kind === "step_up_required" ? "Verify" : "Connect");
      btn.dataset.app = a.name;
      // Opened from the click itself, so pop-up blockers allow it.
      btn.addEventListener("click", () => { window.open(a.url, "_blank", "popup,width=520,height=720"); });
      li.append(info, btn);
      if (!connectRows.has(a.name)) { connectRows.set(a.name, li); list.append(li); }
    }
  }
  function markConnected(name) {
    const li = connectRows.get(name);
    if (!li) return;
    const b = li.querySelector("button");
    if (b) b.replaceWith(el("span", "ok", "Connected"));
  }

  let panelOpen = false;
  function openPanel() { panelOpen = true; send({ type: "consent-list" }); renderPanel(); }
  function renderPanel() {
    if (!panelOpen) { ensureRoot(); return; }
    const slot = ensureRoot().getElementById("slot");
    slot.innerHTML = "";
    const scrim = el("div", "scrim");
    const card = el("div", "card");
    card.append(el("h2", "", "Connectors"), el("p", "", ws ? (extension ? `Connected, with browser extension ${extension.version}.` : "Connected. Browser extension not detected.") : "Not connected to the broker."));
    const list = el("ul");
    for (const a of lastConsentState) {
      const li = el("li");
      const info = el("div");
      info.style.flex = "1";
      info.append(el("div", "t", a.title), el("div", "u", a.baseUrl));
      if (a.connection) info.append(el("div", "a", `Sign-in: ${a.connection}`));
      const st = el("span", `st ${a.status}`, a.status === "allowed" ? "Allowed" : a.status === "denied" ? "Declined" : "Not set");
      const btn = el("button", a.status === "allowed" ? "" : "primary", a.status === "allowed" ? "Revoke" : "Allow");
      btn.addEventListener("click", () => send(a.status === "allowed" ? { type: "consent-revoke", app: a.name } : { type: "consent", app: a.name, decision: "allow", days: 30 }));
      li.append(info, st, btn);
      list.append(li);
    }
    const close = el("button", "", "Close");
    close.addEventListener("click", () => { panelOpen = false; slot.innerHTML = ""; });
    const row = el("div", "row");
    row.append(close);
    card.append(list, row);
    scrim.append(card);
    scrim.addEventListener("click", (e) => { if (e.target === scrim) { panelOpen = false; slot.innerHTML = ""; } });
    slot.append(scrim);
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  window.__mcpBrokerAgent = { version: VERSION, openConnectors: openPanel, status: () => ({ connected: !!ws && ws.readyState === 1, extension }) };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ensureRoot); else ensureRoot();
  connect();
})();
