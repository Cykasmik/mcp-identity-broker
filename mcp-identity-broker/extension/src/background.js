// Broker browser extension service worker. Makes requests to the apps listed in config.json
// with the person's own browser credentials (client certificate, cookies, Windows login),
// without CORS or mixed-content limits. It refuses anything not listed: other hosts, other
// methods, and POSTs to paths that weren't declared read-only.
const TEXTUAL = /^(text\/|application\/([\w.+-]*\+)?(json|xml|javascript)|application\/(problem\+json|soap\+xml))/i;
let cfgP = null;
const config = () => (cfgP ??= fetch(chrome.runtime.getURL("config.json")).then((r) => r.json()));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const cfg = await config();
    if (sender.id !== chrome.runtime.id) return null;
    const from = sender.origin || (sender.url && new URL(sender.url).origin);
    if (!cfg.librechat.includes(from)) return null;
    if (msg.type === "info") return { version: chrome.runtime.getManifest().version, hosts: cfg.apps.map((a) => a.origin) };
    if (msg.type === "fetch") return handle(cfg, msg.request);
    return null;
  })().then(sendResponse, (e) => sendResponse({ error: { kind: "network", message: String(e && e.message || e) } }));
  return true;
});

const err = (kind, message, detail) => ({ error: { kind, message, detail } });

async function handle(cfg, request) {
  let url;
  try { url = new URL(request.url); } catch { return err("blocked_host", "Bad URL"); }
  const app = cfg.apps.find((a) => a.origin === url.origin);
  if (!app) return err("blocked_host", `${url.origin} is not an app this extension serves`);
  if (request.method === "POST" && !app.post.some((p) => url.pathname.startsWith(p)))
    return err("blocked_host", "POST is only allowed to endpoints declared read-only");
  if (request.method !== "GET" && request.method !== "POST") return err("blocked_host", "Method not allowed");

  const headers = { ...(request.headers || {}) };
  if (request.auditHeader) {
    const i = request.auditHeader.indexOf(":");
    headers[request.auditHeader.slice(0, i).trim()] = request.auditHeader.slice(i + 1).trim();
  }
  const go = () => timed(request.url, {
    method: request.method, headers, body: request.method === "POST" ? request.body : undefined,
    credentials: "include", redirect: "manual", cache: "no-store",
  }, request.timeoutMs);

  let refreshed = false;
  for (let attempt = 0; attempt < 2; attempt++) {
    let res;
    try { res = await go(); }
    catch (e) {
      if (e && e.name === "AbortError") return err("timeout", "The app didn't answer in time");
      return err("network", "No answer: wrong or missing certificate, cancelled PIN prompt, or the app is down");
    }
    const redirected = res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400);
    if (!redirected) {
      const out = await readBody(res, request.maxBytes);
      return { ...out, via: "extension", sessionRefreshed: refreshed };
    }
    if (attempt === 0 && request.sessionRefresh && request.loginUrl) {
      refreshed = await refreshSession(request.loginUrl, url.origin);
      if (refreshed) continue;
    }
    return err("login_required", "The app redirected to sign-in");
  }
  return err("login_required", "The app redirected to sign-in");
}

/** Re-run the app's SSO in a background tab (SAML/OIDC/gateway auto-login), then close it. */
async function refreshSession(loginUrl, appOrigin) {
  let tab;
  try { tab = await chrome.tabs.create({ url: loginUrl, active: false }); } catch { return false; }
  const ok = await new Promise((resolve) => {
    const done = (v) => { chrome.tabs.onUpdated.removeListener(on); clearTimeout(t); resolve(v); };
    const on = (id, change, t2) => {
      if (id !== tab.id || change.status !== "complete" || !t2.url) return;
      try { if (new URL(t2.url).origin === appOrigin) done(true); } catch { /* not visible */ }
    };
    const t = setTimeout(() => done(false), 20000);
    chrome.tabs.onUpdated.addListener(on);
  });
  chrome.tabs.remove(tab.id).catch(() => {});
  return ok;
}

function timed(url, init, ms) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), ms || 15000);
  return fetch(url, { ...init, signal: c.signal }).finally(() => clearTimeout(t));
}

async function readBody(res, maxBytes) {
  const headers = {};
  res.headers.forEach((v, k) => { headers[k] = v; });
  const ct = headers["content-type"] || "";
  if (Number(headers["content-length"]) > maxBytes) return { status: res.status, headers, bytes: Number(headers["content-length"]), truncated: true, finalUrl: res.url };
  const chunks = [];
  let bytes = 0;
  const reader = res.body && res.body.getReader();
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > maxBytes) { await reader.cancel().catch(() => {}); return { status: res.status, headers, bytes, truncated: true, finalUrl: res.url }; }
    chunks.push(value);
  }
  const buf = new Uint8Array(bytes);
  let o = 0;
  for (const c of chunks) { buf.set(c, o); o += c.byteLength; }
  const base = { status: res.status, headers, bytes, finalUrl: res.url };
  if (!ct || TEXTUAL.test(ct)) return { ...base, text: new TextDecoder().decode(buf) };
  let bin = "";
  for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return { ...base, base64: btoa(bin) };
}
