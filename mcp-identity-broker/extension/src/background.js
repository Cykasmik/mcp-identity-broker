// Broker browser extension service worker. Makes requests to the apps listed in config.json
// with the person's own browser credentials (client certificate, cookies, Windows login),
// without CORS or mixed-content limits. It refuses anything not listed: other hosts, other
// methods, and POSTs to paths that weren't declared read-only (or as sign-in steps).
// When an app's sign-in needs the person (MFA code, passkey), it shows them the sign-in tab.
// For single-page apps it can use the token the app itself holds, without it leaving the browser.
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
  if (request.appToken) {
    // Only the SPA and API this extension was built for; never whatever the request names.
    if (!app.appToken) return err("blocked_host", "This app isn't set up for app-token use");
    request = { ...request, appToken: app.appToken };
  }

  const headers = { ...(request.headers || {}) };
  if (request.auditHeader) {
    const i = request.auditHeader.indexOf(":");
    headers[request.auditHeader.slice(0, i).trim()] = request.auditHeader.slice(i + 1).trim();
  }
  const go = () => timed(request.url, {
    method: request.method, headers, body: request.method === "POST" ? request.body : undefined,
    credentials: "include", redirect: "manual", cache: "no-store",
  }, request.timeoutMs);

  if (request.appToken) {
    // The app is a single-page app that keeps its own token: use that token, in the browser.
    for (let attempt = 0; attempt < 2; attempt++) {
      const tok = await appToken(cfg, request.appToken, request.interactive, attempt > 0);
      if (tok.error) return tok;
      headers.Authorization = `Bearer ${tok.value}`;
      let res;
      try { res = await go(); } catch (e) { return err(e && e.name === "AbortError" ? "timeout" : "network", "The app's API didn't answer"); }
      if (res.status === 401 && attempt === 0) { delete tokens[new URL(request.appToken.apiOrigin).origin]; continue; }
      const out = await readBody(res, request.maxBytes);
      return { ...out, via: "extension", interacted: tok.interacted };
    }
  }

  let refreshed = false, interacted = false, tab = null;
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      let res;
      try { res = await go(); }
      catch (e) {
        if (e && e.name === "AbortError") return err("timeout", "The app didn't answer in time");
        return err("network", "No answer: wrong or missing certificate, cancelled PIN prompt, or the app is down");
      }
      const redirected = res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400);
      if (!redirected) {
        const out = await readBody(res, request.maxBytes);
        if (request.readCookies && request.readCookies.length) out.cookies = await cookiesFor(request, url);
        return { ...out, via: "extension", sessionRefreshed: refreshed, interacted };
      }
      if (!request.sessionRefresh || !request.loginUrl || attempt > 1) break;
      if (attempt === 0) {
        // 1. Silent: re-run the app's SSO in a background tab (SAML/OIDC/gateway auto-login).
        tab = await openTab(request.loginUrl);
        if (!tab) break;
        refreshed = await settle(tab.id, url.origin, null, 20000);
        if (refreshed) continue;
      }
      if (request.interactive && tab) {
        // 2. The sign-in needs the person (MFA code, passkey, account picker): show them the tab.
        const from = (await chrome.tabs.get(tab.id).catch(() => null))?.url || "";
        await chrome.tabs.update(tab.id, { active: true }).catch(() => {});
        await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
        interacted = await settle(tab.id, url.origin, from, INTERACTIVE_MS);
        if (interacted) { attempt = 1; refreshed = false; continue; }
        tab = null; // leave it open: the person can finish, then ask again
        return err("interaction_required", "Sign-in is waiting for you in the tab the extension opened");
      }
      break;
    }
  } finally {
    if (tab) chrome.tabs.remove(tab.id).catch(() => {});
  }
  return err("login_required", "The app redirected to sign-in");
}

const INTERACTIVE_MS = 45000;

async function openTab(url) {
  try { return await chrome.tabs.create({ url, active: false }); } catch { return null; }
}

/**
 * Wait until the tab finishes loading a page on the app's origin (and, if `from` is given, a page
 * other than the one it was showing: the person got past the sign-in form).
 */
function settle(tabId, appOrigin, from, ms) {
  return new Promise((resolve) => {
    let finished = false;
    const done = (v) => {
      if (finished) return;
      finished = true;
      chrome.tabs.onUpdated.removeListener(on); chrome.tabs.onRemoved.removeListener(gone); clearTimeout(t); resolve(v);
    };
    const ok = (u) => { try { return new URL(u).origin === appOrigin && (!from || u !== from); } catch { return false; } };
    const on = (id, change, t2) => { if (id === tabId && change.status === "complete" && t2.url && ok(t2.url)) done(true); };
    const gone = (id) => { if (id === tabId) done(false); };
    const t = setTimeout(() => done(false), ms);
    chrome.tabs.onUpdated.addListener(on);
    chrome.tabs.onRemoved.addListener(gone);
    chrome.tabs.get(tabId).then((t2) => { if (t2.status === "complete" && t2.url && ok(t2.url)) done(true); }).catch(() => done(false));
  });
}

/**
 * Cookies the broker needs to echo (XSRF tokens). Browsers that block third-party cookies don't
 * keep cookies set on the extension's own requests, so if one is missing, let the app set it the
 * first-party way: load the same (GET) address in a background tab, then read it.
 */
async function cookiesFor(request, url) {
  let got = await readCookies(request.url, request.readCookies);
  if (request.readCookies.every((n) => got[n]) || request.method !== "GET") return got;
  const tab = await openTab(request.url);
  if (!tab) return got;
  try { await settle(tab.id, url.origin, null, 15000); got = await readCookies(request.url, request.readCookies); }
  finally { chrome.tabs.remove(tab.id).catch(() => {}); }
  return got;
}

/** Cookies by name, only for the app's own URL. */
async function readCookies(url, names) {
  const out = {};
  for (const c of await chrome.cookies.getAll({ url })) if (names.includes(c.name)) out[c.name] = c.value;
  return out;
}

// ---- single-page apps: the token the app itself holds ----------------------------------------------
// Seen on the wire (the SPA's own Authorization header to its API) or, failing that, read from the
// SPA's web storage. Kept in this service worker only; it never leaves the browser.
const tokens = {}; // api origin -> { value, exp }
function jwtExp(t) {
  try { return JSON.parse(atob(t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))).exp || 0; } catch { return 0; }
}
async function appToken(cfg, at, interactive, force) {
  const api = new URL(at.apiOrigin).origin;
  const cached = tokens[api];
  if (!force && cached && cached.exp - 30 > Date.now() / 1000) return { value: cached.value };
  const tab = await openTab(at.openUrl);
  if (!tab) return err("network", "Couldn't open the app");
  let keep = false;
  try {
    let value = await capture(tab.id, api, at, 20000);
    let interacted = false;
    if (!value && interactive) {
      await chrome.tabs.update(tab.id, { active: true }).catch(() => {});
      await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
      value = await capture(tab.id, api, at, INTERACTIVE_MS);
      interacted = !!value;
      if (!value) { keep = true; return err("interaction_required", "The app is waiting for you to sign in, in the tab the extension opened"); }
    }
    if (!value) return err("login_required", "The app didn't sign in on its own");
    tokens[api] = { value, exp: jwtExp(value) || Date.now() / 1000 + 300 };
    return { value, interacted };
  } catch (e) {
    return err("network", String(e && e.message || e));
  } finally {
    if (!keep) chrome.tabs.remove(tab.id).catch(() => {});
  }
}
function capture(tabId, api, at, ms) {
  return new Promise((resolve) => {
    let timer, poll, finished = false;
    const done = (v) => {
      if (finished) return;
      finished = true;
      chrome.webRequest.onSendHeaders.removeListener(seen);
      clearTimeout(timer); clearInterval(poll);
      resolve(v);
    };
    const seen = (d) => {
      if (d.tabId !== tabId) return;
      const h = (d.requestHeaders || []).find((x) => x.name.toLowerCase() === "authorization");
      const m = h && /^Bearer\s+(.+)$/i.exec(h.value || "");
      if (m) done(m[1]);
    };
    chrome.webRequest.onSendHeaders.addListener(seen, { urls: [`${api}/*`], tabId }, ["requestHeaders", "extraHeaders"]);
    if (at.storage) poll = setInterval(async () => {
      try {
        const [r] = await chrome.scripting.executeScript({ target: { tabId }, args: [at.storage], func: (st) => {
          const area = st.area === "localStorage" ? localStorage : sessionStorage;
          const re = new RegExp(st.keyPattern);
          for (let i = 0; i < area.length; i++) {
            const k = area.key(i);
            if (!re.test(k)) continue;
            const raw = area.getItem(k);
            try { const v = st.path.split(".").reduce((o, p) => o && o[p], JSON.parse(raw)); if (typeof v === "string") return v; } catch { return raw; }
          }
          return null;
        } });
        if (r && r.result) done(r.result);
      } catch { /* not on the app's page yet */ }
    }, 1000);
    timer = setTimeout(() => done(null), ms);
  });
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
