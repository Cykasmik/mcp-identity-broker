// SIMULATED legacy password-era apps (test doubles). ROLE picks what this container serves:
//   apps     basic / digest / formlogin / handshake on :443 (by Host)
//   proxied  an app reachable only from the DMZ network
//   proxy    an HTTP forward proxy (CONNECT) on :3128 that requires Proxy-Authorization
// Every password, key and token here is a fake lab value.
const https = require("node:https"), http = require("node:http"), net = require("node:net"), fs = require("node:fs"), crypto = require("node:crypto");
const ROLE = process.env.ROLE || "apps";
const keys = { key: fs.readFileSync("/certs/server.key"), cert: fs.readFileSync("/certs/server.crt") };
const log = (o) => console.log(JSON.stringify({ role: ROLE, ...o }));
const md5 = (s) => crypto.createHash("md5").update(s).digest("hex");
const rnd = () => crypto.randomBytes(16).toString("hex");
const send = (res, code, obj, h = {}) => { res.writeHead(code, { "content-type": "application/json", ...h }); res.end(JSON.stringify(obj)); };
const html = (res, code, body, h = {}) => { res.writeHead(code, { "content-type": "text/html; charset=utf-8", ...h }); res.end(body); };
const readBody = (req) => new Promise((r) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => r(b)); });
const cookieVal = (c, n) => (new RegExp(`(?:^|;\\s*)${n}=([^;]+)`).exec(c || "") || [])[1];

// Each person has their own account in each legacy app (not a shared service account).
const PW = { alice: "alice-legacy-pw-NOT-SECRET", bob: "bob-legacy-pw-NOT-SECRET" };
const APIKEY = { "alice-apikey-NOT-SECRET": "alice", "bob-apikey-NOT-SECRET": "bob" };
const ITEMS = [{ id: "L-1", title: "Warehouse stock count", acl: ["alice", "bob"] }, { id: "L-2", title: "Warehouse audit findings (restricted)", acl: ["alice"] }];
const results = (who, q, app) => ITEMS.filter((r) => r.acl.includes(who) && r.title.toLowerCase().includes(String(q || "").toLowerCase()))
  .map((r) => ({ id: r.id, title: `${r.title} [${app} as ${who}]` }));
const item = (who, id, app) => { const r = ITEMS.find((x) => x.id === id && x.acl.includes(who)); return r && { id: r.id, title: r.title, body: `${app} detail of ${r.title} for ${who}` }; };

function basicUser(req) {
  const m = /^Basic\s+(.+)$/i.exec(req.headers.authorization || "");
  if (!m) return null;
  const [u, ...p] = Buffer.from(m[1], "base64").toString().split(":");
  return PW[u] === p.join(":") ? u : null;
}
function api(res, who, u, app) {
  if (u.pathname.endsWith("/search")) return send(res, 200, { results: results(who, u.searchParams.get("q"), app) });
  const m = /\/items\/([\w-]+)$/.exec(u.pathname);
  const it = m && item(who, m[1], app);
  return it ? send(res, 200, it) : send(res, 404, { error: "not found" });
}

// ---- Digest (RFC 7616, MD5, qop=auth): nonces expire after 20 s and come back stale=true ----
const REALM = "Legacy Digest Realm";
const nonces = new Map();
function digestChallenge(res, stale = false) {
  const nonce = rnd(); nonces.set(nonce, { exp: Date.now() + 20000, nc: 0 });
  res.writeHead(401, { "www-authenticate": `Digest realm="${REALM}", qop="auth", algorithm=MD5, nonce="${nonce}", opaque="${md5("opaque")}"${stale ? ", stale=true" : ""}`, "content-type": "text/plain" });
  res.end("401 Unauthorized");
}
function digestUser(req, res) {
  const h = req.headers.authorization || "";
  if (!/^Digest\s/i.test(h)) return digestChallenge(res), null;
  const p = {}; for (const m of h.slice(7).matchAll(/(\w+)=(?:"([^"]*)"|([^,\s]*))/g)) p[m[1]] = m[2] ?? m[3];
  const n = nonces.get(p.nonce);
  if (!n || n.exp < Date.now()) return digestChallenge(res, true), null;
  const nc = parseInt(p.nc, 16);
  if (!(nc > n.nc)) return digestChallenge(res, true), null;
  if (!PW[p.username] || p.uri !== req.url || p.realm !== REALM) return digestChallenge(res), null;
  const ha1 = md5(`${p.username}:${REALM}:${PW[p.username]}`), ha2 = md5(`${req.method}:${p.uri}`);
  if (p.response !== md5(`${ha1}:${p.nonce}:${p.nc}:${p.cnonce}:${p.qop}:${ha2}`)) return digestChallenge(res), null;
  n.nc = nc;
  return p.username;
}

// ---- Java container form login: CSRF field on the form, session dies after 3 requests ----------
const formCsrf = new Set(), jsessions = new Map();
// ---- API-key handshake: POST /api/login -> sessionToken, which lasts 2 requests ----------------
const tokens = new Map();

async function apps(req, res) {
  const host = (req.headers.host || "").split(":")[0];
  const u = new URL(req.url, `https://${host}`);
  const app = host.split(".")[0];
  log({ host, method: req.method, path: u.pathname + u.search, auth: (req.headers.authorization || "").split(" ")[0] || undefined });
  if (app === "basic" || app === "proxied") {
    const who = basicUser(req);
    if (!who) { res.writeHead(401, { "www-authenticate": `Basic realm="${app === "proxied" ? "DMZ" : "Legacy Basic"}"`, "content-type": "text/plain" }); return res.end("401 Unauthorized"); }
    return api(res, who, u, app);
  }
  if (app === "digest") { const who = digestUser(req, res); return who && api(res, who, u, app); }
  if (app === "formlogin") {
    if (u.pathname === "/login") {
      const t = rnd(); formCsrf.add(t);
      return html(res, 200, `<!doctype html><html><head><title>Login</title></head><body><form method="post" action="/j_security_check"><input type="hidden" name="_csrf" value="${t}"><input name="j_username"><input type="password" name="j_password"><button>Log in</button></form></body></html>`);
    }
    if (u.pathname === "/j_security_check" && req.method === "POST") {
      const b = new URLSearchParams(await readBody(req));
      if (!formCsrf.delete(b.get("_csrf"))) return html(res, 403, "<h1>Invalid CSRF token</h1>");
      if (PW[b.get("j_username")] !== b.get("j_password")) { res.writeHead(302, { location: "/login?error" }); return res.end(); }
      const sid = rnd(); jsessions.set(sid, { who: b.get("j_username"), left: 3 });
      res.writeHead(302, { location: "/app/", "set-cookie": `JSESSIONID=${sid}; Path=/; Secure; HttpOnly` }); return res.end();
    }
    const s = jsessions.get(cookieVal(req.headers.cookie, "JSESSIONID"));
    if (!s || s.left <= 0) { res.writeHead(302, { location: "/login" }); return res.end(); }
    s.left--;
    if (u.pathname === "/app/") return html(res, 200, "<html><body>Welcome</body></html>");
    return api(res, s.who, u, app);
  }
  if (app === "handshake") {
    if (u.pathname === "/api/login" && req.method === "POST") {
      let k; try { k = JSON.parse(await readBody(req)).apiKey; } catch {}
      if (!APIKEY[k]) return send(res, 401, { error: "invalid api key" });
      const t = rnd(); tokens.set(t, { who: APIKEY[k], left: 2 });
      return send(res, 200, { sessionToken: t, expiresIn: 600 });
    }
    const s = tokens.get(req.headers["x-session-token"]);
    if (!s || s.left <= 0) return send(res, 401, { error: "session expired or missing" });
    s.left--;
    return api(res, s.who, u, app);
  }
  send(res, 404, { error: "unknown host" });
}

if (ROLE === "apps" || ROLE === "proxied") https.createServer(keys, (req, res) => apps(req, res).catch((e) => send(res, 500, { error: String(e) }))).listen(443, () => log({ listening: 443 }));
if (ROLE === "proxy") {
  const AUTH = "Basic " + Buffer.from("broker-svc:proxy-pw-NOT-SECRET").toString("base64");
  const deny = (sock) => sock.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="corp-proxy"\r\nContent-Length: 0\r\n\r\n');
  const srv = http.createServer((req, res) => {
    // Plain-http forwarding is not offered: everything internal is TLS.
    res.writeHead(req.headers["proxy-authorization"] === AUTH ? 405 : 407, { "proxy-authenticate": 'Basic realm="corp-proxy"' }); res.end();
  });
  srv.on("connect", (req, sock, head) => {
    const ok = req.headers["proxy-authorization"] === AUTH;
    log({ connect: req.url, ok });
    if (!ok) return deny(sock);
    const [h, p] = req.url.split(":");
    const up = net.connect(Number(p) || 443, h, () => { sock.write("HTTP/1.1 200 Connection Established\r\n\r\n"); up.write(head); up.pipe(sock); sock.pipe(up); });
    up.on("error", () => sock.end("HTTP/1.1 502 Bad Gateway\r\n\r\n"));
    sock.on("error", () => up.destroy());
  });
  srv.listen(3128, () => log({ listening: 3128 }));
}
