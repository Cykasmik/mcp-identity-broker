// SIMULATED cert-gated line-of-business apps (test double). Mutual TLS is enforced at
// the TLS layer (like nginx `ssl_verify_client on`) against the simulated Entrust CA;
// entitlements come from the client certificate CN. Behaviour is keyed by Host.
const https = require("node:https"), http = require("node:http"), fs = require("node:fs");
const ORIGINS = (process.env.LIBRECHAT_ORIGIN || "").split(",");
const HOSTS = {
  "records.internal.test": { mode: "records", cors: "full" },
  "claims.internal.test":  { mode: "claims",  cors: "full" },
  "nocors.internal.test":  { mode: "records", cors: "none" },
  "cm9.internal.test":     { mode: "cm9",     cors: "full" },   // SIMULATED Content Manager 9 ServiceAPI
  "strict.internal.test":  { mode: "records", cors: "origin-only" }, // origin allowed, custom headers not
  // Patterns the checker must classify (all still behind mTLS, as on a PKI-only network):
  "saml.internal.test":    { mode: "saml",    cors: "full" },  // no session -> 302 to SAML IdP
  "oidc.internal.test":    { mode: "oidc",    cors: "full" },  // no session -> 302 to OIDC authorize
  "kerb.internal.test":    { mode: "kerb",    cors: "full" },  // 401 WWW-Authenticate: Negotiate
  "session.internal.test": { mode: "session", cors: "full" },  // cert at /login, then cookie for /api
  "html.internal.test":    { mode: "html",    cors: "full" },  // web UI only, no JSON API
};
const RECORDS = [
  { id: "REC-1001", title: "Roadmap briefing pack", snippet: "Briefing on the platform roadmap", acl: ["alice", "bob"] },
  { id: "REC-2002", title: "Restricted: roadmap risk register", snippet: "Protected risk items", acl: ["alice"] },
];
const DOCS = [
  { id: "D-77", name: "Claim 77 assessment (roadmap dependency)", summary: "Assessment notes", acl: ["alice", "bob"] },
  { id: "D-78", name: "Claim 78 R&D \"plan\" review", summary: "Special chars doc", acl: ["alice"] },
];
const log = [];
const send = (res, code, obj, h = {}) => { res.writeHead(code, { "content-type": "application/json", ...h }); res.end(JSON.stringify(obj)); };

https.createServer({
  key: fs.readFileSync("/certs/server.key"), cert: fs.readFileSync("/certs/server.crt"),
  ca: fs.readFileSync("/certs/ca.crt"), requestCert: true, rejectUnauthorized: true,
}, (req, res) => {
  const host = (req.headers.host || "").split(":")[0];
  const cfg = HOSTS[host];
  const cn = req.socket.getPeerCertificate()?.subject?.CN;
  const u = new URL(req.url, `https://${host}`);
  log.push({ host, method: req.method, path: u.pathname + u.search, cn, origin: req.headers.origin, actingVia: req.headers["x-acting-via"] });
  console.log(JSON.stringify(log.at(-1)));
  if (!cfg) return send(res, 404, { error: "unknown host" });
  const cors = {};
  if (cfg.cors !== "none" && ORIGINS.includes(req.headers.origin)) {
    cors["access-control-allow-origin"] = req.headers.origin;
    cors["access-control-allow-credentials"] = "true";
    cors["vary"] = "Origin";
  }
  if (req.method === "OPTIONS") {
    if (cfg.cors !== "none") cors["access-control-allow-methods"] = "GET";
    if (cfg.cors === "full") cors["access-control-allow-headers"] = req.headers["access-control-request-headers"] || "";
    res.writeHead(204, cors); return res.end();
  }
  if (req.method !== "GET") return send(res, 405, { error: "read-only" }, cors);
  const match = (text, q) => text.toLowerCase().includes((q || "").toLowerCase());
  const cookie = req.headers.cookie || "";
  if (cfg.mode === "saml") {
    res.writeHead(302, { location: `https://idp.internal.test/saml2/sso?SAMLRequest=fZJNT8MwDIbv%2B&RelayState=${encodeURIComponent(u.pathname)}`, ...cors }); return res.end();
  }
  if (cfg.mode === "oidc") {
    res.writeHead(302, { location: `https://sso.internal.test:8443/realms/corp/protocol/openid-connect/auth?client_id=legacy&response_type=code&redirect_uri=${encodeURIComponent(`https://${host}/cb`)}`, ...cors }); return res.end();
  }
  if (cfg.mode === "kerb") {
    res.writeHead(401, { "www-authenticate": "Negotiate", "content-type": "text/html", ...cors }); return res.end("<html>401 Unauthorized</html>");
  }
  if (cfg.mode === "session") {
    if (u.pathname === "/login") { res.writeHead(302, { location: "/api/items", "set-cookie": `JSESSIONID=${cn}-sess; Path=/; Secure; HttpOnly`, ...cors }); return res.end(); }
    if (!/JSESSIONID=/.test(cookie)) { res.writeHead(302, { location: "/login", ...cors }); return res.end(); }
    return send(res, 200, { items: [{ id: "S-1", title: "Session item" }] }, cors);
  }
  if (cfg.mode === "html") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "set-cookie": "ASP.NET_SessionId=abc; path=/; secure; HttpOnly", ...cors });
    return res.end("<!doctype html><html><head><title>Legacy Portal</title></head><body><form action=\"/search\"><input name=q></form></body></html>");
  }
  if (cfg.mode === "cm9") {
    // Shape follows the CM9 ServiceAPI: {Results:[{Uri, TrimType, RecordNumber:{Value}, RecordTitle:{Value}}], TotalResults, ...}
    const CM = [
      { Uri: 9000000101, RecordNumber: "D26/1041", RecordTitle: "Roadmap - steering committee minutes", acl: ["alice", "bob"] },
      { Uri: 9000000102, RecordNumber: "D26/1042", RecordTitle: "Roadmap - restricted board paper", acl: ["alice"] },
    ];
    const shape = (r) => ({ RecordNumber: { Value: r.RecordNumber }, RecordTitle: { Value: r.RecordTitle }, TrimType: "Record", Uri: r.Uri });
    const wrap = (rows) => ({ Results: rows.map(shape), PropertiesAndFields: {}, TotalResults: rows.length, MinimumCount: rows.length, Count: 0, HasMoreItems: false, TrimType: "Record", ResponseStatus: {} });
    if (u.pathname === "/ServiceAPI/Record") {
      const q = /^(anyWord|title):(.+)$/i.exec(u.searchParams.get("q") || "");
      if (!q) return send(res, 500, { ResponseStatus: { ErrorCode: "TrimParserException", Message: "Unable to parse search string" } }, cors);
      return send(res, 200, wrap(CM.filter((r) => r.acl.includes(cn) && match(r.RecordTitle, q[2]))), cors);
    }
    const m = /^\/ServiceAPI\/Record\/(\d+)$/.exec(u.pathname);
    if (m) {
      const r = CM.find((x) => String(x.Uri) === m[1]);
      if (!r || !r.acl.includes(cn)) return send(res, 404, { ResponseStatus: { ErrorCode: "ApplicationException", Message: "Record not found or access denied" } }, cors);
      return send(res, 200, wrap([r]), cors);
    }
    return send(res, 404, { ResponseStatus: { ErrorCode: "NotFound" } }, cors);
  }
  if (cfg.mode === "records") {
    if (u.pathname === "/api/search") {
      const q = u.searchParams.get("q");
      return send(res, 200, { results: RECORDS.filter((r) => r.acl.includes(cn) && match(r.title + r.snippet, q))
        .map(({ acl, ...r }) => ({ ...r, url: `https://${host}/records/${r.id}` })) }, cors);
    }
    const m = /^\/api\/records\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const r = RECORDS.find((x) => x.id === decodeURIComponent(m[1]));
      if (!r) return send(res, 404, { error: "not found" }, cors);
      if (!r.acl.includes(cn)) return send(res, 403, { error: "forbidden" }, cors);
      const { acl, ...pub } = r;
      return send(res, 200, { ...pub, url: `https://${host}/records/${r.id}`, body: `Full text of ${r.title}`, classification: "internal (simulated)" }, cors);
    }
  } else {
    if (u.pathname === "/v1/documents:search") {
      const q = u.searchParams.get("term");
      return send(res, 200, { items: DOCS.filter((d) => d.acl.includes(cn) && match(d.name + d.summary, q)).map(({ acl, ...d }) => d) }, cors);
    }
    const m = /^\/v1\/documents\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const d = DOCS.find((x) => x.id === decodeURIComponent(m[1]));
      if (!d) return send(res, 404, { error: "not found" }, cors);
      if (!d.acl.includes(cn)) return send(res, 403, { error: "forbidden" }, cors);
      const { acl, ...pub } = d;
      return send(res, 200, { ...pub, pages: 4 }, cors);
    }
  }
  send(res, 404, { error: "not found" }, cors);
}).listen(8443, () => console.log("sim-pki-apps on :8443 (mTLS)"));

// Test-only side channel so the test can see which cert each request arrived with.
http.createServer((req, res) => {
  if (req.url === "/__reset") log.length = 0;
  send(res, 200, log);
}).listen(8081);
